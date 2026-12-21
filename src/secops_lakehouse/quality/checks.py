"""Data Quality assertions for Bronze/Silver logs, Loki correlation, and Threat Intel freshness."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

import pandas as pd

REQUIRED_LOGPUSH_FIELDS = {
    "EdgeStartTimestamp",
    "RayID",
    "ZoneName",
    "ClientRequestSource",
    "ClientIP",
    "ClientASN",
    "ClientCountry",
    "ClientRegionCode",
    "ClientRequestHost",
    "ClientRequestURI",
    "EdgeResponseStatus",
    "SecurityAction",
}

QUALITY_REPORT_PREFIX = "quality_reports"


@dataclass
class CheckResult:
    name: str
    passed: bool
    message: str
    metric: float | int | None = None


@dataclass
class QualityReport:
    checked_at_utc: str
    passed: bool
    checks: list[CheckResult]

    def to_dict(self) -> dict:
        return {
            "checked_at_utc": self.checked_at_utc,
            "passed": self.passed,
            "checks": [asdict(c) for c in self.checks],
        }


def run_quality_checks(
    df_silver: pd.DataFrame,
    df_ti_cidr: pd.DataFrame | None = None,
    max_feed_age_hours: int = 36,
    min_ray_id_fill_rate: float = 0.99,
    loki_available: bool = True,
    loki_truncated: bool = False,
    require_loki_join: bool | None = None,
    min_loki_join_rate: float = 0.0,
    prior_join_rates: list[float] | None = None,
    join_drift_enforce: bool = False,
) -> QualityReport:
    """Validate schema integrity, RayID completeness, eyeball purity, Loki JOIN health, and Threat Intel freshness.

    Per D2: if Loki is unavailable, truncated at slice limits, or yields 0% JOIN when correlation is expected,
    Data Quality FAILS (`passed=False`) so identity-blind runs are never masked as green.
    """
    now = datetime.now(timezone.utc)
    checks: list[CheckResult] = []

    # 1. Non-empty Silver dataset
    row_count = len(df_silver) if df_silver is not None else 0
    checks.append(
        CheckResult(
            name="silver_non_empty",
            passed=row_count > 0,
            message=f"Silver possui {row_count} linhas",
            metric=row_count,
        )
    )

    if row_count > 0:
        # 2. Required Logpush fields present
        missing = sorted(REQUIRED_LOGPUSH_FIELDS - set(df_silver.columns))
        checks.append(
            CheckResult(
                name="required_schema_fields",
                passed=len(missing) == 0,
                message="Todos os campos obrigatórios presentes" if not missing else f"Campos ausentes: {missing}",
                metric=len(missing),
            )
        )

        # 3. RayID completeness
        if "RayID" in df_silver.columns:
            ray_series = df_silver["RayID"].dropna().astype(str).str.strip()
            ray_fill = float((ray_series != "").sum() / row_count)
        else:
            ray_fill = 0.0
        checks.append(
            CheckResult(
                name="ray_id_completeness",
                passed=ray_fill >= min_ray_id_fill_rate,
                message=f"Preenchimento de RayID: {ray_fill:.2%}",
                metric=round(ray_fill, 4),
            )
        )

        # 4. Eyeball filter purity (no earlyHintsCache leakage)
        if "ClientRequestSource" in df_silver.columns:
            non_eyeball = int((df_silver["ClientRequestSource"].fillna("eyeball") != "eyeball").sum())
            checks.append(
                CheckResult(
                    name="eyeball_filter_purity",
                    passed=non_eyeball == 0,
                    message=f"Eventos não-eyeball encontrados: {non_eyeball}",
                    metric=non_eyeball,
                )
            )

        # 5. Loki RayID JOIN health (fails when Loki is unavailable, truncated, or 0 matches)
        check_loki = require_loki_join if require_loki_join is not None else (
            "user_id" in df_silver.columns or not loki_available or loki_truncated
        )
        if check_loki:
            join_rate = float(df_silver["user_id"].notna().mean()) if "user_id" in df_silver.columns else 0.0
            if not loki_available:
                loki_passed = False
                loki_msg = "Loki indisponível durante extração (regras por user_id degradadas)"
            elif loki_truncated:
                loki_passed = False
                loki_msg = f"Extração Loki truncada/incompleta (taxa JOIN {join_rate:.2%})"
            else:
                loki_passed = join_rate > min_loki_join_rate
                loki_msg = (
                    f"Taxa de correlação com user_id (Loki): {join_rate:.2%}"
                    if loki_passed
                    else f"Taxa de correlação com user_id abaixo do mínimo ({join_rate:.2%} <= {min_loki_join_rate:.2%})"
                )
            checks.append(
                CheckResult(
                    name="loki_user_join_rate",
                    passed=loki_passed,
                    message=loki_msg,
                    metric=round(join_rate, 4),
                )
            )
            priors = [float(x) for x in (prior_join_rates or []) if x is not None]
            if priors:
                ordered = sorted(priors)
                mid = len(ordered) // 2
                median_rate = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2
                drifted = median_rate > 0 and join_rate < (median_rate * 0.5)
                drift_passed = (not drifted) or (not join_drift_enforce)
                checks.append(
                    CheckResult(
                        name="loki_join_rate_drift",
                        passed=drift_passed,
                        message=(
                            f"Taxa JOIN {join_rate:.2%} vs mediana recente {median_rate:.2%}"
                            + ("" if drift_passed else " (queda acima de 50%)")
                            + ("" if join_drift_enforce else " [observação]")
                        ),
                        metric=round(join_rate, 4),
                    )
                )

    # 6. Threat Intel feed freshness & volume
    if df_ti_cidr is not None:
        ti_count = len(df_ti_cidr)
        fresh = False
        age_msg = "feed vazio"
        if ti_count > 0 and "ingested_at_utc" in df_ti_cidr.columns:
            latest_ts = pd.to_datetime(df_ti_cidr["ingested_at_utc"], utc=True).max()
            if pd.notna(latest_ts):
                age = now - latest_ts.to_pydatetime()
                fresh = age <= timedelta(hours=max_feed_age_hours)
                age_msg = f"{ti_count} CIDRs, idade {age.total_seconds() / 3600:.1f}h"
        elif ti_count > 0:
            age_msg = f"{ti_count} CIDRs sem coluna ingested_at_utc"
        checks.append(
            CheckResult(
                name="threat_intel_freshness",
                passed=ti_count > 0 and fresh,
                message=f"Threat Intel CIDR feed: {age_msg}",
                metric=ti_count,
            )
        )

    all_passed = all(c.passed for c in checks)
    return QualityReport(checked_at_utc=now.isoformat(), passed=all_passed, checks=checks)
