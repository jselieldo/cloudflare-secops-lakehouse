"""Data Quality assertions for Bronze/Silver logs and Threat Intel freshness."""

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
) -> QualityReport:
    """Validate schema integrity, RayID completeness, eyeball purity, and Threat Intel freshness."""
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
        ray_fill = float(df_silver["RayID"].notna().mean()) if "RayID" in df_silver.columns else 0.0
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

        # 5. Informational: Loki RayID join rate
        if "user_id" in df_silver.columns:
            join_rate = float(df_silver["user_id"].notna().mean())
            checks.append(
                CheckResult(
                    name="loki_user_join_rate",
                    passed=True,  # Informational metric (varies by unauthenticated/public traffic)
                    message=f"Taxa de correlação com user_id (Loki): {join_rate:.2%}",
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
            age = now - latest_ts.to_pydatetime()
            fresh = age <= timedelta(hours=max_feed_age_hours)
            age_msg = f"{ti_count} CIDRs, idade {age.total_seconds() / 3600:.1f}h"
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
