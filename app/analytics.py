"""Pure DuckDB analytics, Data Quality and storytelling helpers for the Streamlit dashboard."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import duckdb
import pandas as pd
from insights import fmt_int

from secops_lakehouse.quality.checks import REQUIRED_LOGPUSH_FIELDS


def compute_dq_duckdb(con: duckdb.DuckDBPyConnection, source_sql: str) -> dict[str, Any]:
    """Compute Silver Data Quality checks directly in DuckDB without loading into Pandas."""
    cols = {row[0] for row in con.execute(f"DESCRIBE SELECT * FROM {source_sql}").fetchall()}
    row_count = int(con.execute(f"SELECT COUNT(*) FROM {source_sql}").fetchone()[0])

    checks: list[dict[str, Any]] = [
        {
            "name": "silver_non_empty",
            "passed": row_count > 0,
            "message": f"Silver possui {row_count:,} linhas",
            "metric": row_count,
        }
    ]
    if row_count > 0:
        missing = sorted(REQUIRED_LOGPUSH_FIELDS - cols)
        checks.append(
            {
                "name": "required_schema_fields",
                "passed": len(missing) == 0,
                "message": "Todos os campos obrigatórios presentes" if not missing else f"Campos ausentes: {missing}",
                "metric": len(missing),
            }
        )
        if "RayID" in cols:
            non_null_ray = int(
                con.execute(
                    f"SELECT COUNT(*) FROM {source_sql} WHERE RayID IS NOT NULL AND TRIM(CAST(RayID AS VARCHAR)) != ''"
                ).fetchone()[0]
            )
            fill_rate = non_null_ray / row_count
            checks.append(
                {
                    "name": "ray_id_fill_rate",
                    "passed": fill_rate >= 0.99,
                    "message": f"Preenchimento de RayID: {fill_rate * 100:.2f}%",
                    "metric": round(fill_rate, 4),
                }
            )
        if "ClientRequestSource" in cols:
            non_eyeball = int(
                con.execute(
                    f"SELECT COUNT(*) FROM {source_sql} "
                    f"WHERE ClientRequestSource IS NOT NULL AND ClientRequestSource != '' AND ClientRequestSource != 'eyeball'"
                ).fetchone()[0]
            )
            checks.append(
                {
                    "name": "eyeball_filter_purity",
                    "passed": non_eyeball == 0,
                    "message": "100% tráfego eyeball (0 vazamentos)" if non_eyeball == 0 else f"{non_eyeball:,} eventos não-eyeball encontrados",
                    "metric": non_eyeball,
                }
            )
        if "user_id" in cols:
            matched = int(con.execute(f"SELECT COUNT(*) FROM {source_sql} WHERE user_id IS NOT NULL").fetchone()[0])
            join_rate = matched / row_count
            checks.append(
                {
                    "name": "loki_user_join_rate",
                    "passed": join_rate > 0.0,
                    "message": f"Taxa de correlação com user_id (Loki): {join_rate * 100:.2f}%",
                    "metric": round(join_rate, 4),
                }
            )

    return {
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
        "passed": all(c["passed"] for c in checks),
        "checks": checks,
    }


def compute_kpis_duckdb(con: duckdb.DuckDBPyConnection, source_sql: str) -> dict[str, int]:
    """Compute top-strip KPIs directly in DuckDB (O(1) RAM).

    Uses the exact same WAF criterion as Phase-2 detection rules:
    - Allowed ('Passaram pelo WAF'): `COALESCE(SecurityAction, '') = ''`
    - Mitigated/Blocked by WAF: `COALESCE(SecurityAction, '') <> ''`
    """
    cols = {row[0] for row in con.execute(f"DESCRIBE SELECT * FROM {source_sql}").fetchall()}
    sec_expr = (
        "SUM(CASE WHEN COALESCE(SecurityAction, '') <> '' THEN 1 ELSE 0 END)" if "SecurityAction" in cols else "0"
    )
    uid_expr = "SUM(CASE WHEN user_id IS NOT NULL THEN 1 ELSE 0 END)" if "user_id" in cols else "0"
    ti_expr = (
        "SUM(CASE WHEN COALESCE(is_threat_intel_match, false) = true THEN 1 ELSE 0 END)"
        if "is_threat_intel_match" in cols
        else "0"
    )

    total, blocked, matched_users, ti_hits = con.execute(
        f"SELECT COUNT(*), {sec_expr}, {uid_expr}, {ti_expr} FROM {source_sql}"
    ).fetchone()
    total = int(total or 0)
    blocked = int(blocked or 0)
    return {
        "total_events": total,
        "blocked": blocked,
        "allowed": total - blocked,
        "matched_users": int(matched_users or 0),
        "ti_hits": int(ti_hits or 0),
    }


def safe_cols(con: duckdb.DuckDBPyConnection, source_sql: str) -> set[str]:
    return {row[0] for row in con.execute(f"DESCRIBE SELECT * FROM {source_sql}").fetchall()}


def join_rate_from_dq(dq: dict[str, Any], matched_users: int, total_events: int) -> float | None:
    for check in dq.get("checks") or []:
        if check.get("name") == "loki_user_join_rate" and check.get("metric") is not None:
            return float(check["metric"])
    if dq.get("loki_join_rate") is not None:
        return float(dq["loki_join_rate"])
    if total_events:
        return matched_users / total_events
    return None


def missing_hours(hourly: pd.DataFrame) -> int:
    if hourly.empty or "hour_utc" not in hourly.columns:
        return 0
    hours = (
        pd.to_datetime(hourly["hour_utc"], utc=True, errors="coerce")
        .dropna()
        .dt.floor("h")
        .drop_duplicates()
        .sort_values()
    )
    if hours.empty:
        return 0
    expected = pd.date_range(hours.min(), hours.max(), freq="h", tz="UTC")
    return max(int(len(expected) - hours.nunique()), 0)


def compute_story_facts(
    con: duckdb.DuckDBPyConnection,
    source_sql: str,
    kpis: dict[str, int],
    alerts: list[dict[str, Any]],
    dq: dict[str, Any],
    df_users: pd.DataFrame,
    hourly: pd.DataFrame,
) -> dict[str, Any]:
    cols = safe_cols(con, source_sql)
    facts: dict[str, Any] = {
        **kpis,
        "alert_count": len(alerts),
        "high_alerts": sum(1 for a in alerts if str(a.get("severity", "")).upper() == "HIGH"),
        "join_rate": join_rate_from_dq(dq, kpis["matched_users"], kpis["total_events"]),
        "missing_hours": missing_hours(hourly),
        "user_rows": int(len(df_users)),
    }
    if alerts:
        rules = pd.Series([str(a.get("rule") or "") for a in alerts])
        counts = rules.value_counts()
        if not counts.empty and (len(counts) == 1 or int(counts.iloc[0]) > int(counts.iloc[1])):
            facts["top_rule"] = str(counts.index[0])

    ti_allowed = None
    if "is_threat_intel_match" in cols:
        ti_allowed = int(
            con.execute(
                f"""
                SELECT COALESCE(SUM(CASE WHEN COALESCE(is_threat_intel_match, false) = true
                    AND COALESCE(SecurityAction, '') = '' THEN 1 ELSE 0 END), 0)
                FROM {source_sql}
                """
            ).fetchone()[0]
        )
    facts["ti_allowed"] = ti_allowed

    errors_5xx = 0
    errors_4xx = 0
    if "EdgeResponseStatus" in cols:
        errors_5xx, errors_4xx = con.execute(
            f"""
            SELECT
              COALESCE(SUM(CASE WHEN EdgeResponseStatus >= 500 THEN 1 ELSE 0 END), 0),
              COALESCE(SUM(CASE WHEN EdgeResponseStatus >= 400 AND EdgeResponseStatus < 500 THEN 1 ELSE 0 END), 0)
            FROM {source_sql}
            WHERE COALESCE(SecurityAction, '') = ''
            """
        ).fetchone()
    facts["errors_5xx"] = int(errors_5xx or 0)
    facts["errors_4xx"] = int(errors_4xx or 0)

    if "ClientRegionCode" in cols:
        facts["empty_region"] = int(
            con.execute(
                f"""
                SELECT COUNT(*) FROM {source_sql}
                WHERE ClientRegionCode IS NULL OR TRIM(CAST(ClientRegionCode AS VARCHAR)) = ''
                """
            ).fetchone()[0]
        )
    else:
        facts["empty_region"] = 0

    if not hourly.empty:
        totals = hourly.groupby("hour_utc", as_index=False)["reqs"].sum().sort_values("reqs", ascending=False)
        if not totals.empty:
            peak = totals.iloc[0]
            facts["peak_hour"] = pd.to_datetime(peak["hour_utc"], utc=True).strftime("%d/%m %H:%M UTC")
            facts["peak_reqs"] = int(peak["reqs"])

    if "ClientCountry" in cols:
        geo = con.execute(
            f"""
            SELECT UPPER(COALESCE(ClientCountry, 'N/A')) AS country,
                   COUNT(*) AS reqs,
                   SUM(CASE WHEN COALESCE(SecurityAction, '') <> '' THEN 1 ELSE 0 END) AS blocked
            FROM {source_sql}
            GROUP BY 1
            ORDER BY reqs DESC
            """
        ).df()
        if not geo.empty and kpis["total_events"]:
            facts["top_country"] = str(geo.iloc[0]["country"])
            facts["top_country_share"] = float(geo.iloc[0]["reqs"]) / kpis["total_events"]
            blocked_geo = geo.sort_values("blocked", ascending=False)
            if float(blocked_geo.iloc[0]["blocked"] or 0) > 0:
                facts["top_blocked_country"] = str(blocked_geo.iloc[0]["country"])
                facts["top_blocked_country_n"] = int(blocked_geo.iloc[0]["blocked"])

    if not df_users.empty and "distinct_regions" in df_users.columns:
        facts["multi_region_users"] = int((pd.to_numeric(df_users["distinct_regions"], errors="coerce").fillna(0) > 1).sum())
    else:
        facts["multi_region_users"] = 0

    if "EdgeStartTimestamp" in cols:
        tmin, tmax = con.execute(
            f"SELECT MIN(EdgeStartTimestamp), MAX(EdgeStartTimestamp) FROM {source_sql} WHERE EdgeStartTimestamp IS NOT NULL"
        ).fetchone()
        facts["time_min"] = str(tmin) if tmin is not None else None
        facts["time_max"] = str(tmax) if tmax is not None else None
    return facts


def window_label(facts: dict[str, Any], selected_label: str) -> str:
    start = facts.get("time_min")
    end = facts.get("time_max")
    if start and end:
        return f"{selected_label} · {start} → {end} UTC · {fmt_int(facts.get('total_events'))} eventos"
    return f"{selected_label} · {fmt_int(facts.get('total_events'))} eventos"
