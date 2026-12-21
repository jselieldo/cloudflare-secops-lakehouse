"""Phase 1 target-date resolution, including idempotent backfill via dag_run.conf."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone


def resolve_phase1_target_date(
    dag_run: object | None = None,
    ds_nodash: str | None = None,
    now: datetime | None = None,
) -> str:
    """Return YYYYMMDD for Phase 1.

    Manual backfill honors `dag_run.conf["target_date"]`. Scheduled runs process D-1.
    """
    conf = getattr(dag_run, "conf", None) or {}
    if isinstance(conf, dict) and conf.get("target_date"):
        return str(conf["target_date"]).replace("-", "")[:8]
    if ds_nodash:
        ref_dt = datetime.strptime(ds_nodash, "%Y%m%d").replace(tzinfo=timezone.utc)
    else:
        ref_dt = now or datetime.now(timezone.utc)
    return (ref_dt - timedelta(days=1)).strftime("%Y%m%d")
