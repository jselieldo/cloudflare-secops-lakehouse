"""MinIO retention aligned to the 30-day R2 lifecycle. `_state/` is never deleted."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

PROTECTED_PREFIXES = ("_state/", "user_baseline/", "cache/", "cases/")
DATE_PREFIXES = (
    "alerts/dt=",
    "quality_reports/dt=",
    "user_ip_daily/dt=",
    "suspicious_allowed_ips/dt=",
    "http_enriched/dt=",
    "loki_crm/dt=",
    "cloudflare_http/",
)


def _extract_dt(key: str) -> str | None:
    if "dt=" in key:
        part = key.split("dt=", 1)[1]
        digits = "".join(ch for ch in part[:8] if ch.isdigit())
        return digits if len(digits) == 8 else None
    if key.startswith("cloudflare_http/"):
        part = key.split("/", 2)[1] if "/" in key else ""
        return part if len(part) == 8 and part.isdigit() else None
    return None


def keys_to_expire(keys: list[str], now: datetime, retain_days: int = 30) -> list[str]:
    cutoff = (now - timedelta(days=retain_days)).strftime("%Y%m%d")
    expired: list[str] = []
    for key in keys:
        if key.startswith(PROTECTED_PREFIXES):
            continue
        dt_part = _extract_dt(key)
        if dt_part and dt_part < cutoff:
            expired.append(key)
    return expired


def apply_retention(
    s3_client: Any,
    buckets: list[str],
    now: datetime | None = None,
    retain_days: int = 30,
) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    deleted = 0
    scanned = 0
    for bucket in buckets:
        keys: list[str] = []
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                keys.append(obj["Key"])
        scanned += len(keys)
        for key in keys_to_expire(keys, now, retain_days=retain_days):
            s3_client.delete_object(Bucket=bucket, Key=key)
            deleted += 1
    return {"scanned": scanned, "deleted": deleted, "retain_days": retain_days}
