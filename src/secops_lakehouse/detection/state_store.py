"""S3/R2 state store helpers for the 15-minute incremental detector.

Guarantees:
- Lists yesterday + today UTC prefixes so midnight rollover and late batches are never skipped (C2).
- Tracks a bounded set of `processed_keys` (pruned to `retain_days`) and processes oldest-first.
- Provides thin JSON S3 read/write and pipeline heartbeat persistence helpers.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

CHECKPOINT_KEY = "_state/detector_checkpoint.json"
DEDUP_KEY = "_state/alert_dedup.json"
HEARTBEAT_KEY = "_state/detector_heartbeat.json"
INTEL_CACHE_KEY = "cache/ip_intel_cache.parquet"


def _active_date_prefixes(now: datetime, lookback_days: int = 1) -> list[str]:
    return [
        (now - timedelta(days=offset)).strftime("%Y%m%d/")
        for offset in range(lookback_days, -1, -1)
    ]


def list_r2_log_keys(r2_client: Any, r2_bucket: str, now: datetime, lookback_days: int = 1) -> list[str]:
    prefixes = _active_date_prefixes(now, lookback_days=lookback_days)
    discovered: list[str] = []
    paginator = r2_client.get_paginator("list_objects_v2")
    for prefix in prefixes:
        for page in paginator.paginate(Bucket=r2_bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.endswith(".log.gz"):
                    discovered.append(key)
    return sorted(set(discovered))


def read_json_s3(s3_client: Any, bucket: str, key: str, default: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read()
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else dict(default)
    except Exception:
        return dict(default)


def write_json_s3(s3_client: Any, bucket: str, key: str, data: Any) -> None:
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"),
    )


def select_unprocessed_r2_keys(
    r2_client: Any,
    r2_bucket: str,
    now: datetime,
    checkpoint_state: dict[str, Any],
    lookback_days: int = 1,
    max_keys_per_cycle: int = 500,
) -> list[str]:
    """List `.log.gz` keys across yesterday+today UTC prefixes and return unprocessed keys oldest-first."""
    discovered = list_r2_log_keys(r2_client, r2_bucket, now, lookback_days=lookback_days)

    if "processed_keys" in checkpoint_state and isinstance(checkpoint_state["processed_keys"], list):
        processed_set = set(str(k) for k in checkpoint_state["processed_keys"])
        pending = [k for k in discovered if k not in processed_set]
    elif checkpoint_state.get("last_key"):
        # One-time migration from legacy single-watermark checkpoint
        legacy_last = str(checkpoint_state["last_key"])
        pending = [k for k in discovered if k > legacy_last]
    else:
        pending = discovered

    return pending[:max_keys_per_cycle]


def build_next_checkpoint_state(
    previous_state: dict[str, Any],
    newly_processed_keys: list[str],
    now: datetime,
    retain_days: int = 2,
) -> dict[str, Any]:
    """Merge newly confirmed keys into `processed_keys` and prune keys older than `retain_days`."""
    valid_prefixes = tuple(_active_date_prefixes(now, lookback_days=retain_days))
    prior: set[str] = set()
    if isinstance(previous_state.get("processed_keys"), list):
        prior.update(str(k) for k in previous_state["processed_keys"])
    prior.update(newly_processed_keys)
    kept = sorted(k for k in prior if k.startswith(valid_prefixes))
    return {
        "processed_keys": kept,
        "last_key": newly_processed_keys[-1] if newly_processed_keys else previous_state.get("last_key", ""),
        "updated_at_utc": now.isoformat(),
    }


def write_pipeline_heartbeat(
    minio_client: Any,
    bucket_gold: str,
    key: str,
    payload: dict[str, Any],
) -> None:
    write_json_s3(minio_client, bucket_gold, key, payload)
