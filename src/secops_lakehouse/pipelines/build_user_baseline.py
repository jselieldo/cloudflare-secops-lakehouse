"""Phase 2A: Build 30-day behavioral user baseline with column projection and per-day pre-aggregation.

Avoids materializing 30 days of wide Silver frames in Pandas (M7):
1. Inspects Parquet schema metadata and reads ONLY the 7 needed columns via PyArrow;
2. Filters to allowed (`SecurityAction == ""`) authenticated (`user_id` not null) traffic;
3. Pre-aggregates each daily partition to one compact summary per `(user_id, account_id)` before
   merging across the 30-day lookback window.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

BASELINE_SOURCE_COLUMNS = (
    "user_id",
    "account_id",
    "SecurityAction",
    "ClientRegionCode",
    "ClientCountry",
    "ClientASN",
    "ClientDeviceType",
)


def build_user_baseline_from_s3(
    minio_client: Any,
    bucket_silver: str = "secops-silver",
    bucket_gold: str = "secops-gold",
    lookback_days: int = 30,
    now: datetime | None = None,
) -> dict[str, int]:
    """Compute `user_baseline/latest.parquet` in `bucket_gold` from recent Silver partitions."""
    ref_now = now or datetime.now(timezone.utc)
    cutoff = (ref_now - timedelta(days=lookback_days)).strftime("%Y%m%d")

    # Accumulate compact per-(user_id, account_id) sets across days instead of concatenating raw events
    accum: dict[tuple[str, str | None], dict[str, Any]] = {}

    paginator = minio_client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket_silver, Prefix="http_enriched/dt="):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if not key.endswith(".parquet"):
                continue
            try:
                dt_part = key.split("dt=", 1)[1].split("/", 1)[0]
            except IndexError:
                continue
            if dt_part < cutoff:
                continue

            raw = minio_client.get_object(Bucket=bucket_silver, Key=key)["Body"].read()
            buf = io.BytesIO(raw)
            pf = pq.ParquetFile(buf)
            available_cols = [c for c in BASELINE_SOURCE_COLUMNS if c in pf.schema_arrow.names]
            if "user_id" not in available_cols:
                continue

            buf.seek(0)
            df_day = pq.read_table(buf, columns=available_cols).to_pandas()
            sec = df_day["SecurityAction"].fillna("") if "SecurityAction" in df_day.columns else ""
            df_day = df_day[(sec == "") & (df_day["user_id"].notna())]
            if df_day.empty:
                continue

            if "account_id" not in df_day.columns:
                df_day["account_id"] = None

            for (uid, acc_id), grp in df_day.groupby(["user_id", "account_id"], dropna=False):
                norm_acc = str(acc_id) if pd.notna(acc_id) else None
                ukey = (str(uid), norm_acc)
                entry = accum.get(ukey)
                if entry is None:
                    entry = {
                        "days": set(),
                        "total_requests": 0,
                        "regions": set(),
                        "countries": set(),
                        "asns": set(),
                        "devices": set(),
                    }
                    accum[ukey] = entry
                entry["days"].add(dt_part)
                entry["total_requests"] += int(len(grp))
                if "ClientRegionCode" in grp.columns:
                    entry["regions"].update(str(r) for r in grp["ClientRegionCode"].dropna().unique() if str(r))
                if "ClientCountry" in grp.columns:
                    entry["countries"].update(str(c) for c in grp["ClientCountry"].dropna().unique() if str(c))
                if "ClientASN" in grp.columns:
                    entry["asns"].update(int(a) for a in grp["ClientASN"].dropna().unique())
                if "ClientDeviceType" in grp.columns:
                    entry["devices"].update(str(d) for d in grp["ClientDeviceType"].dropna().unique() if str(d))

    if not accum:
        return {
            "users_in_baseline": 0,
            "mature_users_3d_plus": 0,
            "asn_coverage": 0.0,
            "device_coverage": 0.0,
        }

    now_iso = ref_now.isoformat()
    rows = [
        {
            "user_id": uid,
            "account_id": acc_id,
            "days_observed": len(st["days"]),
            "total_requests": st["total_requests"],
            "known_regions": sorted(st["regions"]),
            "known_countries": sorted(st["countries"]),
            "known_asns": sorted(st["asns"]),
            "known_devices": sorted(st["devices"]),
            "updated_at_utc": now_iso,
        }
        for (uid, acc_id), st in sorted(accum.items(), key=lambda x: x[0][0])
    ]

    df_base = pd.DataFrame(rows)
    out_buf = io.BytesIO()
    pq.write_table(pa.Table.from_pandas(df_base, preserve_index=False), out_buf, compression="zstd")
    out_buf.seek(0)
    minio_client.put_object(Bucket=bucket_gold, Key="user_baseline/latest.parquet", Body=out_buf.getvalue())

    asn_coverage = float(df_base["known_asns"].map(lambda xs: bool(xs)).mean()) if len(df_base) else 0.0
    device_coverage = float(df_base["known_devices"].map(lambda xs: bool(xs)).mean()) if len(df_base) else 0.0
    maturity = {
        "updated_at_utc": now_iso,
        "users_in_baseline": int(len(df_base)),
        "mature_users_3d_plus": int((df_base["days_observed"] >= 3).sum()),
        "asn_coverage": round(asn_coverage, 4),
        "device_coverage": round(device_coverage, 4),
    }
    minio_client.put_object(
        Bucket=bucket_gold,
        Key="_state/baseline_maturity.json",
        Body=json.dumps(maturity, indent=2).encode("utf-8"),
    )
    return maturity
