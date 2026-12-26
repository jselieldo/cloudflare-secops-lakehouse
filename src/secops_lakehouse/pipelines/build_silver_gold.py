"""Unified Silver & Gold Lakehouse builder (Dual-Stack CIDRIndex + Streaming Parquet + Data Quality).

Used by:
- Airflow Phase-1 daily DAG (`dags/cloudflare_secops_phase1.py`)
- Standalone CLI (`python -m secops_lakehouse.pipelines.build_silver_gold`)
- Local 2-minute Demo (`scripts/run_demo.py`)

Eliminates duplicate Silver builders (M1) and replaces IPv4-only SQL `BETWEEN` joins with
dual-stack (IPv4 + IPv6) `CIDRIndex` binary search in O(log M) (C6, M2).
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import logging
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from secops_lakehouse.config import Settings, load_settings
from secops_lakehouse.detection.cidr_index import CIDRIndex
from secops_lakehouse.pipelines.extract_loki_crm import normalize_ray_id
from secops_lakehouse.quality.checks import (
    QUALITY_REPORT_PREFIX,
    REQUIRED_LOGPUSH_FIELDS,
    compute_loki_join_metrics,
    run_quality_checks,
)

log = logging.getLogger(__name__)
DATE_RE = re.compile(r"^\d{8}$")


def validate_date_str(date_str: str) -> str:
    """Strictly validate YYYYMMDD date string to prevent SQL/path injection."""
    if not DATE_RE.match(date_str):
        raise ValueError(f"Invalid date_str '{date_str}': expected YYYYMMDD")
    datetime.strptime(date_str, "%Y%m%d")
    return date_str


def _ensure_bucket(s3_client: Any, bucket: str) -> None:
    try:
        s3_client.head_bucket(Bucket=bucket)
    except Exception:
        s3_client.create_bucket(Bucket=bucket)


def _upload_df_parquet(s3_client: Any, df: pd.DataFrame, bucket: str, key: str) -> None:
    buf = io.BytesIO()
    pq.write_table(pa.Table.from_pandas(df, preserve_index=False), buf, compression="zstd")
    buf.seek(0)
    s3_client.put_object(Bucket=bucket, Key=key, Body=buf.getvalue())


def build_threat_intel_lookup(
    df_ti_cidr: pd.DataFrame | None,
    df_ti_ip: pd.DataFrame | None = None,
) -> tuple[CIDRIndex, dict[str, set[str]]]:
    """Build dual-stack (IPv4 + IPv6) CIDRIndex + exact IP lookup map."""
    cidr_index = CIDRIndex.from_dataframe(df_ti_cidr)
    exact_map: dict[str, set[str]] = {}
    if df_ti_ip is not None and not df_ti_ip.empty and "ip" in df_ti_ip.columns and "source" in df_ti_ip.columns:
        exact_map = (
            df_ti_ip.dropna(subset=["ip", "source"])
            .groupby("ip")["source"]
            .apply(lambda s: set(s.astype(str)))
            .to_dict()
        )
    return cidr_index, exact_map


def enrich_dataframe_with_threat_intel(
    df: pd.DataFrame,
    df_ti_cidr: pd.DataFrame | None,
    df_ti_ip: pd.DataFrame | None = None,
    precomputed: tuple[CIDRIndex, dict[str, set[str]]] | None = None,
    ip_cache: dict[str, str] | None = None,
) -> pd.DataFrame:
    """Enrich `ClientIP` (IPv4 and IPv6) with `threat_sources` and `is_threat_intel_match`."""
    out = df.copy()
    if out.empty or "ClientIP" not in out.columns:
        out["threat_sources"] = ""
        out["is_threat_intel_match"] = False
        return out

    cidr_index, exact_map = precomputed if precomputed is not None else build_threat_intel_lookup(df_ti_cidr, df_ti_ip)
    cache = ip_cache if ip_cache is not None else {}

    for ip_str in out["ClientIP"].dropna().astype(str).unique():
        if ip_str in cache:
            continue
        srcs = set(cidr_index.lookup(ip_str))
        if ip_str in exact_map:
            srcs.update(exact_map[ip_str])
        cache[ip_str] = ",".join(sorted(srcs))

    out["threat_sources"] = out["ClientIP"].fillna("").astype(str).map(lambda ip: cache.get(ip, ""))
    out["is_threat_intel_match"] = out["threat_sources"] != ""
    return out


def enrich_silver_dataframe(
    df_cf: pd.DataFrame,
    df_loki: pd.DataFrame | None,
    df_ti_cidr: pd.DataFrame | None,
    df_ti_ip: pd.DataFrame | None = None,
    precomputed_ti: tuple[CIDRIndex, dict[str, set[str]]] | None = None,
    ip_cache: dict[str, str] | None = None,
) -> pd.DataFrame:
    """Join Cloudflare edge events with Loki identities via `RayID` and enrich with dual-stack Threat Intel."""
    out = df_cf.copy()
    if out.empty:
        return out

    out["ray_id_norm"] = out["RayID"].map(lambda r: normalize_ray_id(str(r)) if pd.notna(r) else None)
    if df_loki is not None and not df_loki.empty and "ray_id" in df_loki.columns:
        loki_cols = [c for c in ["ray_id", "user_id", "account_id", "app_route", "route"] if c in df_loki.columns]
        loki_sub = df_loki[loki_cols].drop_duplicates(subset=["ray_id"]).copy()
        if "app_route" not in loki_sub.columns and "route" in loki_sub.columns:
            loki_sub = loki_sub.rename(columns={"route": "app_route"})
        elif "route" in loki_sub.columns and "app_route" in loki_sub.columns:
            loki_sub = loki_sub.drop(columns=["route"])
        out = out.merge(loki_sub, left_on="ray_id_norm", right_on="ray_id", how="left").drop(
            columns=["ray_id"], errors="ignore"
        )
    else:
        out["user_id"] = None
        out["account_id"] = None
        out["app_route"] = None

    return enrich_dataframe_with_threat_intel(
        out,
        df_ti_cidr=df_ti_cidr,
        df_ti_ip=df_ti_ip,
        precomputed=precomputed_ti,
        ip_cache=ip_cache,
    )


def build_gold_user_ip_daily(df_silver: pd.DataFrame, date_str: str) -> pd.DataFrame:
    """Aggregate daily behavioral profile per authenticated `(user_id, account_id)` on allowed traffic."""
    if df_silver.empty or "user_id" not in df_silver.columns:
        return pd.DataFrame()
    sec_col = df_silver["SecurityAction"].fillna("") if "SecurityAction" in df_silver.columns else ""
    df_users = df_silver[(sec_col == "") & (df_silver["user_id"].notna())]
    if df_users.empty:
        return pd.DataFrame()

    gold_users = (
        df_users.groupby(["user_id", "account_id"], dropna=False)
        .agg(
            total_requests=("RayID", "count"),
            distinct_ips=("ClientIP", "nunique"),
            distinct_asns=("ClientASN", "nunique"),
            distinct_regions=("ClientRegionCode", "nunique"),
            distinct_cities=("ClientCity", "nunique"),
            distinct_devices=("ClientDeviceType", "nunique") if "ClientDeviceType" in df_users.columns else ("RayID", "count"),
            threat_intel_hits=("is_threat_intel_match", "sum"),
        )
        .reset_index()
    )
    gold_users.insert(0, "dt", date_str)
    return gold_users


def build_gold_suspicious_allowed_ips(df_silver: pd.DataFrame, date_str: str) -> pd.DataFrame:
    """Aggregate allowed IPs matching Threat Intel, auth brute-force thresholds, or multi-account access."""
    if df_silver.empty:
        return pd.DataFrame()
    sec_col = df_silver["SecurityAction"].fillna("") if "SecurityAction" in df_silver.columns else ""
    df_allowed = df_silver[sec_col == ""]
    if df_allowed.empty:
        return pd.DataFrame()

    uri_col = df_allowed["ClientRequestURI"].fillna("") if "ClientRequestURI" in df_allowed.columns else ""
    df_gold_src = df_allowed[uri_col != "/.well-known/security.txt"].copy()
    if df_gold_src.empty:
        return pd.DataFrame()

    df_gold_src["is_200"] = (df_gold_src["EdgeResponseStatus"] == 200).astype(int)
    df_gold_src["is_200_auth"] = (
        (df_gold_src["EdgeResponseStatus"] == 200)
        & (df_gold_src["ClientRequestURI"].fillna("").str.startswith("/api/auth/"))
    ).astype(int)
    df_gold_src["is_401"] = (df_gold_src["EdgeResponseStatus"] == 401).astype(int)
    df_gold_src["is_401_auth"] = (
        (df_gold_src["EdgeResponseStatus"] == 401)
        & (df_gold_src["ClientRequestURI"].fillna("").str.startswith("/api/auth/"))
    ).astype(int)
    df_gold_src["is_403"] = (df_gold_src["EdgeResponseStatus"] == 403).astype(int)

    group_cols = [c for c in ["ClientIP", "ClientASN", "ClientCountry", "ClientRegionCode", "ClientCity"] if c in df_gold_src.columns]
    gold_ips = (
        df_gold_src.groupby(group_cols, dropna=False)
        .agg(
            threat_sources=("threat_sources", "max"),
            total_requests=("RayID", "count"),
            status_200=("is_200", "sum"),
            status_200_auth=("is_200_auth", "sum"),
            status_401=("is_401", "sum"),
            status_401_auth=("is_401_auth", "sum"),
            status_403=("is_403", "sum"),
            distinct_users=("user_id", "nunique"),
        )
        .reset_index()
    )
    gold_suspicious = gold_ips[
        (gold_ips["threat_sources"] != "")
        | ((gold_ips["status_401_auth"] >= 20) & (gold_ips["status_200_auth"] >= 1))
        | ((gold_ips["status_401"] >= 30) & (gold_ips["status_200"] >= 1))
        | (gold_ips["distinct_users"] >= 3)
    ].copy()
    if gold_suspicious.empty:
        return pd.DataFrame()
    gold_suspicious.insert(0, "dt", date_str)
    return gold_suspicious


def build_silver_and_gold_in_s3(
    s3_client: Any,
    date_str: str,
    bucket_bronze: str = "secops-bronze",
    bucket_silver: str = "secops-silver",
    bucket_gold: str = "secops-gold",
    bucket_threat_intel: str = "secops-threat-intel",
    chunk_files: int = 250,
    max_workers: int = 16,
    loki_available: bool = True,
    loki_truncated: bool = False,
    enforce_dq: bool = False,
) -> dict[str, Any]:
    """Stream Bronze `.log.gz` in chunks to Silver Parquet, compute Gold tables, and persist Data Quality."""
    date_str = validate_date_str(date_str)
    _ensure_bucket(s3_client, bucket_silver)
    _ensure_bucket(s3_client, bucket_gold)

    df_loki: pd.DataFrame | None = None
    try:
        loki_obj = s3_client.get_object(Bucket=bucket_bronze, Key=f"loki_crm/dt={date_str}/part-000.parquet")
        df_loki = pd.read_parquet(io.BytesIO(loki_obj["Body"].read()))
    except Exception:
        df_loki = None

    ti_ip_obj = s3_client.get_object(Bucket=bucket_threat_intel, Key="latest/iocs_ip.parquet")
    ti_cidr_obj = s3_client.get_object(Bucket=bucket_threat_intel, Key="latest/iocs_cidr.parquet")
    df_ti_ip = pd.read_parquet(io.BytesIO(ti_ip_obj["Body"].read()))
    df_ti_cidr = pd.read_parquet(io.BytesIO(ti_cidr_obj["Body"].read()))

    precomputed_ti = build_threat_intel_lookup(df_ti_cidr, df_ti_ip)
    ip_cache: dict[str, str] = {}

    prefix = f"cloudflare_http/{date_str}/"
    bronze_keys: list[str] = []
    for page in s3_client.get_paginator("list_objects_v2").paginate(Bucket=bucket_bronze, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"].endswith(".log.gz"):
                bronze_keys.append(obj["Key"])
    bronze_keys.sort()

    if not bronze_keys:
        dq_empty = run_quality_checks(
            pd.DataFrame(),
            df_ti_cidr=df_ti_cidr,
            loki_available=loki_available,
            loki_truncated=loki_truncated,
            require_loki_join=True,
        )
        dq_payload = {"date": date_str, **dq_empty.to_dict()}
        s3_client.put_object(
            Bucket=bucket_gold,
            Key=f"{QUALITY_REPORT_PREFIX}/dt={date_str}.json",
            Body=json.dumps(dq_payload, indent=2, ensure_ascii=False).encode("utf-8"),
        )
        if enforce_dq and not dq_empty.passed:
            raise RuntimeError(f"Data Quality checks failed for {date_str}: no Bronze files found")
        return {"date": date_str, "silver_rows": 0, "dq_passed": dq_empty.passed, "dq_report": dq_payload}

    def _read_gz(key: str) -> list[dict[str, Any]]:
        raw_gz = s3_client.get_object(Bucket=bucket_bronze, Key=key)["Body"].read()
        out_recs: list[dict[str, Any]] = []
        with gzip.GzipFile(fileobj=io.BytesIO(raw_gz)) as gz:
            for line in gz:
                line = line.strip()
                if line:
                    out_recs.append(json.loads(line))
        return out_recs

    keep_cols = sorted(
        REQUIRED_LOGPUSH_FIELDS
        | {
            "ClientCity",
            "ClientDeviceType",
            "EdgeResponseBytes",
            "user_id",
            "account_id",
            "threat_sources",
            "is_threat_intel_match",
        }
    )
    compact_chunks: list[pd.DataFrame] = []

    with tempfile.TemporaryDirectory() as tmp:
        silver_local = Path(tmp) / "silver.parquet"
        writer: pq.ParquetWriter | None = None
        target_schema: pa.Schema | None = None

        for i in range(0, len(bronze_keys), chunk_files):
            chunk_keys = bronze_keys[i : i + chunk_files]
            chunk_recs: list[dict[str, Any]] = []
            workers = min(max_workers, max(1, len(chunk_keys)))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for batch in pool.map(_read_gz, chunk_keys):
                    chunk_recs.extend(batch)
            if not chunk_recs:
                continue

            df_chunk = enrich_silver_dataframe(
                pd.DataFrame(chunk_recs),
                df_loki=df_loki,
                df_ti_cidr=df_ti_cidr,
                df_ti_ip=df_ti_ip,
                precomputed_ti=precomputed_ti,
                ip_cache=ip_cache,
            )

            tbl = pa.Table.from_pandas(df_chunk, preserve_index=False)
            if writer is None:
                target_schema = tbl.schema
                writer = pq.ParquetWriter(silver_local, target_schema, compression="zstd")
            else:
                assert target_schema is not None
                tbl = tbl.cast(target_schema, safe=False)
            writer.write_table(tbl)

            present_cols = [c for c in keep_cols if c in df_chunk.columns]
            compact_chunks.append(df_chunk[present_cols].copy())

        if writer is not None:
            writer.close()
            s3_client.upload_file(str(silver_local), bucket_silver, f"http_enriched/dt={date_str}/data.parquet")

    df_compact = pd.concat(compact_chunks, ignore_index=True) if compact_chunks else pd.DataFrame()

    # Persist Gold analytical tables even if Loki was down (per D2)
    gold_users = build_gold_user_ip_daily(df_compact, date_str)
    if not gold_users.empty:
        _upload_df_parquet(s3_client, gold_users, bucket_gold, f"user_ip_daily/dt={date_str}/data.parquet")

    gold_suspicious = build_gold_suspicious_allowed_ips(df_compact, date_str)
    if not gold_suspicious.empty:
        _upload_df_parquet(s3_client, gold_suspicious, bucket_gold, f"suspicious_allowed_ips/dt={date_str}/data.parquet")

    # Unified Data Quality check (fails when Loki unavailable/truncated, stale TI feed, or schema/eyeball issue)
    prior_join_rates: list[float] = []
    try:
        paginator = s3_client.get_paginator("list_objects_v2")
        report_keys: list[str] = []
        for page in paginator.paginate(Bucket=bucket_gold, Prefix=f"{QUALITY_REPORT_PREFIX}/"):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".json") and f"dt={date_str}.json" not in obj["Key"]:
                    report_keys.append(obj["Key"])
        for key in sorted(report_keys)[-7:]:
            payload = json.loads(s3_client.get_object(Bucket=bucket_gold, Key=key)["Body"].read())
            for check in payload.get("checks") or []:
                if check.get("name") == "loki_user_join_rate" and check.get("metric") is not None:
                    prior_join_rates.append(float(check["metric"]))
            if payload.get("loki_join_rate") is not None:
                prior_join_rates.append(float(payload["loki_join_rate"]))
    except Exception:
        prior_join_rates = []

    drift_flag = os.getenv("SECOPS_JOIN_DRIFT_ENFORCE", "").strip().lower()
    if drift_flag in {"0", "false", "no"}:
        join_drift_enforce = False
    elif drift_flag in {"1", "true", "yes"}:
        join_drift_enforce = True
    else:
        join_drift_enforce = len(prior_join_rates) >= 7

    loki_enabled = os.getenv("SECOPS_LOKI_ENABLED", "true").strip().lower() not in {"0", "false", "no"}
    raw_eligible_hosts = os.getenv("SECOPS_LOKI_ELIGIBLE_HOSTS", "").strip()
    loki_eligible_hosts = (
        [h.strip() for h in raw_eligible_hosts.split(",") if h.strip()] if raw_eligible_hosts else None
    )

    effective_join_rate, global_join_rate, _, join_scope = compute_loki_join_metrics(
        df_compact, eligible_hosts=loki_eligible_hosts
    )

    dq_report = run_quality_checks(
        df_compact,
        df_ti_cidr=df_ti_cidr,
        loki_available=loki_available,
        loki_truncated=loki_truncated,
        require_loki_join=loki_enabled,
        prior_join_rates=prior_join_rates,
        join_drift_enforce=join_drift_enforce,
        loki_eligible_hosts=loki_eligible_hosts,
    )
    dq_payload = {
        "date": date_str,
        "loki_join_scope": join_scope,
        "loki_join_rate_global": round(global_join_rate, 4),
        **dq_report.to_dict(),
    }
    s3_client.put_object(
        Bucket=bucket_gold,
        Key=f"{QUALITY_REPORT_PREFIX}/dt={date_str}.json",
        Body=json.dumps(dq_payload, indent=2, ensure_ascii=False).encode("utf-8"),
    )
    log.info("Data Quality Report (%s): passed=%s", date_str, dq_report.passed)

    if enforce_dq and not dq_report.passed:
        failed_names = [c.name for c in dq_report.checks if not c.passed]
        raise RuntimeError(f"Data Quality checks failed for {date_str}: {failed_names}")

    return {
        "date": date_str,
        "silver_rows": len(df_compact),
        "users_matched": int(df_compact["user_id"].notna().sum()) if "user_id" in df_compact.columns else 0,
        "threat_matches": int(df_compact["is_threat_intel_match"].sum()) if "is_threat_intel_match" in df_compact.columns else 0,
        "dq_passed": dq_report.passed,
        "failed_checks": [c.name for c in dq_report.checks if not c.passed],
        "loki_join_rate": round(effective_join_rate, 4),
        "loki_join_rate_global": round(global_join_rate, 4),
        "loki_join_scope": join_scope,
        "loki_available": loki_available,
        "loki_truncated": loki_truncated,
    }


def compact_silver_staging_day(
    s3_client: Any,
    bucket_silver: str,
    date_str: str,
    delete_staging: bool = True,
) -> dict[str, Any]:
    """Compact 15-minute Silver micro-batches into one daily ZSTD `data.parquet` file.

    Deletes `staging/*.parquet` objects ONLY after the compacted `data.parquet` upload succeeds.
    """
    date_str = validate_date_str(date_str)
    staging_prefix = f"http_enriched/dt={date_str}/staging/"
    staging_keys: list[str] = []
    for page in s3_client.get_paginator("list_objects_v2").paginate(Bucket=bucket_silver, Prefix=staging_prefix):
        for obj in page.get("Contents", []):
            key = str(obj["Key"])
            if key.endswith(".parquet"):
                staging_keys.append(key)
    staging_keys.sort()

    if not staging_keys:
        return {"date": date_str, "staging_files": 0, "rows": 0, "deleted_staging": 0}

    target_key = f"http_enriched/dt={date_str}/data.parquet"
    source_keys: list[str] = list(staging_keys)
    # Preserve existing compacted data.parquet if re-compacting late staging arrivals
    try:
        s3_client.get_object(Bucket=bucket_silver, Key=target_key)
        source_keys.insert(0, target_key)
    except Exception:
        pass

    # Process newest-first when deduplicating so the latest observation per RayID wins in streaming RAM
    seen_rays: set[str] = set()
    kept_rows = 0
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / "compacted.parquet"
        writer: pq.ParquetWriter | None = None
        target_schema: pa.Schema | None = None
        try:
            for key in reversed(source_keys):
                raw = s3_client.get_object(Bucket=bucket_silver, Key=key)["Body"].read()
                df_part = pq.read_table(io.BytesIO(raw)).to_pandas()
                if df_part.empty:
                    continue
                if "EdgeStartTimestamp" in df_part.columns:
                    df_part = df_part.sort_values("EdgeStartTimestamp", kind="mergesort", ascending=False)
                if "RayID" in df_part.columns:
                    ray_vals = df_part["RayID"].astype(str)
                    keep_mask = []
                    for rid in ray_vals.tolist():
                        if rid in seen_rays:
                            keep_mask.append(False)
                        else:
                            seen_rays.add(rid)
                            keep_mask.append(True)
                    df_part = df_part.loc[keep_mask]
                if df_part.empty:
                    continue
                if "EdgeStartTimestamp" in df_part.columns:
                    df_part = df_part.sort_values("EdgeStartTimestamp", kind="mergesort")
                tbl = pa.Table.from_pandas(df_part, preserve_index=False)
                if writer is None:
                    target_schema = tbl.schema
                    writer = pq.ParquetWriter(out_path, target_schema, compression="zstd")
                else:
                    assert target_schema is not None
                    tbl = tbl.cast(target_schema, safe=False)
                writer.write_table(tbl)
                kept_rows += len(df_part)
        finally:
            if writer is not None:
                writer.close()

        if kept_rows > 0:
            s3_client.put_object(Bucket=bucket_silver, Key=target_key, Body=out_path.read_bytes())

    deleted = 0
    if delete_staging:
        for key in staging_keys:
            s3_client.delete_object(Bucket=bucket_silver, Key=key)
            deleted += 1

    return {
        "date": date_str,
        "staging_files": len(staging_keys),
        "rows": kept_rows,
        "target_key": target_key,
        "deleted_staging": deleted,
    }


def build(date_str: str, settings: Settings | None = None, enforce_dq: bool = True) -> dict[str, Any]:
    date_str = validate_date_str(date_str)
    cfg = settings or load_settings()
    s3 = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )
    return build_silver_and_gold_in_s3(
        s3_client=s3,
        date_str=date_str,
        bucket_bronze=cfg.minio_bucket_bronze,
        bucket_silver=cfg.minio_bucket_silver,
        bucket_gold=cfg.minio_bucket_gold,
        bucket_threat_intel=cfg.minio_bucket_threat_intel,
        enforce_dq=enforce_dq,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Silver and Gold Parquet tables in MinIO.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = build(args.date)
    print(f"Silver & Gold built ({args.date}): {result}")


if __name__ == "__main__":
    main()
