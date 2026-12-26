"""Unified Airflow-free CLI for the Cloudflare SecOps Lakehouse.

Allows running the entire pipeline on a single VPS via cron/supercronic/systemd without Airflow:
    secops-lakehouse detector
    secops-lakehouse daily [--date YYYYMMDD]
    secops-lakehouse baseline [--lookback-days 30]
    secops-lakehouse ingest-ti
    secops-lakehouse sync-r2 [--date YYYYMMDD]
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3

from secops_lakehouse.config import Settings, load_settings
from secops_lakehouse.detection.detector_runner import run_detector_cycle
from secops_lakehouse.pipelines.build_silver_gold import (
    build_silver_and_gold_in_s3,
    compact_silver_staging_day,
    validate_date_str,
)
from secops_lakehouse.pipelines.build_user_baseline import build_user_baseline_from_s3
from secops_lakehouse.pipelines.extract_loki_crm import extract_loki_to_s3
from secops_lakehouse.pipelines.ingest_threat_intel import ingest_threat_intel_to_s3
from secops_lakehouse.pipelines.sync_r2_to_minio import sync_r2_date_to_s3


def _build_r2_client(cfg: Settings) -> Any:
    return boto3.client(
        "s3",
        endpoint_url=cfg.r2_endpoint_url,
        aws_access_key_id=cfg.r2_access_key_id,
        aws_secret_access_key=cfg.r2_secret_access_key,
        region_name="auto",
    )


def _build_minio_client(cfg: Settings) -> Any:
    return boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )


def _loki_enabled() -> bool:
    return os.getenv("SECOPS_LOKI_ENABLED", "true").strip().lower() not in {"0", "false", "no"}


def _loki_headers() -> dict[str, str]:
    headers: dict[str, str] = {}
    cf_id = os.getenv("LOKI_CF_ACCESS_CLIENT_ID", "").strip()
    cf_secret = os.getenv("LOKI_CF_ACCESS_CLIENT_SECRET", "").strip()
    if cf_id and cf_secret:
        headers["CF-Access-Client-Id"] = cf_id
        headers["CF-Access-Client-Secret"] = cf_secret
    return headers


def cmd_ingest_ti(cfg: Settings) -> dict[str, Any]:
    minio = _build_minio_client(cfg)
    return ingest_threat_intel_to_s3(s3_client=minio, bucket_threat_intel=cfg.minio_bucket_threat_intel)


def cmd_sync_r2(cfg: Settings, date_str: str) -> dict[str, Any]:
    r2 = _build_r2_client(cfg)
    minio = _build_minio_client(cfg)
    return sync_r2_date_to_s3(
        r2_client=r2,
        minio_client=minio,
        r2_bucket=cfg.r2_bucket,
        bucket_bronze=cfg.minio_bucket_bronze,
        date_str=validate_date_str(date_str),
        max_workers=int(os.getenv("SECOPS_SYNC_WORKERS", "16")),
    )


def cmd_daily(cfg: Settings, date_str: str, enforce_dq: bool = True) -> dict[str, Any]:
    target = validate_date_str(date_str)
    minio = _build_minio_client(cfg)
    ti_res = ingest_threat_intel_to_s3(s3_client=minio, bucket_threat_intel=cfg.minio_bucket_threat_intel)
    r2_res = cmd_sync_r2(cfg, target)

    if _loki_enabled():
        loki_res = extract_loki_to_s3(
            s3_client=minio,
            bucket_bronze=cfg.minio_bucket_bronze,
            date_str=target,
            loki_url=cfg.loki_url,
            loki_query=cfg.loki_crm_query,
            headers=_loki_headers(),
        )
    else:
        loki_res = {"loki_available": True, "loki_truncated": False, "loki_rows": 0, "skipped": True}

    build_res = build_silver_and_gold_in_s3(
        s3_client=minio,
        date_str=target,
        bucket_bronze=cfg.minio_bucket_bronze,
        bucket_silver=cfg.minio_bucket_silver,
        bucket_gold=cfg.minio_bucket_gold,
        bucket_threat_intel=cfg.minio_bucket_threat_intel,
        chunk_files=int(os.getenv("SECOPS_SILVER_CHUNK_FILES", "250")),
        max_workers=int(os.getenv("SECOPS_BUILD_WORKERS", "16")),
        loki_available=bool(loki_res.get("loki_available", True)),
        loki_truncated=bool(loki_res.get("loki_truncated", False)),
        enforce_dq=enforce_dq,
    )
    return {"threat_intel": ti_res, "r2_sync": r2_res, "loki": loki_res, "build": build_res}


def cmd_baseline(cfg: Settings, lookback_days: int = 30) -> dict[str, Any]:
    minio = _build_minio_client(cfg)
    return build_user_baseline_from_s3(
        minio_client=minio,
        bucket_silver=cfg.minio_bucket_silver,
        bucket_gold=cfg.minio_bucket_gold,
        lookback_days=lookback_days,
    )


def cmd_compact(cfg: Settings, date_str: str, delete_staging: bool = True) -> dict[str, Any]:
    minio = _build_minio_client(cfg)
    return compact_silver_staging_day(
        s3_client=minio,
        bucket_silver=cfg.minio_bucket_silver,
        date_str=validate_date_str(date_str),
        delete_staging=delete_staging,
    )


@contextlib.contextmanager
def _detector_lock(lock_path: Path | None = None) -> Iterator[bool]:
    """Acquire a non-blocking exclusive lock on POSIX to prevent overlapping detector cycles."""
    target = lock_path or Path(tempfile.gettempdir()) / "secops-detector.lock"
    try:
        import fcntl
    except ImportError:
        yield True
        return
    with target.open("a+", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def cmd_detector(cfg: Settings) -> dict[str, Any]:
    with _detector_lock() as acquired:
        if not acquired:
            return {"skipped": True, "reason": "detector_already_running"}
        r2 = _build_r2_client(cfg)
        minio = _build_minio_client(cfg)
        protected = [p.strip() for p in os.getenv("SECOPS_PROTECTED_IPS", "").split(",") if p.strip()]
        loki_fetcher = (
            (lambda *_args, **_kwargs: ([], False, False)) if not _loki_enabled() else None
        )
        write_silver = os.getenv("SECOPS_DETECTOR_WRITE_SILVER", "").strip().lower() in {"1", "true", "yes"}
        return run_detector_cycle(
            r2_client=r2,
            minio_client=minio,
            r2_bucket=cfg.r2_bucket,
            bucket_gold=cfg.minio_bucket_gold,
            bucket_threat_intel=cfg.minio_bucket_threat_intel,
            bucket_silver=cfg.minio_bucket_silver if write_silver else None,
            loki_url=cfg.loki_url,
            loki_query=cfg.loki_crm_query,
            tg_token=os.getenv("SECOPS_TELEGRAM_BOT_TOKEN", "").strip(),
            tg_chat=os.getenv("SECOPS_TELEGRAM_CHAT_ID", "").strip(),
            cf_account_id=os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip(),
            cf_intel_token=os.getenv("CF_INTEL_API_TOKEN", "").strip(),
            soar_url=os.getenv("SECOPS_SOAR_WEBHOOK_URL", "").strip(),
            soar_secret=os.getenv("SECOPS_SOAR_WEBHOOK_SECRET", "").strip(),
            protected_ips=protected,
            loki_fetcher=loki_fetcher,
        )


def build_parser() -> argparse.ArgumentParser:
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser = argparse.ArgumentParser(
        prog="secops-lakehouse",
        description="Cloudflare SecOps Lakehouse CLI (Airflow-optional).",
    )
    parser.add_argument("--env-file", default=None, help="Optional path to .env file")
    sub = parser.add_subparsers(dest="command", required=True)

    p_det = sub.add_parser("detector", help="Run the 15-minute incremental detection cycle")
    p_det.add_argument("--fail-on-degraded", action="store_true", help="Exit non-zero if cycle reports degraded=True")

    p_daily = sub.add_parser("daily", help="Run Threat Intel + R2 sync + optional Loki + Silver/Gold + DQ")
    p_daily.add_argument("--date", default=yesterday, help="Target UTC date (YYYYMMDD)")
    p_daily.add_argument("--no-enforce-dq", action="store_true", help="Do not fail exit code on DQ warnings")

    p_base = sub.add_parser("baseline", help="Rebuild 30-day behavioral user baseline")
    p_base.add_argument("--lookback-days", type=int, default=30, help="Lookback window in days")

    sub.add_parser("ingest-ti", help="Ingest public Threat Intel feeds into S3")

    p_sync = sub.add_parser("sync-r2", help="Copy Logpush .log.gz files for a UTC date from R2 to Bronze")
    p_sync.add_argument("--date", default=yesterday, help="Target UTC date (YYYYMMDD)")

    p_compact = sub.add_parser("compact", help="Compact Silver 15-min staging micro-batches into data.parquet")
    p_compact.add_argument("--date", default=yesterday, help="Target UTC date (YYYYMMDD)")
    p_compact.add_argument("--keep-staging", action="store_true", help="Do not delete staging files after compaction")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_settings(env_file=args.env_file)

    if args.command == "detector":
        result = cmd_detector(cfg)
    elif args.command == "daily":
        result = cmd_daily(cfg, date_str=args.date, enforce_dq=not args.no_enforce_dq)
    elif args.command == "baseline":
        result = cmd_baseline(cfg, lookback_days=args.lookback_days)
    elif args.command == "ingest-ti":
        result = cmd_ingest_ti(cfg)
    elif args.command == "sync-r2":
        result = cmd_sync_r2(cfg, date_str=args.date)
    elif args.command == "compact":
        result = cmd_compact(cfg, date_str=args.date, delete_staging=not args.keep_staging)
    else:
        print(f"Unknown command: {args.command}", file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    if args.command == "detector" and getattr(args, "fail_on_degraded", False) and result.get("degraded"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
