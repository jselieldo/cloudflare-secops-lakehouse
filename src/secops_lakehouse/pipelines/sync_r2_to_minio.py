"""Phase 1 (Idea 2a): Incremental S3->S3 sync from Cloudflare R2 to MinIO Bronze.

Copies only missing `.log.gz` files for a given UTC date (`YYYYMMDD`) in parallel
threads so it is safe to run repeatedly (idempotent) with zero R2 egress cost.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from secops_lakehouse.config import Settings, load_settings

DEFAULT_S3_RETRY_ATTEMPTS = 5
DEFAULT_S3_RETRY_BASE_DELAY = 1.0
RETRYABLE_S3_ERROR_CODES = frozenset(
    {
        "InternalError",
        "RequestTimeout",
        "ServiceUnavailable",
        "SlowDown",
    }
)


def _ensure_bucket(s3_client: Any, bucket: str) -> None:
    try:
        s3_client.head_bucket(Bucket=bucket)
    except Exception:
        s3_client.create_bucket(Bucket=bucket)


def _http_status(exc: ClientError) -> int | None:
    meta = exc.response.get("ResponseMetadata") or {}
    status = meta.get("HTTPStatusCode")
    if isinstance(status, int):
        return status
    code = str((exc.response.get("Error") or {}).get("Code") or "")
    if code.isdigit():
        return int(code)
    return None


def is_retryable_s3_error(exc: BaseException) -> bool:
    """True for transient S3/MinIO 5xx responses, including Cloudflare origin 520."""
    if not isinstance(exc, ClientError):
        return False
    status = _http_status(exc)
    if status is not None and 500 <= status <= 599:
        return True
    code = str((exc.response.get("Error") or {}).get("Code") or "")
    return code in RETRYABLE_S3_ERROR_CODES


def call_s3_with_retry(
    fn: Callable[[], Any],
    *,
    attempts: int = DEFAULT_S3_RETRY_ATTEMPTS,
    base_delay: float = DEFAULT_S3_RETRY_BASE_DELAY,
    sleeper: Callable[[float], None] = time.sleep,
) -> Any:
    """Retry a single S3 call on 5xx with exponential backoff."""
    last_exc: BaseException | None = None
    total = max(1, attempts)
    for attempt in range(1, total + 1):
        try:
            return fn()
        except ClientError as exc:
            last_exc = exc
            if attempt >= total or not is_retryable_s3_error(exc):
                raise
            sleeper(base_delay * (2 ** (attempt - 1)))
    assert last_exc is not None
    raise last_exc


def _list_keys(
    s3_client: Any,
    bucket: str,
    prefix: str,
    *,
    retry_attempts: int = DEFAULT_S3_RETRY_ATTEMPTS,
    retry_base_delay: float = DEFAULT_S3_RETRY_BASE_DELAY,
    sleeper: Callable[[float], None] = time.sleep,
) -> set[str]:
    def _load() -> set[str]:
        keys: set[str] = set()
        paginator = s3_client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                keys.add(obj["Key"])
        return keys

    return call_s3_with_retry(
        _load,
        attempts=retry_attempts,
        base_delay=retry_base_delay,
        sleeper=sleeper,
    )


def sync_r2_date_to_s3(
    r2_client: Any,
    minio_client: Any,
    r2_bucket: str,
    bucket_bronze: str,
    date_str: str,
    max_workers: int = 16,
    retry_attempts: int = DEFAULT_S3_RETRY_ATTEMPTS,
    retry_base_delay: float = DEFAULT_S3_RETRY_BASE_DELAY,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Threaded incremental copy of `YYYYMMDD/*.log.gz` from R2 into `cloudflare_http/YYYYMMDD/`."""
    _ensure_bucket(minio_client, bucket_bronze)
    r2_prefix = f"{date_str}/"
    minio_prefix = f"cloudflare_http/{date_str}/"

    r2_keys = {
        k
        for k in _list_keys(
            r2_client,
            r2_bucket,
            r2_prefix,
            retry_attempts=retry_attempts,
            retry_base_delay=retry_base_delay,
            sleeper=sleeper,
        )
        if k.endswith(".log.gz")
    }
    existing_minio = _list_keys(
        minio_client,
        bucket_bronze,
        minio_prefix,
        retry_attempts=retry_attempts,
        retry_base_delay=retry_base_delay,
        sleeper=sleeper,
    )

    pending = [k for k in sorted(r2_keys) if f"{minio_prefix}{k.split('/', 1)[-1]}" not in existing_minio]

    def _copy_one(key: str) -> int:
        dst_key = f"{minio_prefix}{key.split('/', 1)[-1]}"
        body = call_s3_with_retry(
            lambda: r2_client.get_object(Bucket=r2_bucket, Key=key)["Body"].read(),
            attempts=retry_attempts,
            base_delay=retry_base_delay,
            sleeper=sleeper,
        )
        call_s3_with_retry(
            lambda: minio_client.put_object(Bucket=bucket_bronze, Key=dst_key, Body=body),
            attempts=retry_attempts,
            base_delay=retry_base_delay,
            sleeper=sleeper,
        )
        return 1

    copied = 0
    if pending:
        workers = min(max_workers, max(1, len(pending)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_copy_one, k) for k in pending]
            for fut in as_completed(futures):
                copied += fut.result()

    skipped = len(r2_keys) - len(pending)
    return {"date": date_str, "r2_files": len(r2_keys), "r2_total": len(r2_keys), "copied": copied, "skipped": skipped}


def sync_date(date_str: str, settings: Settings | None = None, max_workers: int = 16) -> dict[str, Any]:
    """Sync all `.log.gz` objects for `YYYYMMDD` from R2 to MinIO Bronze."""
    cfg = settings or load_settings()
    r2 = boto3.client(
        "s3",
        endpoint_url=cfg.r2_endpoint_url,
        aws_access_key_id=cfg.r2_access_key_id,
        aws_secret_access_key=cfg.r2_secret_access_key,
        region_name="auto",
    )
    minio = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )
    return sync_r2_date_to_s3(
        r2_client=r2,
        minio_client=minio,
        r2_bucket=cfg.r2_bucket,
        bucket_bronze=cfg.minio_bucket_bronze,
        date_str=date_str,
        max_workers=max_workers,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync Cloudflare R2 logs to MinIO Bronze.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = sync_date(args.date)
    print(f"Sync R2 -> MinIO Bronze ({args.date}): {result}")


if __name__ == "__main__":
    main()
