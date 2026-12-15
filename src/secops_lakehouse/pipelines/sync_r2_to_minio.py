"""Phase 1 (Idea 2a): Incremental S3->S3 sync from Cloudflare R2 to MinIO Bronze.

Copies only missing `.log.gz` files for a given UTC date (`YYYYMMDD`) so it is
safe to run repeatedly (idempotent) with zero R2 egress cost.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone

import boto3

from secops_lakehouse.config import Settings, load_settings


def _list_keys(s3_client, bucket: str, prefix: str) -> set[str]:
    keys: set[str] = set()
    paginator = s3_client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            keys.add(obj["Key"])
    return keys


def sync_date(date_str: str, settings: Settings | None = None) -> dict[str, int]:
    """Sync all `.log.gz` objects for `YYYYMMDD` from R2 to MinIO Bronze."""
    cfg = settings or load_settings()
    r2_prefix = f"{date_str}/"
    minio_prefix = f"cloudflare_http/{date_str}/"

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

    r2_keys = {k for k in _list_keys(r2, cfg.r2_bucket, r2_prefix) if k.endswith(".log.gz")}
    existing_minio = _list_keys(minio, cfg.minio_bucket_bronze, minio_prefix)

    copied = 0
    skipped = 0
    for r2_key in sorted(r2_keys):
        filename = r2_key.split("/", 1)[-1]
        dst_key = f"{minio_prefix}{filename}"
        if dst_key in existing_minio:
            skipped += 1
            continue
        body = r2.get_object(Bucket=cfg.r2_bucket, Key=r2_key)["Body"].read()
        minio.put_object(Bucket=cfg.minio_bucket_bronze, Key=dst_key, Body=body)
        copied += 1

    return {"r2_total": len(r2_keys), "copied": copied, "skipped": skipped}


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync Cloudflare R2 logs to MinIO Bronze.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = sync_date(args.date)
    print(f"Sync R2 -> MinIO Bronze ({args.date}): {result}")


if __name__ == "__main__":
    main()
