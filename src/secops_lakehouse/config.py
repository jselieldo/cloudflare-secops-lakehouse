"""Configuration loader using environment variables (never hardcode secrets)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    # Cloudflare R2 (source - read-only)
    r2_endpoint_url: str
    r2_access_key_id: str
    r2_secret_access_key: str
    r2_bucket: str

    # MinIO (local lakehouse)
    minio_endpoint_url: str
    minio_access_key_id: str
    minio_secret_access_key: str
    minio_bucket_bronze: str
    minio_bucket_silver: str
    minio_bucket_gold: str
    minio_bucket_threat_intel: str

    # Grafana Loki (backend logs)
    loki_url: str
    loki_crm_query: str

    # Local staging directory
    local_work_dir: Path


def load_settings(env_file: str | None = None) -> Settings:
    load_dotenv(dotenv_path=env_file)
    return Settings(
        r2_endpoint_url=os.getenv("R2_ENDPOINT_URL", ""),
        r2_access_key_id=os.getenv("R2_ACCESS_KEY_ID", ""),
        r2_secret_access_key=os.getenv("R2_SECRET_ACCESS_KEY", ""),
        r2_bucket=os.getenv("R2_BUCKET", "cloudflare-http-logs"),
        minio_endpoint_url=os.getenv("MINIO_ENDPOINT_URL", "http://localhost:9000"),
        minio_access_key_id=os.getenv("MINIO_ACCESS_KEY_ID", ""),
        minio_secret_access_key=os.getenv("MINIO_SECRET_ACCESS_KEY", ""),
        minio_bucket_bronze=os.getenv("MINIO_BUCKET_BRONZE", "secops-bronze"),
        minio_bucket_silver=os.getenv("MINIO_BUCKET_SILVER", "secops-silver"),
        minio_bucket_gold=os.getenv("MINIO_BUCKET_GOLD", "secops-gold"),
        minio_bucket_threat_intel=os.getenv("MINIO_BUCKET_THREAT_INTEL", "secops-threat-intel"),
        loki_url=os.getenv("LOKI_URL", "http://localhost:3100").rstrip("/"),
        loki_crm_query=os.getenv("LOKI_CRM_QUERY", '{job="nestjs-app",service="crm-backend"}'),
        local_work_dir=Path(os.getenv("LOCAL_WORK_DIR", "./demo_data")),
    )
