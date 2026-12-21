"""Configuration loader using environment variables (never hardcode secrets).

Supports both `MINIO_ENDPOINT_URL` / `MINIO_ACCESS_KEY_ID` / `MINIO_SECRET_ACCESS_KEY`
and dashboard aliases `MINIO_ENDPOINT` / `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _first_env(*names: str, default: str = "") -> str:
    for name in names:
        val = os.getenv(name, "").strip()
        if val:
            return val
    return default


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


def load_settings(env_file: str | Path | None = None) -> Settings:
    target_env = Path(env_file) if env_file is not None else (Path.cwd() / ".env")
    if target_env.is_file():
        load_dotenv(dotenv_path=target_env)
    raw_minio_ep = _first_env("MINIO_ENDPOINT_URL", "MINIO_ENDPOINT", default="http://localhost:9000")
    if not raw_minio_ep.startswith(("http://", "https://")):
        secure = os.getenv("MINIO_SECURE", "false").strip().lower() in {"1", "true", "yes"}
        raw_minio_ep = f"{'https' if secure else 'http'}://{raw_minio_ep}"

    return Settings(
        r2_endpoint_url=_first_env("R2_ENDPOINT_URL", default=""),
        r2_access_key_id=_first_env("R2_ACCESS_KEY_ID", default=""),
        r2_secret_access_key=_first_env("R2_SECRET_ACCESS_KEY", default=""),
        r2_bucket=_first_env("R2_BUCKET", "SECOPS_R2_BUCKET", default="cloudflare-http-logs"),
        minio_endpoint_url=raw_minio_ep.rstrip("/"),
        minio_access_key_id=_first_env("MINIO_ACCESS_KEY_ID", "MINIO_ACCESS_KEY", default=""),
        minio_secret_access_key=_first_env("MINIO_SECRET_ACCESS_KEY", "MINIO_SECRET_KEY", default=""),
        minio_bucket_bronze=_first_env("MINIO_BUCKET_BRONZE", "SECOPS_BUCKET_BRONZE", default="secops-bronze"),
        minio_bucket_silver=_first_env("MINIO_BUCKET_SILVER", "SECOPS_BUCKET_SILVER", default="secops-silver"),
        minio_bucket_gold=_first_env("MINIO_BUCKET_GOLD", "SECOPS_BUCKET_GOLD", default="secops-gold"),
        minio_bucket_threat_intel=_first_env(
            "MINIO_BUCKET_THREAT_INTEL", "SECOPS_BUCKET_THREAT_INTEL", default="secops-threat-intel"
        ),
        loki_url=_first_env("LOKI_URL", default="http://localhost:3100").rstrip("/"),
        loki_crm_query=_first_env("LOKI_CRM_QUERY", default='{job="nestjs-app",service="crm-backend"}'),
        local_work_dir=Path(_first_env("LOCAL_WORK_DIR", default="./demo_data")),
    )
