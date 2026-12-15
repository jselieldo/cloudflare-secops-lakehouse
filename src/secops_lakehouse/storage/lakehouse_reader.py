"""Read-only Lakehouse loader supporting Local Parquet and Live MinIO/S3 via DuckDB httpfs.

Uses DuckDB `CREATE SECRET` (no credentials interpolated into SQL queries) and strict
`YYYYMMDD` partition filtering so the production dashboard only scans the requested window.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
import duckdb
import pandas as pd

DATE_RE = re.compile(r"dt=(\d{8})/")


@dataclass(frozen=True)
class S3LakehouseConfig:
    endpoint: str
    access_key: str
    secret_key: str
    bucket_silver: str = "secops-silver"
    bucket_gold: str = "secops-gold"
    secure: bool = False
    region: str = "us-east-1"

    @classmethod
    def from_env(cls) -> S3LakehouseConfig | None:
        endpoint = os.getenv("MINIO_ENDPOINT", "").strip()
        access_key = os.getenv("MINIO_ACCESS_KEY", "").strip()
        secret_key = os.getenv("MINIO_SECRET_KEY", "").strip()
        if not (endpoint and access_key and secret_key):
            return None
        return cls(
            endpoint=endpoint,
            access_key=access_key,
            secret_key=secret_key,
            bucket_silver=os.getenv("MINIO_BUCKET_SILVER", "secops-silver").strip(),
            bucket_gold=os.getenv("MINIO_BUCKET_GOLD", "secops-gold").strip(),
            secure=os.getenv("MINIO_SECURE", "false").strip().lower() in {"1", "true", "yes"},
            region=os.getenv("MINIO_REGION", "us-east-1").strip() or "us-east-1",
        )

    @property
    def endpoint_host(self) -> str:
        return self.endpoint.replace("https://", "").replace("http://", "").rstrip("/")

    @property
    def endpoint_url(self) -> str:
        if self.endpoint.startswith(("http://", "https://")):
            return self.endpoint.rstrip("/")
        scheme = "https" if self.secure else "http"
        return f"{scheme}://{self.endpoint_host}"


def configure_duckdb_s3(con: duckdb.DuckDBPyConnection, cfg: S3LakehouseConfig) -> duckdb.DuckDBPyConnection:
    """Configure DuckDB httpfs with a scoped S3 SECRET for MinIO/R2."""
    con.execute("INSTALL httpfs; LOAD httpfs;")
    # Escape single quotes defensively in case a secret contains one
    esc = lambda s: s.replace("'", "''")  # noqa: E731
    use_ssl = "true" if cfg.secure else "false"
    con.execute(
        f"""
        CREATE OR REPLACE SECRET secops_s3 (
            TYPE S3,
            KEY_ID '{esc(cfg.access_key)}',
            SECRET '{esc(cfg.secret_key)}',
            REGION '{esc(cfg.region)}',
            ENDPOINT '{esc(cfg.endpoint_host)}',
            URL_STYLE 'path',
            USE_SSL {use_ssl}
        );
        """
    )
    return con


def _make_boto_client(cfg: S3LakehouseConfig):
    return boto3.client(
        "s3",
        endpoint_url=cfg.endpoint_url,
        aws_access_key_id=cfg.access_key,
        aws_secret_access_key=cfg.secret_key,
        region_name=cfg.region,
    )


def list_recent_partition_uris(
    cfg: S3LakehouseConfig,
    bucket: str,
    prefix: str,
    suffix: str,
    lookback_days: int = 7,
) -> list[str]:
    """List `s3://bucket/key` URIs inside `dt=YYYYMMDD/` partitions within the last `lookback_days`."""
    client = _make_boto_client(cfg)
    cutoff_date = (datetime.now(timezone.utc) - timedelta(days=max(lookback_days - 1, 0))).strftime("%Y%m%d")

    uris: list[str] = []
    paginator = client.get_paginator("list_objects_v2")
    try:
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(suffix):
                    continue
                m = DATE_RE.search(key)
                if m and m.group(1) < cutoff_date:
                    continue
                uris.append(f"s3://{bucket}/{key}")
    except Exception:
        return []
    return sorted(uris)


def load_s3_alerts(cfg: S3LakehouseConfig, lookback_days: int = 7) -> list[dict[str, Any]]:
    """Read persisted Phase-2 JSON/JSONL alert files from `s3://<gold>/alerts/dt=YYYYMMDD/`."""
    client = _make_boto_client(cfg)
    cutoff_date = (datetime.now(timezone.utc) - timedelta(days=max(lookback_days - 1, 0))).strftime("%Y%m%d")

    alerts: list[dict[str, Any]] = []
    paginator = client.get_paginator("list_objects_v2")
    try:
        for page in paginator.paginate(Bucket=cfg.bucket_gold, Prefix="alerts/"):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith((".json", ".jsonl")):
                    continue
                m = DATE_RE.search(key)
                if m and m.group(1) < cutoff_date:
                    continue
                raw = client.get_object(Bucket=cfg.bucket_gold, Key=key)["Body"].read().decode("utf-8")
                if key.endswith(".jsonl"):
                    for line in raw.splitlines():
                        line = line.strip()
                        if line:
                            alerts.append(json.loads(line))
                else:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        alerts.extend(parsed)
                    elif isinstance(parsed, dict):
                        alerts.append(parsed)
    except Exception:
        return []

    # Sort newest first
    alerts.sort(key=lambda a: str(a.get("detected_at_utc", "")), reverse=True)
    return alerts


def load_s3_quality_report(cfg: S3LakehouseConfig) -> dict[str, Any]:
    """Read the latest `quality_report.json` from `s3://<gold>/quality/` if present."""
    client = _make_boto_client(cfg)
    try:
        resp = client.list_objects_v2(Bucket=cfg.bucket_gold, Prefix="quality/")
        keys = sorted(obj["Key"] for obj in resp.get("Contents", []) if obj["Key"].endswith(".json"))
        if not keys:
            return {}
        raw = client.get_object(Bucket=cfg.bucket_gold, Key=keys[-1])["Body"].read().decode("utf-8")
        return json.loads(raw)
    except Exception:
        return {}


def build_parquet_source_sql(paths: str | list[str]) -> str:
    """Return a DuckDB `read_parquet(...)` expression for a glob string or explicit list of URIs."""
    if isinstance(paths, str):
        safe = paths.replace("'", "''")
        return f"read_parquet('{safe}', union_by_name=true)"
    if not paths:
        raise ValueError("No Parquet paths provided")
    escaped = ", ".join("'" + p.replace("'", "''") + "'" for p in paths)
    return f"read_parquet([{escaped}], union_by_name=true)"


def load_s3_dataframe(con: duckdb.DuckDBPyConnection, uris: list[str]) -> pd.DataFrame:
    """Load a list of S3 Parquet URIs into a Pandas DataFrame via DuckDB."""
    if not uris:
        return pd.DataFrame()
    src = build_parquet_source_sql(uris)
    return con.execute(f"SELECT * FROM {src}").df()
