"""Phase 1 (Idea 2b): Extract `nest-api-crm` HTTP logs from Grafana Loki to MinIO Bronze.

Extracts `cf` (normalized to 16-char `ray_id`), `userId`, `accountId`, `route`,
`method`, `statusCode`, and `responseTimeMs` so Silver can JOIN Cloudflare edge
logs with authenticated CRM user identities.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pyarrow as pa
import pyarrow.parquet as pq
import requests

from secops_lakehouse.config import Settings, load_settings

CF_RAY_RE = re.compile(r"cf:([a-fA-F0-9]+)(?:-[A-Z0-9]+)?")


def normalize_ray_id(raw_cf: str | None) -> str | None:
    """Strip Cloudflare PoP suffix (e.g. `a691f49c8f1d3002-GRU` -> `a691f49c8f1d3002`)."""
    if not raw_cf:
        return None
    cleaned = raw_cf.strip()
    if "-" in cleaned:
        cleaned = cleaned.split("-", 1)[0]
    return cleaned.lower() or None


def parse_nestjs_http_line(ts_ns: str, line: str) -> dict | None:
    """Parse a structured `nest-api-crm` HTTP response log line."""
    if '"event":"http.response"' not in line:
        return None

    json_start = line.find("{")
    if json_start == -1:
        return None
    try:
        payload = json.loads(line[json_start:])
    except json.JSONDecodeError:
        return None

    raw_ray = payload.get("cfRay") or payload.get("correlationId") or payload.get("requestId")
    if not raw_ray:
        ray_match = CF_RAY_RE.search(line)
        raw_ray = ray_match.group(1) if ray_match else None
    ray_id = normalize_ray_id(raw_ray)

    ts_sec = int(ts_ns) / 1_000_000_000
    ts_utc = datetime.fromtimestamp(ts_sec, tz=timezone.utc).isoformat()

    return {
        "ts_utc": ts_utc,
        "ray_id": ray_id,
        "user_id": payload.get("userId"),
        "account_id": payload.get("accountId"),
        "route": payload.get("route"),
        "method": payload.get("method") or payload.get("httpMethod"),
        "status_code": payload.get("statusCode"),
        "response_time_ms": payload.get("responseTimeMs"),
    }


def fetch_loki_window(loki_url: str, query: str, start_dt: datetime, end_dt: datetime, limit: int = 5000) -> list[dict]:
    """Query Loki range API in 1-hour slices to stay safely under per-query limits."""
    rows: list[dict] = []
    cursor = start_dt
    while cursor < end_dt:
        slice_end = min(cursor + timedelta(hours=1), end_dt)
        resp = requests.get(
            f"{loki_url}/loki/api/v1/query_range",
            params={
                "query": query,
                "start": str(int(cursor.timestamp() * 1_000_000_000)),
                "end": str(int(slice_end.timestamp() * 1_000_000_000)),
                "limit": str(limit),
                "direction": "forward",
            },
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("result", [])
        for stream in data:
            for ts_ns, line in stream.get("values", []):
                parsed = parse_nestjs_http_line(ts_ns, line)
                if parsed and parsed["ray_id"]:
                    rows.append(parsed)
        cursor = slice_end
    return rows


def run(date_str: str, settings: Settings | None = None) -> dict[str, int]:
    cfg = settings or load_settings()
    start_dt = datetime.strptime(date_str, "%Y%m%d").replace(tzinfo=timezone.utc)
    end_dt = start_dt + timedelta(days=1)

    rows = fetch_loki_window(cfg.loki_url, cfg.loki_crm_query, start_dt, end_dt)
    if not rows:
        return {"rows_extracted": 0}

    s3 = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / f"loki_crm_{date_str}.parquet"
        pq.write_table(pa.Table.from_pylist(rows), out_path, compression="zstd")
        s3.upload_file(str(out_path), cfg.minio_bucket_bronze, f"loki_crm/dt={date_str}/part-000.parquet")

    return {"rows_extracted": len(rows)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract nest-api-crm logs from Loki to MinIO Bronze.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = run(args.date)
    print(f"Loki -> MinIO Bronze ({args.date}): {result}")


if __name__ == "__main__":
    main()
