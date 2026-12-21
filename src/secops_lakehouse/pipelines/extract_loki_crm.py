"""Phase 1 (Idea 2b): Extract `nest-api-crm` HTTP logs from Grafana Loki to MinIO Bronze.

Extracts `cfRay` / `correlationId` / `requestId` / `cf:...` (normalized to 16-char `ray_id`),
`userId`, `accountId`, `route`, `method`, `statusCode`, and `responseTimeMs` so Silver and the
15-minute detector can JOIN Cloudflare edge logs with authenticated user identities.

Includes intra-slice nanosecond pagination so busy slices (>= `limit` lines) never silently drop logs.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import boto3
import pyarrow as pa
import pyarrow.parquet as pq
import requests

from secops_lakehouse.config import Settings, load_settings

CF_RAY_RE = re.compile(r"cf:([a-fA-F0-9]+)(?:-[A-Z0-9]+)?")

# Loki rejects pages above max_entries_limit_per_query (5000) and a full 5000-line
# page exceeds this cluster's 1-minute query_timeout. 2000 keeps each request
# inside that budget; pagination still covers busy slices.
DEFAULT_LOKI_PAGE_LIMIT = 2000


def normalize_ray_id(raw_cf: str | None) -> str | None:
    """Strip Cloudflare PoP suffix (e.g. `a691f49c8f1d3002-GRU` -> `a691f49c8f1d3002`)."""
    if not raw_cf:
        return None
    cleaned = str(raw_cf).strip()
    if "-" in cleaned:
        cleaned = cleaned.split("-", 1)[0]
    return cleaned.lower() or None


def parse_nestjs_http_line(ts_ns: str, line: str) -> dict[str, Any] | None:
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
        "app_route": payload.get("route"),
        "method": payload.get("method") or payload.get("httpMethod"),
        "status_code": payload.get("statusCode"),
        "response_time_ms": payload.get("responseTimeMs"),
    }


def fetch_loki_window_with_status(
    loki_url: str,
    query: str,
    start_dt: datetime,
    end_dt: datetime,
    limit: int = DEFAULT_LOKI_PAGE_LIMIT,
    slice_minutes: int = 30,
    headers: dict[str, str] | None = None,
    timeout: int = 90,
    max_pages_per_slice: int = 50,
    check_ready: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Query Loki range API in slices with intra-slice nanosecond pagination.

    Returns `(rows, meta)` where `meta` contains:
    - `loki_available` (`bool`)
    - `loki_truncated` (`bool`): True if any slice hit `max_pages_per_slice`, failed after retry,
      or could not advance past `limit` identical-nanosecond lines.
    - `failed_slices` (`int`)
    - `pages_fetched` (`int`)
    """
    base_url = loki_url.rstrip("/")
    req_headers = headers or {}

    started = time.perf_counter()
    if check_ready:
        try:
            ready_resp = requests.get(f"{base_url}/ready", headers=req_headers, timeout=5)
            ready_resp.raise_for_status()
        except Exception as exc:
            return [], {
                "loki_available": False,
                "loki_truncated": False,
                "failed_slices": 0,
                "pages_fetched": 0,
                "elapsed_seconds": round(time.perf_counter() - started, 3),
                "error": str(exc),
            }

    rows: list[dict[str, Any]] = []
    seen_entries: set[tuple[str, str]] = set()
    truncated = False
    failed_slices = 0
    pages_fetched = 0
    total_slices = 0

    cursor = start_dt
    step = timedelta(minutes=max(1, slice_minutes))

    while cursor < end_dt:
        total_slices += 1
        slice_end = min(cursor + step, end_dt)
        page_start_ns = int(cursor.timestamp() * 1_000_000_000)
        slice_end_ns = int(slice_end.timestamp() * 1_000_000_000)

        page_num = 0
        while page_start_ns < slice_end_ns and page_num < max_pages_per_slice:
            page_num += 1
            resp = None
            last_exc: Exception | None = None
            for attempt in range(2):
                try:
                    resp = requests.get(
                        f"{base_url}/loki/api/v1/query_range",
                        headers=req_headers,
                        params={
                            "query": query,
                            "start": str(page_start_ns),
                            "end": str(slice_end_ns),
                            "limit": str(limit),
                            "direction": "forward",
                        },
                        timeout=timeout,
                    )
                    resp.raise_for_status()
                    break
                except Exception as exc:
                    last_exc = exc
                    resp = None
                    if attempt == 1:
                        failed_slices += 1
                        truncated = True

            if resp is None:
                if total_slices == 1 and pages_fetched == 0 and cursor + step >= end_dt:
                    return [], {
                        "loki_available": False,
                        "loki_truncated": True,
                        "failed_slices": failed_slices,
                        "pages_fetched": pages_fetched,
                        "elapsed_seconds": round(time.perf_counter() - started, 3),
                        "error": str(last_exc) if last_exc else "query_failed",
                    }
                break

            pages_fetched += 1
            data = resp.json().get("data", {}).get("result", [])
            raw_count = 0
            new_in_page = 0
            max_ts_ns = page_start_ns

            for stream in data:
                for ts_ns, line in stream.get("values", []):
                    raw_count += 1
                    ts_int = int(ts_ns)
                    if ts_int > max_ts_ns:
                        max_ts_ns = ts_int
                    entry_key = (ts_ns, line)
                    if entry_key in seen_entries:
                        continue
                    seen_entries.add(entry_key)
                    new_in_page += 1
                    parsed = parse_nestjs_http_line(ts_ns, line)
                    if parsed and parsed["ray_id"]:
                        rows.append(parsed)

            if raw_count < limit:
                break

            # Full page returned (`raw_count >= limit`): advance start timestamp to fetch remainder
            if max_ts_ns > page_start_ns:
                # Re-include max_ts_ns so same-nanosecond boundary events aren't missed (seen_entries deduplicates)
                page_start_ns = max_ts_ns if new_in_page > 0 else max_ts_ns + 1
            else:
                if new_in_page == 0:
                    # Entire page had identical nanosecond timestamp >= limit lines; cannot split further
                    truncated = True
                    break
                page_start_ns = max_ts_ns + 1
        else:
            if page_start_ns < slice_end_ns:
                truncated = True

        cursor = slice_end

    loki_available = pages_fetched > 0 or failed_slices == 0
    return rows, {
        "loki_available": loki_available,
        "loki_truncated": truncated,
        "failed_slices": failed_slices,
        "pages_fetched": pages_fetched,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }


def fetch_loki_window(
    loki_url: str,
    query: str,
    start_dt: datetime,
    end_dt: datetime,
    limit: int = DEFAULT_LOKI_PAGE_LIMIT,
    slice_minutes: int = 60,
) -> list[dict[str, Any]]:
    """Query Loki range API with automatic intra-slice pagination."""
    rows, meta = fetch_loki_window_with_status(
        loki_url=loki_url,
        query=query,
        start_dt=start_dt,
        end_dt=end_dt,
        limit=limit,
        slice_minutes=slice_minutes,
    )
    if not meta["loki_available"]:
        raise RuntimeError(f"Loki unavailable at {loki_url}: {meta.get('error', 'unknown error')}")
    return rows


def extract_loki_to_s3(
    s3_client: Any,
    bucket_bronze: str,
    date_str: str,
    loki_url: str,
    loki_query: str,
    headers: dict[str, str] | None = None,
    limit: int = DEFAULT_LOKI_PAGE_LIMIT,
    slice_minutes: int = 30,
    timeout: int = 90,
) -> dict[str, Any]:
    """Extract a full UTC day of Loki CRM logs into `s3://<bronze>/loki_crm/dt=YYYYMMDD/part-000.parquet`."""
    start_dt = datetime.strptime(date_str, "%Y%m%d").replace(tzinfo=timezone.utc)
    end_dt = start_dt + timedelta(days=1)

    rows, meta = fetch_loki_window_with_status(
        loki_url=loki_url,
        query=loki_query,
        start_dt=start_dt,
        end_dt=end_dt,
        limit=limit,
        slice_minutes=slice_minutes,
        headers=headers,
        timeout=timeout,
        check_ready=True,
    )

    dedup_rows: list[dict[str, Any]] = []
    seen_rays: set[str] = set()
    for r in rows:
        rid = r.get("ray_id")
        if rid and rid not in seen_rays:
            seen_rays.add(rid)
            dedup_rows.append(r)

    if dedup_rows:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / f"loki_crm_{date_str}.parquet"
            pq.write_table(pa.Table.from_pylist(dedup_rows), out_path, compression="zstd")
            s3_client.upload_file(str(out_path), bucket_bronze, f"loki_crm/dt={date_str}/part-000.parquet")

    return {
        "date": date_str,
        "loki_rows": len(dedup_rows),
        "loki_available": meta["loki_available"],
        "loki_truncated": meta["loki_truncated"],
        "failed_slices": meta["failed_slices"],
        "pages_fetched": meta.get("pages_fetched", 0),
        "elapsed_seconds": meta.get("elapsed_seconds", 0),
    }


def run(date_str: str, settings: Settings | None = None) -> dict[str, Any]:
    cfg = settings or load_settings()
    s3 = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )
    res = extract_loki_to_s3(
        s3_client=s3,
        bucket_bronze=cfg.minio_bucket_bronze,
        date_str=date_str,
        loki_url=cfg.loki_url,
        loki_query=cfg.loki_crm_query,
    )
    return {"rows_extracted": res["loki_rows"], **res}


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract nest-api-crm logs from Loki to MinIO Bronze.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = run(args.date)
    print(f"Loki -> MinIO Bronze ({args.date}): {result}")


if __name__ == "__main__":
    main()
