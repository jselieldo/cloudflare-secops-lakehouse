"""Phase 1 (Idea 1): Ingest open-source Threat Intelligence feeds into MinIO Parquet (Dual-Stack IPv4 + IPv6).

Feeds:
- FireHOL level1 & level2 (IPv4/IPv6 CIDRs / IPs)
- Abuse.ch Feodo Tracker (botnet C2 IPs)
"""

from __future__ import annotations

import hashlib
import ipaddress
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
import pyarrow as pa
import pyarrow.parquet as pq
import requests

from secops_lakehouse.config import Settings, load_settings

FIREHOL_FEEDS = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "firehol_level2": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
}

ABUSECH_FEEDS = {
    "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}


def _ensure_bucket(s3_client: Any, bucket: str) -> None:
    try:
        s3_client.head_bucket(Bucket=bucket)
    except Exception:
        s3_client.create_bucket(Bucket=bucket)


def parse_netset_lines(lines: list[str], source: str, ingested_at: str) -> list[dict[str, Any]]:
    """Parse FireHOL .netset/.ipset lines into dual-stack (IPv4 + IPv6) CIDR records."""
    records: list[dict[str, Any]] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        records.append(
            {
                "cidr": str(net),
                "ip_version": net.version,
                "ip_start_int": int(net.network_address) if net.version == 4 else None,
                "ip_end_int": int(net.broadcast_address) if net.version == 4 else None,
                "source": source,
                "ingested_at_utc": ingested_at,
            }
        )
    return records


def parse_plain_ip_lines(lines: list[str], source: str, category: str, ingested_at: str) -> list[dict[str, Any]]:
    """Parse plain newline-delimited IP lists (IPv4 + IPv6, e.g. Feodo Tracker)."""
    records: list[dict[str, Any]] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ip = ipaddress.ip_address(line)
        except ValueError:
            continue
        records.append(
            {
                "ip": str(ip),
                "ip_version": ip.version,
                "ip_int": int(ip) if ip.version == 4 else None,
                "source": source,
                "category": category,
                "ingested_at_utc": ingested_at,
            }
        )
    return records


def _download_lines(url: str, timeout: int = 30) -> list[str]:
    resp = requests.get(url, timeout=timeout, headers={"User-Agent": "secops-lakehouse/1.0"})
    resp.raise_for_status()
    return resp.text.splitlines()


def ingest_threat_intel_to_s3(
    s3_client: Any,
    bucket_threat_intel: str,
    now: datetime | None = None,
    downloader=_download_lines,
) -> dict[str, Any]:
    """Download dual-stack Threat Intel feeds and upload Parquet files to MinIO."""
    ts = now or datetime.now(timezone.utc)
    ingested_at = ts.isoformat()

    cidr_rows: list[dict[str, Any]] = []
    for name, url in FIREHOL_FEEDS.items():
        cidr_rows.extend(parse_netset_lines(downloader(url), source=name, ingested_at=ingested_at))

    ip_rows: list[dict[str, Any]] = []
    for name, url in ABUSECH_FEEDS.items():
        ip_rows.extend(parse_plain_ip_lines(downloader(url), source=name, category="botnet_c2", ingested_at=ingested_at))

    if not cidr_rows:
        raise ValueError("Threat Intel CIDR feed download returned 0 valid CIDRs; refusing to overwrite latest/")

    _ensure_bucket(s3_client, bucket_threat_intel)
    date_str = ts.strftime("%Y%m%d")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        cidr_path = tmp_dir / "iocs_cidr.parquet"
        pq.write_table(pa.Table.from_pylist(cidr_rows), cidr_path, compression="zstd")
        cidr_bytes = cidr_path.read_bytes()
        cidr_sha = hashlib.sha256(cidr_bytes).hexdigest()
        for key in ("latest/iocs_cidr.parquet", f"dt={date_str}/iocs_cidr.parquet"):
            s3_client.upload_file(str(cidr_path), bucket_threat_intel, key)
            s3_client.put_object(
                Bucket=bucket_threat_intel,
                Key=f"{key}.sha256",
                Body=f"{cidr_sha}  {Path(key).name}\n".encode("utf-8"),
            )

        ip_path = tmp_dir / "iocs_ip.parquet"
        ip_schema = pa.schema(
            [
                ("ip", pa.string()),
                ("ip_version", pa.int64()),
                ("ip_int", pa.int64()),
                ("source", pa.string()),
                ("category", pa.string()),
                ("ingested_at_utc", pa.string()),
            ]
        )
        ip_tbl = pa.Table.from_pylist(ip_rows, schema=ip_schema) if ip_rows else pa.Table.from_pylist([], schema=ip_schema)
        pq.write_table(ip_tbl, ip_path, compression="zstd")
        ip_sha = hashlib.sha256(ip_path.read_bytes()).hexdigest()
        for key in ("latest/iocs_ip.parquet", f"dt={date_str}/iocs_ip.parquet"):
            s3_client.upload_file(str(ip_path), bucket_threat_intel, key)
            s3_client.put_object(
                Bucket=bucket_threat_intel,
                Key=f"{key}.sha256",
                Body=f"{ip_sha}  {Path(key).name}\n".encode("utf-8"),
            )

    return {
        "cidr_count": len(cidr_rows),
        "ip_count": len(ip_rows),
        "ingested_at_utc": ingested_at,
        "cidr_sha256": cidr_sha,
        "ip_sha256": ip_sha,
    }


def run(settings: Settings | None = None) -> dict[str, Any]:
    cfg = settings or load_settings()
    s3 = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )
    return ingest_threat_intel_to_s3(s3_client=s3, bucket_threat_intel=cfg.minio_bucket_threat_intel)


if __name__ == "__main__":
    stats = run()
    print(f"Threat Intel ingested successfully: {stats}")
