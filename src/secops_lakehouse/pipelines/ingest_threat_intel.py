"""Phase 1 (Idea 1): Ingest open-source Threat Intelligence feeds into MinIO Parquet.

Feeds:
- FireHOL level1 & level2 (IPv4 CIDRs / IPs)
- Abuse.ch Feodo Tracker (botnet C2 IPs)
"""

from __future__ import annotations

import ipaddress
import tempfile
from datetime import datetime, timezone
from pathlib import Path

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


def parse_netset_lines(lines: list[str], source: str, ingested_at: str) -> list[dict]:
    """Parse FireHOL .netset/.ipset lines into dual-stack (IPv4 + IPv6) CIDR records."""
    records: list[dict] = []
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


def parse_plain_ip_lines(lines: list[str], source: str, category: str, ingested_at: str) -> list[dict]:
    """Parse plain newline-delimited IP lists (e.g. Feodo Tracker)."""
    records: list[dict] = []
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
                "ip_int": int(ip) if ip.version == 4 else None,
                "source": source,
                "category": category,
                "ingested_at_utc": ingested_at,
            }
        )
    return records


def _download_lines(url: str, timeout: int = 30) -> list[str]:
    resp = requests.get(url, timeout=timeout, headers={"User-Agent": "secops-lakehouse/0.1"})
    resp.raise_for_status()
    return resp.text.splitlines()


def run(settings: Settings | None = None) -> dict[str, int]:
    cfg = settings or load_settings()
    ingested_at = datetime.now(timezone.utc).isoformat()

    cidr_rows: list[dict] = []
    for name, url in FIREHOL_FEEDS.items():
        cidr_rows.extend(parse_netset_lines(_download_lines(url), source=name, ingested_at=ingested_at))

    ip_rows: list[dict] = []
    for name, url in ABUSECH_FEEDS.items():
        ip_rows.extend(
            parse_plain_ip_lines(_download_lines(url), source=name, category="botnet_c2", ingested_at=ingested_at)
        )

    s3 = boto3.client(
        "s3",
        endpoint_url=cfg.minio_endpoint_url,
        aws_access_key_id=cfg.minio_access_key_id,
        aws_secret_access_key=cfg.minio_secret_access_key,
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        cidr_path = tmp_dir / "iocs_cidr.parquet"
        pq.write_table(pa.Table.from_pylist(cidr_rows), cidr_path, compression="zstd")
        s3.upload_file(str(cidr_path), cfg.minio_bucket_threat_intel, "latest/iocs_cidr.parquet")

        ip_path = tmp_dir / "iocs_ip.parquet"
        pq.write_table(pa.Table.from_pylist(ip_rows), ip_path, compression="zstd")
        s3.upload_file(str(ip_path), cfg.minio_bucket_threat_intel, "latest/iocs_ip.parquet")

    return {"cidr_count": len(cidr_rows), "ip_count": len(ip_rows)}


if __name__ == "__main__":
    stats = run()
    print(f"Threat Intel ingested successfully: {stats}")
