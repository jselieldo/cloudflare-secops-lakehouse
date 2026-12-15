"""Airflow 3.3.1 DAG — Fase 1 do Cloudflare SecOps Lakehouse.

Compatível com os pacotes já instalados na imagem `apache/airflow:3.3.1` da `vps-oci-dev`
(`boto3`, `pyarrow`, `pandas`, `requests`, `apache-airflow-providers-amazon`), sem
exigir rebuild da imagem.

Pré-requisitos no Airflow (Admin -> Connections):
- `cloudflare_r2` (Amazon Web Services):
    - AWS Access Key ID / Secret Access Key: token R2 Object Read Only
    - Extra: {"endpoint_url": "https://<CLOUDFLARE_ACCOUNT_ID>.r2.cloudflarestorage.com", "region_name": "auto"}
- `minio_lakehouse` (ou ajuste `MINIO_CONN_ID` via variável de ambiente)

Pré-requisitos no MinIO:
- Buckets: `secops-bronze`, `secops-silver`, `secops-gold`, `secops-threat-intel`
"""

from __future__ import annotations

import bisect
import gzip
import io
import ipaddress
import json
import logging
import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import requests
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.sdk import dag, task

log = logging.getLogger(__name__)

R2_CONN_ID = os.getenv("SECOPS_R2_CONN_ID", "cloudflare_r2")
MINIO_CONN_ID = os.getenv("SECOPS_MINIO_CONN_ID", "minio_lakehouse")

R2_BUCKET = os.getenv("SECOPS_R2_BUCKET", "cloudflare-http-logs")
BUCKET_BRONZE = os.getenv("SECOPS_BUCKET_BRONZE", "secops-bronze")
BUCKET_SILVER = os.getenv("SECOPS_BUCKET_SILVER", "secops-silver")
BUCKET_GOLD = os.getenv("SECOPS_BUCKET_GOLD", "secops-gold")
BUCKET_THREAT_INTEL = os.getenv("SECOPS_BUCKET_THREAT_INTEL", "secops-threat-intel")

LOKI_URL = os.getenv("LOKI_URL", "http://loki:3100")
LOKI_CRM_QUERY = os.getenv("LOKI_CRM_QUERY", '{job="nestjs-app",service="crm-backend"}')
SILVER_CHUNK_FILES = int(os.getenv("SECOPS_SILVER_CHUNK_FILES", "250"))

FIREHOL_FEEDS = {
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "firehol_level2": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
}
ABUSECH_FEEDS = {
    "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
}

CF_RAY_RE = re.compile(r"cf:([a-fA-F0-9]+)(?:-[A-Z0-9]+)?")


def _ensure_bucket(s3_client, bucket: str) -> None:
    try:
        s3_client.head_bucket(Bucket=bucket)
    except Exception:
        s3_client.create_bucket(Bucket=bucket)


def _upload_df_parquet(s3_client, df: pd.DataFrame, bucket: str, key: str) -> None:
    buf = io.BytesIO()
    pq.write_table(pa.Table.from_pandas(df, preserve_index=False), buf, compression="zstd")
    buf.seek(0)
    s3_client.put_object(Bucket=bucket, Key=key, Body=buf.getvalue())


def _normalize_ray_id(raw_cf: str | None) -> str | None:
    if not raw_cf:
        return None
    cleaned = raw_cf.strip().split("-", 1)[0].lower()
    return cleaned or None


def _build_bisect_index(df_cidr: pd.DataFrame) -> tuple[list[int], list[int], list[str], list[int]]:
    """Build O(log M) sorted interval index with prefix-max pruning for IPv4 CIDRs."""
    if df_cidr is None or df_cidr.empty:
        return [], [], [], []
    valid = df_cidr[df_cidr["ip_start_int"].notna() & df_cidr["ip_end_int"].notna()]
    items = sorted(
        zip(valid["ip_start_int"].astype(int).tolist(), valid["ip_end_int"].astype(int).tolist(), valid["source"].astype(str).tolist()),
        key=lambda x: (x[0], -x[1]),
    )
    starts = [x[0] for x in items]
    ends = [x[1] for x in items]
    sources = [x[2] for x in items]
    pmax: list[int] = []
    cur = -1
    for e in ends:
        if e > cur:
            cur = e
        pmax.append(cur)
    return starts, ends, sources, pmax


def _lookup_bisect(ip_int: int | None, starts: list[int], ends: list[int], sources: list[str], pmax: list[int]) -> set[str]:
    if ip_int is None or not starts:
        return set()
    idx = bisect.bisect_right(starts, ip_int) - 1
    out: set[str] = set()
    while idx >= 0 and pmax[idx] >= ip_int:
        if ends[idx] >= ip_int:
            out.add(sources[idx])
        idx -= 1
    return out


def _ipv4_to_int(ip_str: str | None) -> int | None:
    if not ip_str:
        return None
    try:
        ip = ipaddress.ip_address(ip_str)
        return int(ip) if ip.version == 4 else None
    except ValueError:
        return None


def _resolve_target_date(dag_run=None, ds_nodash: str | None = None) -> str:
    """Resolve target partition date (YYYYMMDD).

    - Manual backfill: honors `dag_run.conf["target_date"]` (e.g. `{"target_date": "20261214"}`).
    - Scheduled daily run at 01:00 UTC: processes `D-1` (previous full 24h UTC day),
      because Airflow 3's `ds_nodash` on cron `0 1 * * *` is the current UTC date.
    """
    conf = getattr(dag_run, "conf", None) or {}
    if conf.get("target_date"):
        return str(conf["target_date"]).replace("-", "")[:8]
    ref_dt = (
        datetime.strptime(ds_nodash, "%Y%m%d").replace(tzinfo=timezone.utc)
        if ds_nodash
        else datetime.now(timezone.utc)
    )
    return (ref_dt - timedelta(days=1)).strftime("%Y%m%d")


@dag(
    dag_id="cloudflare_secops_phase1",
    description="Fase 1 SecOps Lakehouse: R2 Logpush + Loki CRM + Threat Intel -> MinIO Bronze/Silver/Gold",
    schedule="0 1 * * *",  # Diariamente às 01:00 UTC (processa o dia anterior completo)
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    tags=["secops", "cloudflare", "r2", "minio", "threat-intel"],
)
def cloudflare_secops_phase1():
    @task
    def ingest_threat_intel() -> dict:
        """Baixa feeds FireHOL e Abuse.ch e grava Parquet no bucket `secops-threat-intel`."""
        ingested_at = datetime.now(timezone.utc).isoformat()
        cidr_rows = []
        for source, url in FIREHOL_FEEDS.items():
            resp = requests.get(url, timeout=30, headers={"User-Agent": "secops-lakehouse/0.1"})
            resp.raise_for_status()
            for raw in resp.text.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if net.version == 4:
                    cidr_rows.append(
                        {
                            "cidr": str(net),
                            "ip_start_int": int(net.network_address),
                            "ip_end_int": int(net.broadcast_address),
                            "source": source,
                            "ingested_at_utc": ingested_at,
                        }
                    )

        ip_rows = []
        for source, url in ABUSECH_FEEDS.items():
            resp = requests.get(url, timeout=30, headers={"User-Agent": "secops-lakehouse/0.1"})
            resp.raise_for_status()
            for raw in resp.text.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                ip_int = _ipv4_to_int(line)
                if ip_int is not None:
                    ip_rows.append(
                        {
                            "ip": line,
                            "ip_int": ip_int,
                            "source": source,
                            "category": "botnet_c2",
                            "ingested_at_utc": ingested_at,
                        }
                    )

        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        _ensure_bucket(minio, BUCKET_THREAT_INTEL)
        _upload_df_parquet(minio, pd.DataFrame(cidr_rows), BUCKET_THREAT_INTEL, "latest/iocs_cidr.parquet")
        _upload_df_parquet(minio, pd.DataFrame(ip_rows), BUCKET_THREAT_INTEL, "latest/iocs_ip.parquet")
        return {"cidr_count": len(cidr_rows), "ip_count": len(ip_rows)}

    @task
    def sync_r2_to_bronze(dag_run=None, ds_nodash: str | None = None) -> dict:
        """Copia incrementalmente os `.log.gz` do dia (`YYYYMMDD`) do R2 para `secops-bronze` em paralelo."""
        date_str = _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        r2 = S3Hook(aws_conn_id=R2_CONN_ID).get_conn()
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        _ensure_bucket(minio, BUCKET_BRONZE)

        r2_prefix = f"{date_str}/"
        minio_prefix = f"cloudflare_http/{date_str}/"

        r2_keys = set()
        for page in r2.get_paginator("list_objects_v2").paginate(Bucket=R2_BUCKET, Prefix=r2_prefix):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".log.gz"):
                    r2_keys.add(obj["Key"])

        existing = set()
        for page in minio.get_paginator("list_objects_v2").paginate(Bucket=BUCKET_BRONZE, Prefix=minio_prefix):
            for obj in page.get("Contents", []):
                existing.add(obj["Key"])

        pending = [k for k in sorted(r2_keys) if f"{minio_prefix}{k.split('/', 1)[-1]}" not in existing]
        print(f"[INFO] R2={len(r2_keys)} arquivos, já no MinIO={len(existing)}, pendentes={len(pending)}")

        def _copy_one(key: str) -> int:
            dst_key = f"{minio_prefix}{key.split('/', 1)[-1]}"
            body = r2.get_object(Bucket=R2_BUCKET, Key=key)["Body"].read()
            minio.put_object(Bucket=BUCKET_BRONZE, Key=dst_key, Body=body)
            return 1

        copied = 0
        with ThreadPoolExecutor(max_workers=16) as pool:
            futures = [pool.submit(_copy_one, k) for k in pending]
            for fut in as_completed(futures):
                copied += fut.result()
                if copied % 250 == 0:
                    print(f"[INFO] Copiados {copied}/{len(pending)} arquivos...")

        return {"date": date_str, "r2_files": len(r2_keys), "copied": copied, "skipped": len(r2_keys) - len(pending)}

    @task
    def extract_loki_crm_to_bronze(dag_run=None, ds_nodash: str | None = None) -> dict:
        """Extrai logs estruturados do `nest-api-crm` no Loki (RayID + userId + accountId).

        Se o Loki não estiver acessível a partir da rede do Airflow, registra aviso e
        retorna 0 linhas sem quebrar o restante da DAG (R2 + Threat Intel -> Silver/Gold).
        """
        date_str = _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        loki_url = os.getenv("LOKI_URL", LOKI_URL).rstrip("/")
        headers = {}
        cf_id = os.getenv("LOKI_CF_ACCESS_CLIENT_ID", "")
        cf_secret = os.getenv("LOKI_CF_ACCESS_CLIENT_SECRET", "")
        if cf_id and cf_secret:
            headers["CF-Access-Client-Id"] = cf_id
            headers["CF-Access-Client-Secret"] = cf_secret

        try:
            health = requests.get(f"{loki_url}/ready", headers=headers, timeout=3)
            health.raise_for_status()
        except Exception as exc:
            print(f"[WARN] Loki indisponível em {loki_url} ({exc}). Prosseguindo sem enriquecimento de userId.")
            return {"date": date_str, "loki_rows": 0, "skipped": True}

        start_dt = datetime.strptime(date_str, "%Y%m%d").replace(tzinfo=timezone.utc)
        end_dt = start_dt + timedelta(days=1)

        rows = []
        cursor = start_dt
        while cursor < end_dt:
            slice_end = min(cursor + timedelta(minutes=30), end_dt)
            resp = None
            for attempt in range(2):
                try:
                    resp = requests.get(
                        f"{loki_url}/loki/api/v1/query_range",
                        headers=headers,
                        params={
                            "query": LOKI_CRM_QUERY,
                            "start": str(int(cursor.timestamp() * 1_000_000_000)),
                            "end": str(int(slice_end.timestamp() * 1_000_000_000)),
                            "limit": "5000",
                            "direction": "forward",
                        },
                        timeout=90,
                    )
                    resp.raise_for_status()
                    break
                except Exception as exc:
                    if attempt == 1:
                        print(f"[WARN] Falha na fatia Loki {cursor.isoformat()}..{slice_end.isoformat()}: {exc}")
                        resp = None
            if resp is None:
                cursor = slice_end
                continue
            for stream in resp.json().get("data", {}).get("result", []):
                for ts_ns, line in stream.get("values", []):
                    if '"event":"http.response"' not in line:
                        continue
                    json_start = line.find("{")
                    if json_start == -1:
                        continue
                    try:
                        payload = json.loads(line[json_start:])
                    except json.JSONDecodeError:
                        continue
                    raw_ray = payload.get("cfRay") or payload.get("correlationId") or payload.get("requestId")
                    if not raw_ray:
                        ray_match = CF_RAY_RE.search(line)
                        raw_ray = ray_match.group(1) if ray_match else None
                    ray_id = _normalize_ray_id(raw_ray)
                    if not ray_id:
                        continue
                    rows.append(
                        {
                            "ts_utc": datetime.fromtimestamp(int(ts_ns) / 1e9, tz=timezone.utc).isoformat(),
                            "ray_id": ray_id,
                            "user_id": payload.get("userId"),
                            "account_id": payload.get("accountId"),
                            "app_route": payload.get("route"),
                            "app_status": payload.get("statusCode"),
                            "app_response_time_ms": payload.get("responseTimeMs"),
                        }
                    )
            cursor = slice_end

        if rows:
            minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
            _ensure_bucket(minio, BUCKET_BRONZE)
            df = pd.DataFrame(rows).drop_duplicates(subset=["ray_id"])
            _upload_df_parquet(minio, df, BUCKET_BRONZE, f"loki_crm/dt={date_str}/part-000.parquet")

        return {"date": date_str, "loki_rows": len(rows)}

    @task
    def build_silver_and_gold(ti_stats: dict, r2_stats: dict, loki_stats: dict, dag_run=None, ds_nodash: str | None = None) -> dict:
        """Consolida Bronze (.log.gz + Loki + Threat Intel) em Silver e Gold Parquet no MinIO."""
        date_str = r2_stats.get("date") or _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        _ensure_bucket(minio, BUCKET_SILVER)
        _ensure_bucket(minio, BUCKET_GOLD)

        # 1. Preparar lookup tables (Loki CRM + Threat Intel O(log M) bisect) antes do streaming
        df_loki = None
        if loki_stats.get("loki_rows", 0) > 0:
            loki_obj = minio.get_object(Bucket=BUCKET_BRONZE, Key=f"loki_crm/dt={date_str}/part-000.parquet")
            df_loki = pd.read_parquet(io.BytesIO(loki_obj["Body"].read()))[["ray_id", "user_id", "account_id", "app_route"]]

        ti_ip_obj = minio.get_object(Bucket=BUCKET_THREAT_INTEL, Key="latest/iocs_ip.parquet")
        ti_cidr_obj = minio.get_object(Bucket=BUCKET_THREAT_INTEL, Key="latest/iocs_cidr.parquet")
        df_ti_ip = pd.read_parquet(io.BytesIO(ti_ip_obj["Body"].read()))
        df_ti_cidr = pd.read_parquet(io.BytesIO(ti_cidr_obj["Body"].read()))

        exact_map = df_ti_ip.groupby("ip")["source"].apply(lambda s: ",".join(sorted(set(s)))).to_dict()
        starts, ends, sources, pmax = _build_bisect_index(df_ti_cidr)
        ip_cache: dict[str, str] = {}

        def _enrich_ip(ip_str: str) -> str:
            if ip_str in ip_cache:
                return ip_cache[ip_str]
            srcs = _lookup_bisect(_ipv4_to_int(ip_str), starts, ends, sources, pmax)
            if ip_str in exact_map:
                srcs.add(exact_map[ip_str])
            val = ",".join(sorted(srcs))
            ip_cache[ip_str] = val
            return val

        # 2. Ler Bronze em chunks e gravar Silver em streaming via ParquetWriter (evita OOM em dias de pico)
        prefix = f"cloudflare_http/{date_str}/"
        bronze_keys = []
        for page in minio.get_paginator("list_objects_v2").paginate(Bucket=BUCKET_BRONZE, Prefix=prefix):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".log.gz"):
                    bronze_keys.append(obj["Key"])

        if not bronze_keys:
            return {"date": date_str, "silver_rows": 0}

        def _read_gz(key: str) -> list[dict]:
            raw_gz = minio.get_object(Bucket=BUCKET_BRONZE, Key=key)["Body"].read()
            out_recs = []
            with gzip.GzipFile(fileobj=io.BytesIO(raw_gz)) as gz:
                for line in gz:
                    line = line.strip()
                    if line:
                        out_recs.append(json.loads(line))
            return out_recs

        silver_chunks: list[pd.DataFrame] = []
        total_rows = 0
        users_matched = 0
        threat_matches = 0
        non_eyeball_count = 0

        with tempfile.TemporaryDirectory() as tmp:
            silver_local = Path(tmp) / "silver.parquet"
            writer = None
            target_schema = None

            for i in range(0, len(bronze_keys), SILVER_CHUNK_FILES):
                chunk_keys = bronze_keys[i : i + SILVER_CHUNK_FILES]
                chunk_recs: list[dict] = []
                with ThreadPoolExecutor(max_workers=16) as pool:
                    for batch in pool.map(_read_gz, chunk_keys):
                        chunk_recs.extend(batch)
                if not chunk_recs:
                    continue

                df_chunk = pd.DataFrame(chunk_recs)
                df_chunk["ray_id_norm"] = df_chunk["RayID"].astype(str).str.lower()
                if df_loki is not None:
                    df_chunk = df_chunk.merge(df_loki, left_on="ray_id_norm", right_on="ray_id", how="left").drop(
                        columns=["ray_id"], errors="ignore"
                    )
                else:
                    df_chunk["user_id"] = None
                    df_chunk["account_id"] = None
                    df_chunk["app_route"] = None

                df_chunk["threat_sources"] = df_chunk["ClientIP"].fillna("").astype(str).map(_enrich_ip)
                df_chunk["is_threat_intel_match"] = df_chunk["threat_sources"] != ""

                if "ClientRequestSource" in df_chunk.columns:
                    non_eyeball_count += int((df_chunk["ClientRequestSource"].fillna("eyeball") != "eyeball").sum())

                total_rows += len(df_chunk)
                users_matched += int(df_chunk["user_id"].notna().sum())
                threat_matches += int(df_chunk["is_threat_intel_match"].sum())

                # Stream to Silver Parquet on disk
                tbl = pa.Table.from_pandas(df_chunk, preserve_index=False)
                if writer is None:
                    target_schema = tbl.schema
                    writer = pq.ParquetWriter(silver_local, target_schema, compression="zstd")
                else:
                    tbl = tbl.cast(target_schema, safe=False)
                writer.write_table(tbl)

                # Keep only compact columns needed for Gold aggregations in memory
                gold_cols = [
                    c
                    for c in [
                        "RayID",
                        "ClientIP",
                        "ClientASN",
                        "ClientCountry",
                        "ClientRegionCode",
                        "ClientCity",
                        "ClientDeviceType",
                        "ClientRequestURI",
                        "EdgeResponseStatus",
                        "SecurityAction",
                        "user_id",
                        "account_id",
                        "threat_sources",
                        "is_threat_intel_match",
                    ]
                    if c in df_chunk.columns
                ]
                silver_chunks.append(df_chunk[gold_cols])

            if writer is not None:
                writer.close()
                minio.upload_file(str(silver_local), BUCKET_SILVER, f"http_enriched/dt={date_str}/data.parquet")

        if not silver_chunks:
            return {"date": date_str, "silver_rows": 0}

        df = pd.concat(silver_chunks, ignore_index=True)

        # Data Quality report persisted in Gold
        dq_report = {
            "date": date_str,
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "silver_rows": total_rows,
            "users_matched": users_matched,
            "loki_join_rate": round(users_matched / total_rows, 4) if total_rows else 0.0,
            "non_eyeball_events": non_eyeball_count,
            "threat_intel_cidrs": len(df_ti_cidr),
            "passed": total_rows > 0 and non_eyeball_count == 0 and len(df_ti_cidr) > 0,
        }
        minio.put_object(
            Bucket=BUCKET_GOLD,
            Key=f"quality_reports/dt={date_str}.json",
            Body=json.dumps(dq_report, indent=2).encode("utf-8"),
        )
        log.info("Data Quality Report (%s): %s", date_str, dq_report)

        # 4. Gold: foco no tráfego NÃO bloqueado pelo WAF
        sec_col = df["SecurityAction"].fillna("") if "SecurityAction" in df.columns else pd.Series([""] * len(df))
        df_allowed = df[sec_col == ""].copy()

        # Gold 1: user_ip_daily (inclui distinct_regions para evitar falso positivo interior <-> capital)
        df_users = df_allowed[df_allowed["user_id"].notna()]
        if not df_users.empty:
            gold_users = (
                df_users.groupby(["user_id", "account_id"], dropna=False)
                .agg(
                    total_requests=("RayID", "count"),
                    distinct_ips=("ClientIP", "nunique"),
                    distinct_asns=("ClientASN", "nunique"),
                    distinct_regions=("ClientRegionCode", "nunique"),
                    distinct_cities=("ClientCity", "nunique"),
                    distinct_devices=("ClientDeviceType", "nunique"),
                    threat_intel_hits=("is_threat_intel_match", "sum"),
                )
                .reset_index()
            )
            gold_users.insert(0, "dt", date_str)
            _upload_df_parquet(minio, gold_users, BUCKET_GOLD, f"user_ip_daily/dt={date_str}/data.parquet")

        # Gold 2: suspicious_allowed_ips (ignora /.well-known/security.txt e calibra 401 -> 200)
        if not df_allowed.empty:
            uri_col = df_allowed["ClientRequestURI"].fillna("") if "ClientRequestURI" in df_allowed.columns else ""
            df_gold_src = df_allowed[uri_col != "/.well-known/security.txt"].copy()
            if not df_gold_src.empty:
                df_gold_src["is_200"] = (df_gold_src["EdgeResponseStatus"] == 200).astype(int)
                df_gold_src["is_401"] = (df_gold_src["EdgeResponseStatus"] == 401).astype(int)
                df_gold_src["is_401_auth"] = (
                    (df_gold_src["EdgeResponseStatus"] == 401)
                    & (df_gold_src["ClientRequestURI"].fillna("").str.startswith("/api/auth/"))
                ).astype(int)
                df_gold_src["is_403"] = (df_gold_src["EdgeResponseStatus"] == 403).astype(int)
                gold_ips = (
                    df_gold_src.groupby(
                        ["ClientIP", "ClientASN", "ClientCountry", "ClientRegionCode", "ClientCity"], dropna=False
                    )
                    .agg(
                        threat_sources=("threat_sources", "max"),
                        total_requests=("RayID", "count"),
                        status_200=("is_200", "sum"),
                        status_401=("is_401", "sum"),
                        status_401_auth=("is_401_auth", "sum"),
                        status_403=("is_403", "sum"),
                        distinct_users=("user_id", "nunique"),
                    )
                    .reset_index()
                )
                gold_suspicious = gold_ips[
                    (gold_ips["threat_sources"] != "")
                    | ((gold_ips["status_401_auth"] >= 20) & (gold_ips["status_200"] >= 1))
                    | ((gold_ips["status_401"] >= 30) & (gold_ips["status_200"] >= 1))
                    | (gold_ips["distinct_users"] >= 3)
                ].copy()
                gold_suspicious.insert(0, "dt", date_str)
                _upload_df_parquet(
                    minio, gold_suspicious, BUCKET_GOLD, f"suspicious_allowed_ips/dt={date_str}/data.parquet"
                )

        return {
            "date": date_str,
            "silver_rows": len(df),
            "users_matched": int(df["user_id"].notna().sum()),
            "threat_matches": int(df["is_threat_intel_match"].sum()),
        }

    ti_res = ingest_threat_intel()
    r2_res = sync_r2_to_bronze()
    loki_res = extract_loki_crm_to_bronze()
    build_silver_and_gold(ti_stats=ti_res, r2_stats=r2_res, loki_stats=loki_res)


cloudflare_secops_phase1()
