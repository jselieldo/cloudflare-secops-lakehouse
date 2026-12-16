"""Airflow 3.3.1 DAG — Fase 2A: Baseline Comportamental por `user_id` (últimos 30 dias).

Consolida até os últimos 30 dias de `secops-silver/http_enriched/dt=*/data.parquet`
em `secops-gold/user_baseline/latest.parquet` com estados, países, ASNs e devices
habituais de cada usuário autenticado do CRM.
"""

from __future__ import annotations

import io
import os
from datetime import datetime, timedelta, timezone

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.sdk import dag, task

MINIO_CONN_ID = os.getenv("SECOPS_MINIO_CONN_ID", "minio_lakehouse")
BUCKET_SILVER = os.getenv("SECOPS_BUCKET_SILVER", "secops-silver")
BUCKET_GOLD = os.getenv("SECOPS_BUCKET_GOLD", "secops-gold")
LOOKBACK_DAYS = 30


@dag(
    dag_id="cloudflare_secops_phase2_baseline",
    description="Fase 2A: Constrói baseline comportamental de 30 dias por user_id no MinIO Gold",
    schedule="15 2 * * *",  # Diariamente às 02:15 UTC (com folga após a Fase 1 das 01:00 UTC)
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    tags=["secops", "phase2", "baseline", "minio"],
)
def cloudflare_secops_phase2_baseline():
    @task
    def build_user_baseline() -> dict:
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS)).strftime("%Y%m%d")

        frames = []
        for page in minio.get_paginator("list_objects_v2").paginate(Bucket=BUCKET_SILVER, Prefix="http_enriched/dt="):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if not key.endswith(".parquet"):
                    continue
                # Extract dt=YYYYMMDD
                try:
                    dt_part = key.split("dt=", 1)[1].split("/", 1)[0]
                except IndexError:
                    continue
                if dt_part < cutoff:
                    continue

                raw = minio.get_object(Bucket=BUCKET_SILVER, Key=key)["Body"].read()
                cols = [
                    "user_id",
                    "account_id",
                    "SecurityAction",
                    "ClientRegionCode",
                    "ClientCountry",
                    "ClientASN",
                    "ClientDeviceType",
                    "RayID",
                ]
                df_day = pd.read_parquet(io.BytesIO(raw))
                available = [c for c in cols if c in df_day.columns]
                df_day = df_day[available].copy()
                sec = df_day["SecurityAction"].fillna("") if "SecurityAction" in df_day.columns else ""
                df_day = df_day[(sec == "") & (df_day["user_id"].notna())]
                if not df_day.empty:
                    df_day["dt"] = dt_part
                    frames.append(df_day)

        if not frames:
            return {"users_in_baseline": 0}

        df_all = pd.concat(frames, ignore_index=True)
        now_iso = datetime.now(timezone.utc).isoformat()

        rows = []
        for (uid, acc_id), grp in df_all.groupby(["user_id", "account_id"], dropna=False):
            rows.append(
                {
                    "user_id": str(uid),
                    "account_id": str(acc_id) if pd.notna(acc_id) else None,
                    "days_observed": int(grp["dt"].nunique()),
                    "total_requests": int(len(grp)),
                    "known_regions": sorted({str(r) for r in grp["ClientRegionCode"].dropna().unique() if str(r)}),
                    "known_countries": sorted({str(c) for c in grp["ClientCountry"].dropna().unique() if str(c)}),
                    "known_asns": sorted({int(a) for a in grp["ClientASN"].dropna().unique()}),
                    "known_devices": sorted({str(d) for d in grp["ClientDeviceType"].dropna().unique() if str(d)}),
                    "updated_at_utc": now_iso,
                }
            )

        df_base = pd.DataFrame(rows)
        buf = io.BytesIO()
        pq.write_table(pa.Table.from_pandas(df_base, preserve_index=False), buf, compression="zstd")
        buf.seek(0)
        minio.put_object(Bucket=BUCKET_GOLD, Key="user_baseline/latest.parquet", Body=buf.getvalue())

        return {
            "users_in_baseline": len(df_base),
            "mature_users_3d_plus": int((df_base["days_observed"] >= 3).sum()),
        }

    build_user_baseline()


cloudflare_secops_phase2_baseline()
