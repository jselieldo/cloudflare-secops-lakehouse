"""Airflow 3.3.1 DAG — Fase 1 do Cloudflare SecOps Lakehouse.

Orquestra as funções do pacote `secops_lakehouse`:
- `ingest_threat_intel_to_s3` (FireHOL + Abuse.ch dual-stack IPv4/IPv6);
- `sync_r2_date_to_s3` (cópia incremental paralela R2 -> MinIO Bronze);
- `extract_loki_to_s3` (extração paginada do Loki por `RayID` com rastreamento de saúde);
- `build_silver_and_gold_in_s3` (streaming Silver Parquet + `CIDRIndex` dual-stack + Gold + DQ);
- `assert_data_quality` (falha explicitamente a run se o Data Quality detectar Loki indisponível,
  truncamento, feed expirado ou quebra de schema — conforme D2, após o Silver já estar persistido).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.sdk import Variable, dag, task

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if _SRC_DIR.exists() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from secops_lakehouse.ops.failure_alert import notify_task_failure, send_telegram_message  # noqa: E402
from secops_lakehouse.ops.pipeline_health import format_health_telegram  # noqa: E402
from secops_lakehouse.ops.retention import apply_retention  # noqa: E402
from secops_lakehouse.pipelines.build_silver_gold import build_silver_and_gold_in_s3  # noqa: E402
from secops_lakehouse.pipelines.extract_loki_crm import extract_loki_to_s3  # noqa: E402
from secops_lakehouse.pipelines.ingest_threat_intel import ingest_threat_intel_to_s3  # noqa: E402
from secops_lakehouse.pipelines.phase1_dates import resolve_phase1_target_date  # noqa: E402
from secops_lakehouse.pipelines.sync_r2_to_minio import sync_r2_date_to_s3  # noqa: E402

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


def _resolve_target_date(dag_run=None, ds_nodash: str | None = None) -> str:
    """Resolve target partition date (YYYYMMDD), including `conf["target_date"]` backfill."""
    return resolve_phase1_target_date(dag_run=dag_run, ds_nodash=ds_nodash)


def _get_var(key: str, default: str = "") -> str:
    try:
        val = Variable.get(key, default=default)
        return str(val or default).strip()
    except Exception:
        return default


def _send_phase1_health(title: str, details: dict) -> None:
    token = _get_var("secops_telegram_bot_token")
    chat = _get_var("secops_telegram_chat_id")
    if not token or not chat:
        return
    try:
        send_telegram_message(token, chat, format_health_telegram(title, details))
    except Exception:
        return


def _notify_failure(context: dict) -> None:
    """Telegram alert when a task fails for good (after retries). Never raises."""
    notify_task_failure(
        context,
        bot_token=_get_var("secops_telegram_bot_token"),
        chat_id=_get_var("secops_telegram_chat_id"),
    )


@dag(
    dag_id="cloudflare_secops_phase1",
    description="Fase 1 SecOps Lakehouse: R2 Logpush + Loki CRM + Threat Intel -> MinIO Bronze/Silver/Gold + DQ",
    schedule="0 1 * * *",
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    default_args={"on_failure_callback": _notify_failure},
    tags=["secops", "cloudflare", "r2", "minio", "threat-intel"],
)
def cloudflare_secops_phase1():
    @task
    def ingest_threat_intel() -> dict:
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        return ingest_threat_intel_to_s3(s3_client=minio, bucket_threat_intel=BUCKET_THREAT_INTEL)

    @task(
        retries=3,
        retry_delay=timedelta(seconds=30),
        retry_exponential_backoff=True,
        max_retry_delay=timedelta(minutes=5),
    )
    def sync_r2_to_bronze(dag_run=None, ds_nodash: str | None = None) -> dict:
        date_str = _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        r2 = S3Hook(aws_conn_id=R2_CONN_ID).get_conn()
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        return sync_r2_date_to_s3(
            r2_client=r2,
            minio_client=minio,
            r2_bucket=R2_BUCKET,
            bucket_bronze=BUCKET_BRONZE,
            date_str=date_str,
            max_workers=16,
        )

    @task
    def extract_loki_crm_to_bronze(dag_run=None, ds_nodash: str | None = None) -> dict:
        date_str = _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        headers: dict[str, str] = {}
        cf_id = os.getenv("LOKI_CF_ACCESS_CLIENT_ID", "")
        cf_secret = os.getenv("LOKI_CF_ACCESS_CLIENT_SECRET", "")
        if cf_id and cf_secret:
            headers["CF-Access-Client-Id"] = cf_id
            headers["CF-Access-Client-Secret"] = cf_secret

        return extract_loki_to_s3(
            s3_client=minio,
            bucket_bronze=BUCKET_BRONZE,
            date_str=date_str,
            loki_url=os.getenv("LOKI_URL", LOKI_URL),
            loki_query=os.getenv("LOKI_CRM_QUERY", LOKI_CRM_QUERY),
            headers=headers,
        )

    @task
    def build_silver_and_gold(
        ti_stats: dict, r2_stats: dict, loki_stats: dict, dag_run=None, ds_nodash: str | None = None
    ) -> dict:
        _ = ti_stats
        date_str = r2_stats.get("date") or _resolve_target_date(dag_run=dag_run, ds_nodash=ds_nodash)
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        return build_silver_and_gold_in_s3(
            s3_client=minio,
            date_str=date_str,
            bucket_bronze=BUCKET_BRONZE,
            bucket_silver=BUCKET_SILVER,
            bucket_gold=BUCKET_GOLD,
            bucket_threat_intel=BUCKET_THREAT_INTEL,
            chunk_files=SILVER_CHUNK_FILES,
            max_workers=16,
            loki_available=bool(loki_stats.get("loki_available", True)),
            loki_truncated=bool(loki_stats.get("loki_truncated", False)),
            enforce_dq=False,
        )

    @task
    def assert_data_quality(build_stats: dict, loki_stats: dict) -> dict:
        """Fail explicitly when Data Quality fails (after Silver/Gold and report are persisted)."""
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        heartbeat = {
            "pipeline": "phase1_daily",
            "status": "ok" if build_stats.get("dq_passed") else "failed",
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            "date": build_stats.get("date"),
            "dq_passed": bool(build_stats.get("dq_passed")),
            "failed_checks": build_stats.get("failed_checks", []),
            "silver_rows": build_stats.get("silver_rows", 0),
            "users_matched": build_stats.get("users_matched", 0),
            "loki_join_rate": build_stats.get("loki_join_rate", 0.0),
            "loki_rows": loki_stats.get("loki_rows", 0),
            "loki_available": bool(loki_stats.get("loki_available", True)),
            "loki_truncated": bool(loki_stats.get("loki_truncated", False)),
            "failed_slices": loki_stats.get("failed_slices", 0),
            "pages_fetched": loki_stats.get("pages_fetched", 0),
            "elapsed_seconds": loki_stats.get("elapsed_seconds", 0),
        }
        minio.put_object(
            Bucket=BUCKET_GOLD,
            Key="_state/phase1_heartbeat.json",
            Body=json.dumps(heartbeat, indent=2).encode("utf-8"),
        )
        if heartbeat["loki_truncated"] or not heartbeat["dq_passed"]:
            _send_phase1_health(
                "phase1_unhealthy",
                {
                    "date": heartbeat["date"],
                    "dq_passed": heartbeat["dq_passed"],
                    "failed_checks": heartbeat["failed_checks"],
                    "loki_truncated": heartbeat["loki_truncated"],
                    "loki_join_rate": heartbeat["loki_join_rate"],
                },
            )
        heartbeat["retention"] = apply_retention(
            minio,
            buckets=[BUCKET_BRONZE, BUCKET_SILVER, BUCKET_GOLD],
            retain_days=int(os.getenv("SECOPS_RETENTION_DAYS", "30")),
        )
        minio.put_object(
            Bucket=BUCKET_GOLD,
            Key="_state/phase1_heartbeat.json",
            Body=json.dumps(heartbeat, indent=2).encode("utf-8"),
        )
        if not build_stats.get("dq_passed", False):
            failed = build_stats.get("failed_checks", [])
            raise RuntimeError(f"Data Quality failed for dt={build_stats.get('date')}: {failed}")
        return build_stats

    ti_res = ingest_threat_intel()
    r2_res = sync_r2_to_bronze()
    loki_res = extract_loki_crm_to_bronze()
    built = build_silver_and_gold(ti_stats=ti_res, r2_stats=r2_res, loki_stats=loki_res)
    assert_data_quality(built, loki_res)


cloudflare_secops_phase1()
