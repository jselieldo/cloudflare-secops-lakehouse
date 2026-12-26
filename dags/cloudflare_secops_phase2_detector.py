"""Airflow 3.3.1 DAG — Fase 2B: Detector SecOps em Baixa Latência (a cada 15 min).

Delega a execução ao módulo testável `secops_lakehouse.detection.detector_runner`:
- Lista prefixos UTC de ontem e hoje no R2 e rastreia o conjunto `processed_keys`;
- Cruza com os últimos 25 min do Loki (`nest-api-crm`) com paginação;
- Aplica `CIDRIndex` dual-stack (IPv4 + IPv6) e as 4 regras calibradas do pacote;
- Registra heartbeat (`_state/detector_heartbeat.json`) com flags de degradação;
- Avança o checkpoint (`_state/detector_checkpoint.json`) somente após persistir alertas.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.sdk import Variable, dag, task

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if _SRC_DIR.exists() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from secops_lakehouse.detection.detector_runner import run_detector_cycle  # noqa: E402
from secops_lakehouse.ops.failure_alert import notify_task_failure  # noqa: E402

R2_CONN_ID = os.getenv("SECOPS_R2_CONN_ID", "cloudflare_r2")
MINIO_CONN_ID = os.getenv("SECOPS_MINIO_CONN_ID", "minio_lakehouse")

CF_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID", "")
R2_BUCKET = os.getenv("SECOPS_R2_BUCKET", "cloudflare-http-logs")
BUCKET_GOLD = os.getenv("SECOPS_BUCKET_GOLD", "secops-gold")
BUCKET_THREAT_INTEL = os.getenv("SECOPS_BUCKET_THREAT_INTEL", "secops-threat-intel")

LOKI_URL = os.getenv("LOKI_URL", "http://loki:3100")
LOKI_CRM_QUERY = os.getenv("LOKI_CRM_QUERY", '{job="nestjs-app",service="crm-backend"}')


def _get_var(key: str, default: str = "") -> str:
    try:
        val = Variable.get(key, default=default)
        return str(val or default).strip()
    except Exception:
        return default


def _notify_failure(context: dict) -> None:
    """Telegram alert when the detector task fails for good; throttled per dag:task (runs every 15 min)."""
    minio = None
    try:
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
    except Exception:
        minio = None  # without state we still alert, just unthrottled
    notify_task_failure(
        context,
        bot_token=_get_var("secops_telegram_bot_token"),
        chat_id=_get_var("secops_telegram_chat_id"),
        minio_client=minio,
        bucket_gold=BUCKET_GOLD,
    )


@dag(
    dag_id="cloudflare_secops_phase2_detector",
    description="Fase 2B: Detector SecOps incremental (15 min) com heartbeat, HMAC SOAR e fallback Telegram",
    schedule="*/15 * * * *",
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    default_args={"on_failure_callback": _notify_failure},
    tags=["secops", "phase2", "realtime", "alerts", "telegram"],
)
def cloudflare_secops_phase2_detector():
    @task
    def detect_and_alert() -> dict:
        r2 = S3Hook(aws_conn_id=R2_CONN_ID).get_conn()
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()

        return run_detector_cycle(
            r2_client=r2,
            minio_client=minio,
            r2_bucket=R2_BUCKET,
            bucket_gold=BUCKET_GOLD,
            bucket_threat_intel=BUCKET_THREAT_INTEL,
            loki_url=os.getenv("LOKI_URL", LOKI_URL),
            loki_query=os.getenv("LOKI_CRM_QUERY", LOKI_CRM_QUERY),
            tg_token=_get_var("secops_telegram_bot_token"),
            tg_chat=_get_var("secops_telegram_chat_id"),
            cf_account_id=CF_ACCOUNT_ID,
            cf_intel_token=_get_var("cf_intel_api_token"),
            soar_url=_get_var("secops_soar_webhook_url"),
            soar_secret=_get_var("secops_soar_webhook_secret"),
            protected_ips=[p.strip() for p in os.getenv("SECOPS_PROTECTED_IPS", "").split(",") if p.strip()],
        )

    detect_and_alert()


cloudflare_secops_phase2_detector()
