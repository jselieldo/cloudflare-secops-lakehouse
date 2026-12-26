"""Airflow 3.3.1 DAG — Fase 2A: Baseline Comportamental por `user_id` (últimos 30 dias).

Delega para `secops_lakehouse.pipelines.build_user_baseline.build_user_baseline_from_s3`
(projeção de colunas via PyArrow + pré-agregação diária em memória constante).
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

from secops_lakehouse.ops.failure_alert import notify_task_failure  # noqa: E402
from secops_lakehouse.pipelines.build_user_baseline import build_user_baseline_from_s3  # noqa: E402

MINIO_CONN_ID = os.getenv("SECOPS_MINIO_CONN_ID", "minio_lakehouse")
BUCKET_SILVER = os.getenv("SECOPS_BUCKET_SILVER", "secops-silver")
BUCKET_GOLD = os.getenv("SECOPS_BUCKET_GOLD", "secops-gold")
LOOKBACK_DAYS = 30


def _get_var(key: str, default: str = "") -> str:
    try:
        return str(Variable.get(key, default=default) or default).strip()
    except Exception:
        return default


def _notify_failure(context: dict) -> None:
    """Telegram alert when the baseline task fails for good. Never raises."""
    notify_task_failure(
        context,
        bot_token=_get_var("secops_telegram_bot_token"),
        chat_id=_get_var("secops_telegram_chat_id"),
    )


@dag(
    dag_id="cloudflare_secops_phase2_baseline",
    description="Fase 2A: Constrói baseline comportamental de 30 dias por user_id no MinIO Gold",
    schedule="15 2 * * *",
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    default_args={"on_failure_callback": _notify_failure},
    tags=["secops", "phase2", "baseline", "minio"],
)
def cloudflare_secops_phase2_baseline():
    @task
    def build_user_baseline() -> dict:
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()
        return build_user_baseline_from_s3(
            minio_client=minio,
            bucket_silver=BUCKET_SILVER,
            bucket_gold=BUCKET_GOLD,
            lookback_days=LOOKBACK_DAYS,
        )

    build_user_baseline()


cloudflare_secops_phase2_baseline()
