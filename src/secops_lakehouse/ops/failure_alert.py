"""Telegram notification when an Airflow task fails for good (retries exhausted).

Airflow-free on purpose so it is unit-testable. DAG files wire it as `on_failure_callback`.
The notifier never raises: a Telegram/MinIO problem must not mask the original task failure.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from typing import Any

from secops_lakehouse.ops.pipeline_health import (
    HEALTH_DEDUP_KEY,
    format_health_telegram,
    mark_health_alert,
    should_send_health_alert,
)

log = logging.getLogger(__name__)

MAX_ERROR_CHARS = 400
_BOT_TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")
_URL_USERINFO_RE = re.compile(r"(://)[^/\s:@]+:[^/\s@]+@")
_SECRET_KV_RE = re.compile(
    r"(?i)((?:secret|token|password|passwd|api[_-]?key|access[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?)[^\s,;\"'&]+"
)

Sender = Callable[[str, str, str], bool]


def sanitize_error_text(text: object, limit: int = MAX_ERROR_CHARS) -> str:
    """Redact credentials and truncate an exception message for chat delivery."""
    out = str(text or "")
    out = _BOT_TOKEN_RE.sub("bot<redacted>", out)
    out = _URL_USERINFO_RE.sub(r"\1<redacted>@", out)
    out = _SECRET_KV_RE.sub(r"\1<redacted>", out)
    out = " ".join(out.split())
    return out if len(out) <= limit else out[: limit - 3] + "..."


def _attr(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def extract_failure_details(context: Mapping[str, Any] | None) -> dict[str, Any]:
    """Build a compact, non-sensitive description of the failed task from an Airflow context."""
    ctx = context or {}
    ti = ctx.get("ti") or ctx.get("task_instance")
    dag_run = ctx.get("dag_run")
    exc = ctx.get("exception")

    logical = ctx.get("logical_date") or _attr(dag_run, "logical_date")
    try_number = _attr(ti, "try_number")
    max_tries = _attr(ti, "max_tries")
    attempt = f"{try_number}/{int(max_tries) + 1}" if try_number is not None and max_tries is not None else try_number

    details: dict[str, Any] = {
        "dag": _attr(ti, "dag_id") or _attr(_attr(ctx, "dag"), "dag_id") or _attr(dag_run, "dag_id") or "unknown",
        "task": _attr(ti, "task_id") or "unknown",
        "run_id": _attr(ti, "run_id") or _attr(dag_run, "run_id") or ctx.get("run_id") or "unknown",
        "logical_date": logical.isoformat() if hasattr(logical, "isoformat") else (str(logical) if logical else "n/a"),
        "attempt": attempt if attempt is not None else "n/a",
    }
    if exc is not None:
        details["error_type"] = type(exc).__name__
        details["error"] = sanitize_error_text(exc)
    else:
        details["error"] = sanitize_error_text(ctx.get("reason") or "unknown")
    return details


def send_telegram_message(bot_token: str, chat_id: str, html_text: str) -> bool:
    import requests

    resp = requests.post(
        f"https://api.telegram.org/bot{bot_token}/sendMessage",
        data={"chat_id": chat_id, "text": html_text, "parse_mode": "HTML", "disable_web_page_preview": "true"},
        timeout=10,
    )
    resp.raise_for_status()
    return True


def _dedup_allows(minio_client: Any, bucket_gold: str, key: str, now: datetime) -> bool:
    try:
        raw = json.loads(minio_client.get_object(Bucket=bucket_gold, Key=HEALTH_DEDUP_KEY)["Body"].read())
    except Exception:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    if not should_send_health_alert(raw, key, now):
        return False
    try:
        minio_client.put_object(
            Bucket=bucket_gold,
            Key=HEALTH_DEDUP_KEY,
            Body=json.dumps(mark_health_alert(raw, key, now), indent=2).encode("utf-8"),
        )
    except Exception as exc:  # dedup bookkeeping must not block the alert
        log.warning("failure-alert dedup write failed: %s", sanitize_error_text(exc))
    return True


def notify_task_failure(
    context: Mapping[str, Any] | None,
    *,
    bot_token: str,
    chat_id: str,
    sender: Sender | None = None,
    minio_client: Any = None,
    bucket_gold: str = "secops-gold",
    now: datetime | None = None,
) -> bool:
    """Send a Telegram message for a failed task. Returns True when delivered; never raises.

    When `minio_client` is given the alert is throttled per `dag:task` (shared health cooldown), which
    protects high-frequency DAGs such as the 15-minute detector from message storms.
    """
    try:
        if not bot_token or not chat_id:
            return False
        details = extract_failure_details(context)
        if minio_client is not None:
            key = f"task_failure:{details['dag']}:{details['task']}"
            if not _dedup_allows(minio_client, bucket_gold, key, now or datetime.now(timezone.utc)):
                return False
        text = format_health_telegram("task_failed", details)
        return bool((sender or send_telegram_message)(bot_token, chat_id, text))
    except Exception as exc:
        log.warning("failure alert not delivered: %s", sanitize_error_text(exc))
        return False
