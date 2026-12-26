"""Telegram alert on Airflow task failure: content, redaction, throttling and fail-safety."""

from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from secops_lakehouse.ops.failure_alert import (
    extract_failure_details,
    notify_task_failure,
    sanitize_error_text,
)
from secops_lakehouse.ops.pipeline_health import HEALTH_DEDUP_KEY

FAKE_TOKEN = "123456789:AAFakeTokenForTestsOnly_0123456789abc"


def _context(exc: Exception | None = None, dag_id: str = "cloudflare_secops_phase1", task_id: str = "sync_r2_to_bronze") -> dict:
    ti = SimpleNamespace(dag_id=dag_id, task_id=task_id, run_id="scheduled__2026-12-19T01:00:00+00:00", try_number=4, max_tries=3)
    return {
        "ti": ti,
        "logical_date": datetime(2026, 12, 19, 1, 0, tzinfo=timezone.utc),
        "exception": exc if exc is not None else RuntimeError("PutObject failed: 520 Unknown"),
    }


class _FakeMinio:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def get_object(self, Bucket: str, Key: str) -> dict:  # noqa: N803
        if (Bucket, Key) not in self.objects:
            raise KeyError(Key)
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def put_object(self, Bucket: str, Key: str, Body: bytes) -> None:  # noqa: N803
        self.objects[(Bucket, Key)] = Body


def test_details_describe_the_failed_task() -> None:
    details = extract_failure_details(_context())
    assert details["dag"] == "cloudflare_secops_phase1"
    assert details["task"] == "sync_r2_to_bronze"
    assert details["attempt"] == "4/4"
    assert details["logical_date"].startswith("2026-12-19T01:00:00")
    assert details["error_type"] == "RuntimeError"
    assert "520" in details["error"]


def test_details_survive_empty_or_partial_context() -> None:
    assert extract_failure_details(None)["dag"] == "unknown"
    assert extract_failure_details({"reason": "zombie"})["error"] == "zombie"


def test_sanitize_redacts_tokens_and_truncates() -> None:
    raw = (
        f"HTTPError for https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage; "
        "endpoint https://admin:hunter2@minio.local/x; aws_secret_access_key=ABCDEF123456 password: s3cr3t"
    )
    clean = sanitize_error_text(raw)
    for leaked in (FAKE_TOKEN, "hunter2", "ABCDEF123456", "s3cr3t"):
        assert leaked not in clean
    assert len(sanitize_error_text("x" * 5000)) <= 400


def test_notify_sends_sanitized_message_to_telegram() -> None:
    sent: list[tuple[str, str, str]] = []
    exc = RuntimeError(f"boom bot{FAKE_TOKEN} token=abc123secret")
    ok = notify_task_failure(
        _context(exc), bot_token="tok", chat_id="42", sender=lambda t, c, m: sent.append((t, c, m)) or True
    )
    assert ok is True
    (_, chat, text), = sent
    assert chat == "42"
    assert "task_failed" in text and "sync_r2_to_bronze" in text
    assert FAKE_TOKEN not in text and "abc123secret" not in text


def test_notify_is_silent_without_credentials() -> None:
    called: list[int] = []
    assert notify_task_failure(_context(), bot_token="", chat_id="42", sender=lambda *a: called.append(1) or True) is False
    assert notify_task_failure(_context(), bot_token="tok", chat_id="", sender=lambda *a: called.append(1) or True) is False
    assert called == []


def test_notify_never_raises_when_telegram_fails() -> None:
    def boom(*_a: str) -> bool:
        raise ConnectionError("telegram down")

    assert notify_task_failure(_context(), bot_token="tok", chat_id="42", sender=boom) is False


def test_notify_is_throttled_per_dag_and_task_when_state_is_provided() -> None:
    minio = _FakeMinio()
    sent: list[str] = []
    sender = lambda t, c, m: sent.append(m) or True  # noqa: E731
    t0 = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    detector = _context(dag_id="cloudflare_secops_phase2_detector", task_id="detect_and_alert")

    assert notify_task_failure(detector, bot_token="t", chat_id="c", sender=sender, minio_client=minio, now=t0)
    assert not notify_task_failure(
        detector, bot_token="t", chat_id="c", sender=sender, minio_client=minio, now=t0 + timedelta(minutes=15)
    )
    # Another task is not throttled by the first one.
    assert notify_task_failure(
        _context(), bot_token="t", chat_id="c", sender=sender, minio_client=minio, now=t0 + timedelta(minutes=15)
    )
    # After the cooldown the detector can alert again.
    assert notify_task_failure(
        detector, bot_token="t", chat_id="c", sender=sender, minio_client=minio, now=t0 + timedelta(hours=3)
    )
    assert len(sent) == 3
    state = json.loads(minio.objects[("secops-gold", HEALTH_DEDUP_KEY)])
    assert "task_failure:cloudflare_secops_phase2_detector:detect_and_alert" in state


def test_notify_still_alerts_when_dedup_state_is_unreadable() -> None:
    class BrokenMinio:
        def get_object(self, **_kw: str) -> dict:
            raise ConnectionError("minio down")

        def put_object(self, **_kw: str) -> None:
            raise ConnectionError("minio down")

    sent: list[str] = []
    ok = notify_task_failure(
        _context(), bot_token="t", chat_id="c", sender=lambda t, c, m: sent.append(m) or True, minio_client=BrokenMinio()
    )
    assert ok is True and len(sent) == 1
