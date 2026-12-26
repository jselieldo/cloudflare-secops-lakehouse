"""HMAC-SHA256 webhook signing, HTTP dispatch, and verification with 300s replay protection."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from typing import Any

import requests

WEBHOOK_MAX_SKEW_SECONDS = 300
# Cloudflare Browser Integrity Check blocks stock library UAs such as Python-urllib/*.
SECOPS_WEBHOOK_USER_AGENT = os.getenv("SECOPS_WEBHOOK_USER_AGENT", "SecOps-Lakehouse-Alert/1.0").strip() or "SecOps-Lakehouse-Alert/1.0"


def serialize_webhook_payload(payload: dict[str, Any]) -> bytes:
    """Deterministic compact UTF-8 JSON serialization signed and sent over the wire."""
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def sign_webhook_payload(payload_bytes: bytes, secret: str, timestamp: int | None = None) -> dict[str, str]:
    """Generate `X-SecOps-Timestamp` and `X-SecOps-Signature` (HMAC-SHA256) headers.

    Signature covers `"{timestamp}.{payload}"` to prevent both tampering and replay attacks.
    Never emits the shared secret in cleartext headers.
    """
    if not secret:
        raise ValueError("Webhook HMAC secret must not be empty")
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = f"{ts}.".encode("utf-8") + payload_bytes
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "X-SecOps-Timestamp": str(ts),
        "X-SecOps-Signature": f"sha256={sig}",
    }


def verify_webhook_signature(
    payload_bytes: bytes,
    secret: str,
    timestamp_header: str,
    signature_header: str,
    max_skew_seconds: int = WEBHOOK_MAX_SKEW_SECONDS,
    now_ts: int | None = None,
) -> bool:
    """Constant-time verification of HMAC-SHA256 signature and timestamp freshness."""
    if not secret or not timestamp_header or not signature_header:
        return False
    try:
        ts = int(timestamp_header)
    except ValueError:
        return False
    current = int(time.time()) if now_ts is None else int(now_ts)
    if abs(current - ts) > max_skew_seconds:
        return False

    expected = sign_webhook_payload(payload_bytes, secret, timestamp=ts)["X-SecOps-Signature"]
    return hmac.compare_digest(expected, signature_header.strip())


def post_signed_webhook(
    url: str,
    payload: dict[str, Any],
    secret: str,
    timeout: int = 15,
    timestamp: int | None = None,
) -> requests.Response:
    """Serialize `payload`, sign raw bytes with HMAC-SHA256 + timestamp, and POST to `url`.

    Sends a non-stock `User-Agent` (configurable via `SECOPS_WEBHOOK_USER_AGENT`) so Cloudflare Browser
    Integrity Check does not treat the call as a stock Python HTTP client.
    """
    if not url:
        raise ValueError("Webhook URL must not be empty")
    raw_body = serialize_webhook_payload(payload)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": SECOPS_WEBHOOK_USER_AGENT,
        **sign_webhook_payload(raw_body, secret=secret, timestamp=timestamp),
    }
    resp = requests.post(url, data=raw_body, headers=headers, timeout=timeout)
    resp.raise_for_status()
    return resp
