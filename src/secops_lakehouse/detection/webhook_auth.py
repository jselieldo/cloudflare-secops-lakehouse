"""HMAC-SHA256 webhook signing & verification with timestamp replay protection."""

from __future__ import annotations

import hashlib
import hmac
import time


def sign_webhook_payload(payload_bytes: bytes, secret: str, timestamp: int | None = None) -> dict[str, str]:
    """Generate `X-SecOps-Timestamp` and `X-SecOps-Signature` (HMAC-SHA256) headers.

    Signature covers `"{timestamp}.{payload}"` to prevent both tampering and replay attacks.
    """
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
    max_skew_seconds: int = 300,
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
