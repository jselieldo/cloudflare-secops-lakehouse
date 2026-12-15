"""Security tests: dual-stack IPv6 CIDRIndex, SQL date validation, and HMAC-SHA256 anti-replay."""

import pytest

from secops_lakehouse.detection.cidr_index import CIDRIndex
from secops_lakehouse.detection.webhook_auth import sign_webhook_payload, verify_webhook_signature
from secops_lakehouse.pipelines.build_silver_gold import validate_date_str


def test_cidr_index_dual_stack_ipv4_and_ipv6() -> None:
    idx = CIDRIndex.from_cidrs(
        [
            ("192.0.2.0/24", "firehol_v4"),
            ("2001:db8:abcd::/48", "firehol_v6"),
        ]
    )
    assert idx.lookup("192.0.2.42") == {"firehol_v4"}
    assert idx.lookup("2001:db8:abcd::1234") == {"firehol_v6"}
    assert idx.lookup("2001:db8:ffff::1") == set()


def test_validate_date_str_rejects_sql_injection() -> None:
    assert validate_date_str("20261214") == "20261214"
    with pytest.raises(ValueError):
        validate_date_str("20261214'; DROP TABLE users;--")
    with pytest.raises(ValueError):
        validate_date_str("2026-12-14")
    with pytest.raises(ValueError):
        validate_date_str("20269999")


def test_hmac_webhook_signature_and_replay_protection() -> None:
    body = b'{"rule":"TEST_SOAR","severity":"HIGH"}'
    secret = "super-secret-key"
    headers = sign_webhook_payload(body, secret, timestamp=1_700_000_000)

    # Valid within 300s window
    assert verify_webhook_signature(
        body, secret, headers["X-SecOps-Timestamp"], headers["X-SecOps-Signature"], now_ts=1_700_000_120
    )

    # Tampered body rejected
    assert not verify_webhook_signature(
        b'{"rule":"FORGED"}', secret, headers["X-SecOps-Timestamp"], headers["X-SecOps-Signature"], now_ts=1_700_000_120
    )

    # Replay after >300s rejected
    assert not verify_webhook_signature(
        body, secret, headers["X-SecOps-Timestamp"], headers["X-SecOps-Signature"], now_ts=1_700_000_500
    )
