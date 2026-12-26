"""Unit tests for O(log M) CIDRIndex and Data Quality checks."""

from datetime import datetime, timezone

import pandas as pd

from secops_lakehouse.detection.cidr_index import CIDRIndex, ipv4_to_int
from secops_lakehouse.quality.checks import run_quality_checks


def test_cidr_index_handles_overlapping_and_edge_ranges() -> None:
    intervals = [
        (ipv4_to_int("192.0.2.0"), ipv4_to_int("192.0.2.255"), "firehol_level1"),
        (ipv4_to_int("192.0.2.128"), ipv4_to_int("192.0.2.191"), "firehol_level2"),
        (ipv4_to_int("198.51.100.10"), ipv4_to_int("198.51.100.10"), "feodo_tracker"),
    ]
    idx = CIDRIndex(intervals)
    assert len(idx) == 3
    assert idx.lookup("192.0.2.1") == {"firehol_level1"}
    assert idx.lookup("192.0.2.150") == {"firehol_level1", "firehol_level2"}
    assert idx.lookup("198.51.100.10") == {"feodo_tracker"}
    assert idx.lookup("198.51.100.11") == set()
    assert idx.lookup("2001:db8::1") == set()
    assert idx.lookup(None) == set()


def test_quality_checks_pass_on_valid_silver() -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    df_silver = pd.DataFrame(
        [
            {
                "EdgeStartTimestamp": now_iso,
                "RayID": "a691f49c8f1d3002",
                "ZoneName": "example.com",
                "ClientRequestSource": "eyeball",
                "ClientIP": "203.0.113.10",
                "ClientASN": 52993,
                "ClientCountry": "br",
                "ClientRegionCode": "RJ",
                "ClientRequestHost": "app.example.com",
                "ClientRequestURI": "/api/sales",
                "EdgeResponseStatus": 200,
                "SecurityAction": "",
                "user_id": "usr-1",
            }
        ]
    )
    df_ti = pd.DataFrame([{"cidr": "192.0.2.0/24", "ingested_at_utc": now_iso}])
    report = run_quality_checks(df_silver, df_ti)
    assert report.passed is True
    assert all(c.passed for c in report.checks)


def test_quality_checks_catch_non_eyeball_leakage() -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    df_silver = pd.DataFrame(
        [
            {
                "EdgeStartTimestamp": now_iso,
                "RayID": "a691f49c8f1d3002",
                "ZoneName": "example.com",
                "ClientRequestSource": "earlyHintsCache",
                "ClientIP": "203.0.113.10",
                "ClientASN": 52993,
                "ClientCountry": "br",
                "ClientRegionCode": "RJ",
                "ClientRequestHost": "app.example.com",
                "ClientRequestURI": "/api/sales",
                "EdgeResponseStatus": 504,
                "SecurityAction": "",
            }
        ]
    )
    report = run_quality_checks(df_silver)
    assert report.passed is False
    purity = next(c for c in report.checks if c.name == "eyeball_filter_purity")
    assert purity.passed is False
    assert purity.metric == 1


def test_quality_loki_join_drift_uses_eligible_crm_routes() -> None:
    """Christmas-like holiday traffic dominated by Grafana Cloud/n8n must not trip join-rate drift."""
    now_iso = datetime.now(timezone.utc).isoformat()
    rows = []
    # 18 machine-to-machine requests on non-CRM hosts (never carry user_id)
    for _ in range(18):
        rows.append(
            {
                "EdgeStartTimestamp": now_iso,
                "RayID": "a691f49c8f1d3000",
                "ZoneName": "example.net",
                "ClientRequestSource": "eyeball",
                "ClientIP": "203.0.113.10",
                "ClientASN": 15169,
                "ClientCountry": "us",
                "ClientRegionCode": "CA",
                "ClientRequestHost": "loki.example.net",
                "ClientRequestURI": "/loki/api/v1/query",
                "EdgeResponseStatus": 200,
                "SecurityAction": "",
                "user_id": None,
            }
        )
    # 2 authenticated CRM API requests (100% matched) -> global is 10%, eligible is 100%
    for i in range(2):
        rows.append(
            {
                "EdgeStartTimestamp": now_iso,
                "RayID": f"a691f49c8f1d300{i + 1}",
                "ZoneName": "example.com",
                "ClientRequestSource": "eyeball",
                "ClientIP": "203.0.113.20",
                "ClientASN": 18881,
                "ClientCountry": "br",
                "ClientRegionCode": "PA",
                "ClientRequestHost": "app.example.com",
                "ClientRequestURI": "/api/sales",
                "EdgeResponseStatus": 200,
                "SecurityAction": "",
                "user_id": f"usr-{i}",
            }
        )
    report = run_quality_checks(
        pd.DataFrame(rows),
        loki_available=True,
        loki_truncated=False,
        require_loki_join=True,
        prior_join_rates=[0.55, 0.56, 0.58, 0.52, 0.60, 0.55, 0.54],
        join_drift_enforce=True,
        loki_eligible_hosts=["app.example.com"],
    )
    assert report.passed is True
    drift = next(c for c in report.checks if c.name == "loki_join_rate_drift")
    assert drift.passed is True
    assert drift.metric == 1.0


def test_cases_pruning_keeps_active_and_recent_finalized() -> None:
    from datetime import timedelta

    from secops_lakehouse.ops.cases import prune_cases

    now = datetime(2026, 12, 26, 0, 0, tzinfo=timezone.utc)
    old_ts = (now - timedelta(days=45)).isoformat()
    recent_ts = (now - timedelta(days=5)).isoformat()
    cases = [
        {"case_id": "open-old", "status": "open", "detected_at_utc": old_ts, "updated_at_utc": old_ts},
        {"case_id": "hitl-old", "status": "needs_hitl", "detected_at_utc": old_ts, "updated_at_utc": old_ts},
        {"case_id": "fp-old", "status": "false_positive", "detected_at_utc": old_ts, "updated_at_utc": old_ts},
        {"case_id": "closed-recent", "status": "closed", "detected_at_utc": recent_ts, "updated_at_utc": recent_ts},
    ]
    pruned = prune_cases(cases, now=now, retain_closed_days=30, max_closed=10)
    ids = {c["case_id"] for c in pruned}
    assert ids == {"open-old", "hitl-old", "closed-recent"}
