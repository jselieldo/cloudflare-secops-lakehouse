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
