"""Tests for pipeline health, mature-baseline rules, join drift, retention, and HITL cases."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pandas as pd

from secops_lakehouse.detection.ip_safety import is_infra_allowlisted
from secops_lakehouse.detection.rules import evaluate_window
from secops_lakehouse.ops.cases import apply_case_decision, upsert_open_cases
from secops_lakehouse.ops.pipeline_health import detect_logpush_silence, is_heartbeat_stale, update_hourly_volume
from secops_lakehouse.ops.retention import apply_retention, keys_to_expire
from secops_lakehouse.pipelines.phase1_dates import resolve_phase1_target_date
from secops_lakehouse.quality.checks import run_quality_checks


class _FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class FakeS3Client:
    def __init__(self) -> None:
        self.store: dict[tuple[str, str], bytes] = {}

    def put_object(self, Bucket: str, Key: str, Body: bytes | str) -> None:  # noqa: N803
        raw = Body.encode("utf-8") if isinstance(Body, str) else Body
        self.store[(Bucket, Key)] = raw

    def get_paginator(self, name: str):
        assert name == "list_objects_v2"
        store = self.store

        class _Pager:
            def paginate(self, Bucket: str, Prefix: str = ""):  # noqa: N803
                contents = [
                    {"Key": key, "Size": len(body)}
                    for (b, key), body in sorted(store.items())
                    if b == Bucket and key.startswith(Prefix)
                ]
                return [{"Contents": contents}] if contents else [{}]

        return _Pager()

    def delete_object(self, Bucket: str, Key: str) -> None:  # noqa: N803
        self.store.pop((Bucket, Key), None)


def _row(**overrides) -> dict:
    row = {
        "ClientIP": "192.0.2.237",
        "ClientASN": 52993,
        "ClientCountry": "br",
        "ClientRegionCode": "RJ",
        "ClientCity": "Campos dos Goytacazes",
        "ClientDeviceType": "desktop",
        "ClientRequestHost": "app.example.com",
        "ClientRequestURI": "/api/notifications/unread",
        "EdgeResponseStatus": 200,
        "EdgeResponseBytes": 2400,
        "SecurityAction": "",
        "user_id": "user-1",
        "account_id": "acc-1",
        "is_threat_intel_match": False,
        "threat_sources": "",
    }
    row.update(overrides)
    return row


def test_quiet_hour_does_not_flag_logpush_silence() -> None:
    now = datetime(2026, 12, 17, 3, 10, tzinfo=timezone.utc)
    volume = {"hours": {"2026121403": 0, "2026121503": 0, "2026121603": 0}}
    assert detect_logpush_silence([], now, volume) is False


def test_busy_hour_without_recent_keys_flags_logpush_silence() -> None:
    now = datetime(2026, 12, 17, 15, 40, tzinfo=timezone.utc)
    volume = {"hours": {"2026121415": 8, "2026121515": 9, "2026121615": 7}}
    keys = ["20261217/20261217T150000Z_old.log.gz"]
    assert detect_logpush_silence(keys, now, volume) is True
    fresh = ["20261217/20261217T153000Z_new.log.gz"]
    assert detect_logpush_silence(fresh, now, volume) is False


def test_hourly_volume_and_stale_heartbeat() -> None:
    now = datetime(2026, 12, 17, 16, 0, tzinfo=timezone.utc)
    keys = ["20261217/20261217T160100Z_a.log.gz", "20261217/20261217T161000Z_b.log.gz"]
    updated = update_hourly_volume({}, keys, now)
    assert updated["hours"]["2026121716"] == 2
    stale = {"updated_at_utc": (now - timedelta(minutes=31)).isoformat()}
    fresh = {"updated_at_utc": (now - timedelta(minutes=10)).isoformat()}
    assert is_heartbeat_stale(stale, now) is True
    assert is_heartbeat_stale(fresh, now) is False


def test_allowlist_skips_threat_intel_and_keeps_external_alert() -> None:
    allow_df = pd.DataFrame(
        [
            _row(
                ClientIP="100.93.90.46",
                is_threat_intel_match=True,
                threat_sources="feodo_tracker",
                user_id=None,
            )
        ]
    )
    assert is_infra_allowlisted("100.93.90.46") is True
    assert evaluate_window(allow_df) == []

    protected_df = pd.DataFrame(
        [_row(ClientIP="198.51.100.10", is_threat_intel_match=True, threat_sources="feodo_tracker", user_id=None)]
    )
    assert evaluate_window(protected_df, protected_ips=["198.51.100.10"]) == []
    alerts = evaluate_window(
        pd.DataFrame([_row(ClientIP="198.51.100.77", is_threat_intel_match=True, threat_sources="feodo_tracker", user_id=None)])
    )
    assert any(a.rule == "THREAT_INTEL_ALLOWED_200" for a in alerts)


def test_new_asn_and_device_require_mature_baseline() -> None:
    df = pd.DataFrame([_row(ClientASN=64501, ClientDeviceType="mobile")])
    immature = pd.DataFrame(
        [
            {
                "user_id": "user-1",
                "days_observed": 2,
                "known_regions": ["RJ"],
                "known_countries": ["br"],
                "known_asns": [52993],
                "known_devices": ["desktop"],
            }
        ]
    )
    mature = immature.copy()
    mature["days_observed"] = 5
    assert evaluate_window(df, df_baseline=immature) == []
    rules = {a.rule for a in evaluate_window(df, df_baseline=mature)}
    assert "NEW_ASN_FOR_USER" in rules
    assert "NEW_DEVICE_FOR_USER" in rules
    known = pd.DataFrame([_row()])
    assert evaluate_window(known, df_baseline=mature) == []


def test_concurrent_session_ignores_same_device_ip_hop() -> None:
    hop = pd.DataFrame(
        [
            _row(ClientIP="192.0.2.237", ClientDeviceType="desktop"),
            _row(ClientIP="2001:db8:388::1", ClientDeviceType="desktop", ClientASN=22085),
        ]
    )
    assert all(a.rule != "CONCURRENT_SESSION_USER" for a in evaluate_window(hop))
    concurrent = pd.DataFrame(
        [
            _row(ClientIP="192.0.2.237", ClientDeviceType="desktop"),
            _row(ClientIP="198.51.100.40", ClientDeviceType="mobile"),
        ]
    )
    assert any(a.rule == "CONCURRENT_SESSION_USER" for a in evaluate_window(concurrent))


def test_shared_office_nat_does_not_fire_bruteforce() -> None:
    rows = []
    for i in range(34):
        rows.append(
            _row(
                ClientIP="203.0.113.44",
                ClientRequestURI="/api/auth/callback/credentials",
                EdgeResponseStatus=401,
                ClientRequestMethod="POST",
                user_id=None,
            )
        )
    for i in range(30):
        rows.append(
            _row(
                ClientIP="203.0.113.44",
                ClientRequestURI="/api/auth/callback/credentials",
                EdgeResponseStatus=200,
                ClientRequestMethod="POST",
                user_id=f"usr-office-{i % 20}",
            )
        )
    for i in range(40):
        rows.append(
            _row(
                ClientIP="203.0.113.44",
                ClientRequestURI="/api/auth/session",
                EdgeResponseStatus=200,
                user_id=f"usr-office-{i % 20}",
            )
        )
    alerts = evaluate_window(pd.DataFrame(rows))
    assert all(a.rule != "AUTH_BRUTEFORCE_SUCCESS" for a in alerts)

    attack = [
        _row(
            ClientIP="203.0.113.88",
            ClientRequestURI="/api/auth/callback/credentials",
            EdgeResponseStatus=401,
            user_id=None,
        )
        for _ in range(24)
    ]
    attack.append(
        _row(
            ClientIP="203.0.113.88",
            ClientRequestURI="/api/auth/session",
            EdgeResponseStatus=200,
            user_id="usr-victim",
        )
    )
    assert any(a.rule == "AUTH_BRUTEFORCE_SUCCESS" for a in evaluate_window(pd.DataFrame(attack)))


def test_distributed_stuffing_and_exfil_volume() -> None:
    rows = []
    for ip in ["203.0.113.71", "203.0.113.72", "203.0.113.73", "203.0.113.74", "203.0.113.75"]:
        for _ in range(4):
            rows.append(
                _row(
                    ClientIP=ip,
                    ClientRequestURI="/api/auth/callback/credentials",
                    EdgeResponseStatus=401,
                    user_id="usr-stuff",
                    account_id="acc-03",
                )
            )
    rows.append(
        _row(
            ClientIP="203.0.113.71",
            ClientRequestURI="/api/auth/session",
            EdgeResponseStatus=200,
            user_id="usr-stuff",
            account_id="acc-03",
        )
    )
    stuffing = evaluate_window(pd.DataFrame(rows))
    assert any(a.rule == "AUTH_STUFFING_DISTRIBUTED" for a in stuffing)
    assert all(a.rule != "AUTH_BRUTEFORCE_SUCCESS" for a in stuffing)

    exfil = evaluate_window(
        pd.DataFrame(
            [
                _row(ClientRequestURI="/api/sales", EdgeResponseBytes=21_000_000, user_id="usr-exfil"),
            ]
        )
    )
    assert any(a.rule == "AUTH_EXFIL_VOLUME" for a in exfil)
    noisy = evaluate_window(
        pd.DataFrame([_row(ClientRequestURI="/api/notifications/unread", user_id="usr-busy") for _ in range(120)]),
        df_baseline=pd.DataFrame(
            [{"user_id": "usr-busy", "days_observed": 10, "known_regions": ["RJ"], "known_countries": ["br"], "total_requests": 800}]
        ),
    )
    assert all(a.rule != "AUTH_EXFIL_VOLUME" for a in noisy)


def test_join_drift_is_observational_until_enforced() -> None:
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
                "user_id": "usr-1" if i < 2 else None,
            }
            for i in range(10)
        ]
    )
    df_ti = pd.DataFrame([{"cidr": "192.0.2.0/24", "ingested_at_utc": now_iso}])
    observed = run_quality_checks(df_silver, df_ti, prior_join_rates=[0.45, 0.46, 0.44], join_drift_enforce=False)
    drift = next(c for c in observed.checks if c.name == "loki_join_rate_drift")
    assert drift.passed is True
    assert observed.passed is True
    enforced = run_quality_checks(df_silver, df_ti, prior_join_rates=[0.45, 0.46, 0.44], join_drift_enforce=True)
    drift_enforced = next(c for c in enforced.checks if c.name == "loki_join_rate_drift")
    assert drift_enforced.passed is False
    assert enforced.passed is False


def test_truncated_loki_still_fails_quality() -> None:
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
    report = run_quality_checks(df_silver, loki_available=True, loki_truncated=True, require_loki_join=True)
    assert report.passed is False
    assert any(c.name == "loki_user_join_rate" and not c.passed for c in report.checks)


def test_phase1_backfill_date_and_retention_keeps_state() -> None:
    class Run:
        conf = {"target_date": "2026-12-16"}

    assert resolve_phase1_target_date(dag_run=Run(), ds_nodash="20261217") == "20261216"
    assert resolve_phase1_target_date(ds_nodash="20261217") == "20261216"

    now = datetime(2026, 12, 17, tzinfo=timezone.utc)
    keys = [
        "_state/detector_heartbeat.json",
        "user_baseline/latest.parquet",
        "cases/open.json",
        "alerts/dt=20261101/run.json",
        "http_enriched/dt=20261101/data.parquet",
        "quality_reports/dt=20261216.json",
    ]
    expired = keys_to_expire(keys, now, retain_days=30)
    assert "alerts/dt=20261101/run.json" in expired
    assert "http_enriched/dt=20261101/data.parquet" in expired
    assert "_state/detector_heartbeat.json" not in expired
    assert "cases/open.json" not in expired
    assert "quality_reports/dt=20261216.json" not in expired

    fake = FakeS3Client()
    for key in keys:
        fake.put_object("secops-gold", key, b"{}")
    stats = apply_retention(fake, ["secops-gold"], now=now, retain_days=30)
    assert stats["deleted"] >= 1
    assert ("secops-gold", "_state/detector_heartbeat.json") in fake.store
    assert ("secops-gold", "cases/open.json") in fake.store
    assert ("secops-gold", "alerts/dt=20261101/run.json") not in fake.store


def test_false_positive_case_does_not_reopen() -> None:
    alert = {
        "rule": "THREAT_INTEL_ALLOWED_200",
        "severity": "HIGH",
        "entity": "198.51.100.77",
        "summary": "ti",
        "detected_at_utc": "2026-12-17T16:00:00+00:00",
        "human_approved": False,
    }
    cases = upsert_open_cases([], [alert])
    updated, audit = apply_case_decision(cases, cases[0]["case_id"], "false_positive", "analyst")
    assert audit["cloudflare_challenge"] is False
    reopened = upsert_open_cases(updated, [alert])
    assert reopened[0]["status"] == "false_positive"
    assert json.dumps(audit)
