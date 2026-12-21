"""Unit tests for Phase 2 detection rules and alert deduplication."""

import pandas as pd

from secops_lakehouse.detection.rules import evaluate_window, filter_dedup_alerts, format_telegram_message


def _base_row(**overrides) -> dict:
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
        "SecurityAction": "",
        "user_id": "user-1",
        "account_id": "acc-1",
        "is_threat_intel_match": False,
        "threat_sources": "",
    }
    row.update(overrides)
    return row


def test_security_txt_threat_intel_is_ignored() -> None:
    df = pd.DataFrame(
        [
            _base_row(
                ClientIP="192.0.2.54",
                ClientRequestURI="/.well-known/security.txt",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            )
        ]
    )
    assert evaluate_window(df) == []


def test_threat_intel_200_on_api_triggers_high_alert() -> None:
    df = pd.DataFrame(
        [
            _base_row(
                ClientIP="203.0.113.10",
                ClientRequestURI="/api/sales",
                is_threat_intel_match=True,
                threat_sources="feodo_tracker",
            )
        ]
    )
    alerts = evaluate_window(df)
    assert len(alerts) == 1
    assert alerts[0].rule == "THREAT_INTEL_ALLOWED_200"
    assert alerts[0].severity == "HIGH"


def test_same_state_different_cities_does_not_trigger_impossible_travel() -> None:
    df = pd.DataFrame(
        [
            _base_row(ClientIP="192.0.2.237", ClientRegionCode="RJ", ClientCity="Campos dos Goytacazes"),
            _base_row(ClientIP="2001:db8:388::1", ClientRegionCode="RJ", ClientCity="Rio de Janeiro"),
        ]
    )
    assert evaluate_window(df) == []


def test_different_states_in_same_window_triggers_impossible_travel() -> None:
    df = pd.DataFrame(
        [
            _base_row(ClientIP="192.0.2.237", ClientRegionCode="RJ", ClientCity="Rio de Janeiro"),
            _base_row(ClientIP="198.51.100.30", ClientRegionCode="SP", ClientCity="Sao Paulo"),
        ]
    )
    alerts = evaluate_window(df)
    assert any(a.rule == "IMPOSSIBLE_TRAVEL_REGION" for a in alerts)


def test_null_region_or_single_ip_does_not_trigger_impossible_travel() -> None:
    """Reproduces real-world schema-drift / GeoIP-gap false positive caught by SOC Copilot."""
    # Case 1: Same IP with null region ("BR-") + populated region ("BR-PA")
    df_null = pd.DataFrame(
        [
            _base_row(ClientIP="198.51.100.42", ClientRegionCode=None, ClientCity=None),
            _base_row(ClientIP="198.51.100.42", ClientRegionCode="PA", ClientCity="Belem"),
        ]
    )
    assert evaluate_window(df_null) == []

    # Case 2: Different IPs where one has empty region (incomplete GeoIP)
    df_empty_region = pd.DataFrame(
        [
            _base_row(ClientIP="198.51.100.42", ClientRegionCode="", ClientCity=""),
            _base_row(ClientIP="203.0.113.30", ClientRegionCode="PA", ClientCity="Belem"),
        ]
    )
    assert evaluate_window(df_empty_region) == []

    # Case 3: GeoIP jitter changing region on the exact same IP
    df_same_ip = pd.DataFrame(
        [
            _base_row(ClientIP="198.51.100.42", ClientRegionCode="PA", ClientCity="Belem"),
            _base_row(ClientIP="198.51.100.42", ClientRegionCode="SP", ClientCity="Sao Paulo"),
        ]
    )
    assert evaluate_window(df_same_ip) == []


def test_new_region_triggers_only_when_baseline_is_mature() -> None:
    df = pd.DataFrame([_base_row(ClientRegionCode="BA", ClientCity="Salvador")])
    immature = pd.DataFrame(
        [{"user_id": "user-1", "known_regions": ["RJ"], "known_countries": ["br"], "days_observed": 2}]
    )
    mature = pd.DataFrame(
        [{"user_id": "user-1", "known_regions": ["RJ"], "known_countries": ["br"], "days_observed": 5}]
    )
    assert evaluate_window(df, df_baseline=immature) == []
    alerts = evaluate_window(df, df_baseline=mature)
    assert len(alerts) == 1
    assert alerts[0].rule == "NEW_REGION_FOR_USER"


def test_auth_bruteforce_success_and_dedup() -> None:
    rows = [_base_row(ClientRequestURI="/api/auth/callback/credentials", EdgeResponseStatus=401, user_id=None) for _ in range(20)]
    rows.append(_base_row(ClientRequestURI="/api/auth/session", EdgeResponseStatus=200, user_id="user-1"))
    alerts = evaluate_window(pd.DataFrame(rows))
    assert any(a.rule == "AUTH_BRUTEFORCE_SUCCESS" for a in alerts)

    to_send, state = filter_dedup_alerts(alerts, {}, now_ts=1000.0, cooldown_seconds=7200)
    assert len(to_send) == 1
    assert "AUTH_BRUTEFORCE_SUCCESS" in format_telegram_message(to_send[0])

    # Second run within cooldown should suppress duplicate
    to_send_2, _ = filter_dedup_alerts(alerts, state, now_ts=2000.0, cooldown_seconds=7200)
    assert to_send_2 == []


def test_cloudflare_error_page_assets_do_not_trigger_threat_intel_200() -> None:
    """WAF-blocked scanners still fetch the CF error page CSS with 200; that must not alert."""
    df = pd.DataFrame(
        [
            _base_row(
                ClientIP="203.0.113.77",
                ClientRequestURI="/cdn-cgi/styles/cf.errors.css",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
            _base_row(
                ClientIP="203.0.113.77",
                ClientRequestURI="/cdn-cgi/styles/cf.errors.ie.css",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
        ]
    )
    assert evaluate_window(df) == []


def test_threat_intel_200_on_other_paths_still_alerts_with_cf_assets_present() -> None:
    df = pd.DataFrame(
        [
            _base_row(
                ClientIP="203.0.113.77",
                ClientRequestURI="/cdn-cgi/styles/cf.errors.css",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
            _base_row(
                ClientIP="203.0.113.77",
                ClientRequestURI="/login",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
        ]
    )
    alerts = evaluate_window(df)
    assert [a.rule for a in alerts] == ["THREAT_INTEL_ALLOWED_200"]
    assert alerts[0].details["hits"] == 1


def _new_asn_alerts() -> list:
    df = pd.DataFrame([_base_row(ClientASN=268930)])
    baseline = pd.DataFrame(
        [
            {
                "user_id": "user-1",
                "known_regions": ["RJ"],
                "known_countries": ["br"],
                "known_asns": [52993],
                "known_devices": ["desktop"],
                "days_observed": 6,
            }
        ]
    )
    alerts = evaluate_window(df, df_baseline=baseline)
    assert [a.rule for a in alerts] == ["NEW_ASN_FOR_USER"]
    return alerts


def test_new_asn_alert_is_throttled_once_per_day_per_user_and_asn() -> None:
    alerts = _new_asn_alerts()
    to_send, state = filter_dedup_alerts(alerts, {}, now_ts=0.0)
    assert len(to_send) == 1

    # Default 2h cooldown would have re-sent here; NEW_ASN must stay quiet for 24h.
    for now_ts in (7_300.0, 43_200.0, 86_000.0):
        again, state = filter_dedup_alerts(alerts, state, now_ts=now_ts)
        assert again == []

    after_day, _ = filter_dedup_alerts(alerts, state, now_ts=0.0 + 86_401.0)
    assert len(after_day) == 1


def test_new_asn_throttle_is_per_asn_and_other_rules_keep_default_cooldown() -> None:
    alerts = _new_asn_alerts()
    other = _new_asn_alerts()
    other[0].entity = "user-1:asn:999"
    _, state = filter_dedup_alerts(alerts, {}, now_ts=0.0)
    to_send, state = filter_dedup_alerts(other, state, now_ts=100.0)
    assert len(to_send) == 1  # different ASN is not throttled by the first one

    rows = [_base_row(ClientRequestURI="/api/auth/callback/credentials", EdgeResponseStatus=401, user_id=None) for _ in range(20)]
    rows.append(_base_row(ClientRequestURI="/api/auth/session", EdgeResponseStatus=200, user_id="user-1"))
    brute = [a for a in evaluate_window(pd.DataFrame(rows)) if a.rule == "AUTH_BRUTEFORCE_SUCCESS"]
    first, st = filter_dedup_alerts(brute, {}, now_ts=0.0)
    again, _ = filter_dedup_alerts(brute, st, now_ts=7_300.0)
    assert len(first) == 1 and len(again) == 1  # default 2h cooldown unchanged
