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
            ),
            # Percent-encoded dot evasion observed in production (`/%2ewell-known/security%2etxt`)
            _base_row(
                ClientIP="192.0.2.70",
                ClientRequestURI="/%2ewell-known/security%2etxt",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
            _base_row(
                ClientIP="192.0.2.70",
                ClientRequestURI="/%252ewell-known/SECURITY%252ETXT?probe=1",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
        ]
    )
    assert evaluate_window(df) == []

    # Path traversal under a benign prefix MUST still trigger THREAT_INTEL_ALLOWED_200 if it got 200 OK
    df_traversal = pd.DataFrame(
        [
            _base_row(
                ClientIP="192.0.2.71",
                ClientRequestURI="/cdn-cgi/styles/%2e%2e/%2e%2e/.env",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            )
        ]
    )
    assert len(evaluate_window(df_traversal)) == 1


def test_robots_txt_and_favicon_threat_intel_are_ignored() -> None:
    df = pd.DataFrame(
        [
            _base_row(
                ClientIP="203.0.113.93",
                ClientRequestURI="/robots.txt",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
            _base_row(
                ClientIP="203.0.113.93",
                ClientRequestURI="/favicon.ico",
                is_threat_intel_match=True,
                threat_sources="firehol_level2",
                user_id=None,
            ),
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


def test_new_region_domestic_vs_foreign_realtime_notification_gate() -> None:
    from secops_lakehouse.detection.detector_runner import should_notify_realtime

    mature = pd.DataFrame(
        [{"user_id": "user-1", "known_regions": ["RJ"], "known_countries": ["br"], "days_observed": 5}]
    )
    # Domestic state hop in Brazil (e.g. 4G/5G Vivo/Claro PGW RJ -> ES, even with uppercase 'BR')
    domestic_df = pd.DataFrame([_base_row(ClientCountry="BR", ClientRegionCode="ES", ClientCity="Vitoria")])
    dom_alerts = evaluate_window(domestic_df, df_baseline=mature)
    assert len(dom_alerts) == 1
    assert dom_alerts[0].rule == "NEW_REGION_FOR_USER"
    assert dom_alerts[0].details["new_countries"] == []
    assert should_notify_realtime(dom_alerts[0], notify_observation_rules=False) is False
    assert should_notify_realtime(dom_alerts[0], notify_observation_rules=True) is True

    # Foreign country login (BR -> US) MUST notify in real time even when observation flag is off
    foreign_df = pd.DataFrame([_base_row(ClientCountry="US", ClientRegionCode="NY", ClientCity="New York")])
    for_alerts = evaluate_window(foreign_df, df_baseline=mature)
    assert len(for_alerts) == 1
    assert for_alerts[0].details["new_countries"] == ["us"]
    assert should_notify_realtime(for_alerts[0], notify_observation_rules=False) is True


def test_concurrent_session_same_ipv6_lan_64_is_ignored_and_realtime_gate() -> None:
    """Same IPv6 /64 residential Wi-Fi (desktop + mobile) equals same IPv4 NAT and must stay silent."""
    from secops_lakehouse.detection.detector_runner import should_notify_realtime

    # Case 1: Real production false positive — iPhone + desktop on exact same home Wi-Fi /64 in PA
    same_wifi_v6 = pd.DataFrame(
        [
            _base_row(
                ClientIP="2001:db8:ff67:386:5d65:a2bf:9dc7:315a",
                ClientASN=263320,
                ClientRegionCode="PA",
                ClientCity="Santa Barbara do Para",
                ClientDeviceType="desktop",
            ),
            _base_row(
                ClientIP="2001:db8:ff67:386:ed33:7c93:4029:3169",
                ClientASN=263320,
                ClientRegionCode="PA",
                ClientCity="Santa Barbara do Para",
                ClientDeviceType="mobile",
            ),
        ]
    )
    assert all(a.rule != "CONCURRENT_SESSION_USER" for a in evaluate_window(same_wifi_v6))

    # Case 2: PC on home fiber + mobile on 4G in the SAME state (RJ) -> persisted in Gold/Dashboard,
    # but suppressed from real-time Telegram/SOAR push unless observation notifications are enabled
    same_state_two_nets = pd.DataFrame(
        [
            _base_row(
                ClientIP="2001:db8:214:9b8c:18f4:1f5a:8627:5148",
                ClientASN=26615,
                ClientRegionCode="RJ",
                ClientCity="Rio de Janeiro",
                ClientDeviceType="mobile",
            ),
            _base_row(
                ClientIP="2001:db8:d41:bb27:4e8e:3ff3:c65:7bee",
                ClientASN=7738,
                ClientRegionCode="RJ",
                ClientCity="Nova Iguacu",
                ClientDeviceType="desktop",
            ),
        ]
    )
    same_state_alerts = [a for a in evaluate_window(same_state_two_nets) if a.rule == "CONCURRENT_SESSION_USER"]
    assert len(same_state_alerts) == 1
    assert same_state_alerts[0].details["regions"] == ["BR-RJ"]
    assert len(same_state_alerts[0].details["networks"]) == 2
    assert should_notify_realtime(same_state_alerts[0], notify_observation_rules=False) is False
    assert should_notify_realtime(same_state_alerts[0], notify_observation_rules=True) is True

    # Case 3: Concurrent devices across DISTINCT states (e.g. RJ desktop + SP mobile) MUST push immediately
    cross_state = pd.DataFrame(
        [
            _base_row(ClientIP="192.0.2.10", ClientRegionCode="RJ", ClientDeviceType="desktop"),
            _base_row(ClientIP="198.51.100.20", ClientRegionCode="SP", ClientDeviceType="mobile"),
        ]
    )
    cross_alerts = [a for a in evaluate_window(cross_state) if a.rule == "CONCURRENT_SESSION_USER"]
    assert len(cross_alerts) == 1
    assert cross_alerts[0].details["regions"] == ["BR-RJ", "BR-SP"]
    assert should_notify_realtime(cross_alerts[0], notify_observation_rules=False) is True

    # Case 4: 3+ distinct networks simultaneously even within the same state MUST push immediately
    three_nets = pd.DataFrame(
        [
            _base_row(ClientIP="192.0.2.10", ClientRegionCode="RJ", ClientDeviceType="desktop"),
            _base_row(ClientIP="198.51.100.20", ClientRegionCode="RJ", ClientDeviceType="mobile"),
            _base_row(ClientIP="203.0.113.30", ClientRegionCode="RJ", ClientDeviceType="tablet"),
        ]
    )
    three_alerts = [a for a in evaluate_window(three_nets) if a.rule == "CONCURRENT_SESSION_USER"]
    assert len(three_alerts) == 1
    assert len(three_alerts[0].details["networks"]) == 3
    assert should_notify_realtime(three_alerts[0], notify_observation_rules=False) is True

