"""Unit tests for Threat Intel parsers and Loki RayID normalization."""

from secops_lakehouse.pipelines.extract_loki_crm import normalize_ray_id, parse_nestjs_http_line
from secops_lakehouse.pipelines.ingest_threat_intel import parse_netset_lines, parse_plain_ip_lines


def test_normalize_ray_id_strips_colo_suffix() -> None:
    assert normalize_ray_id("a691f49c8f1d3002-GRU") == "a691f49c8f1d3002"
    assert normalize_ray_id("A691F49C8F1D3002") == "a691f49c8f1d3002"
    assert normalize_ray_id("") is None
    assert normalize_ray_id(None) is None


def test_parse_nestjs_http_line_extracts_ray_and_user() -> None:
    sample = (
        '2026-12-13 00:41:51 [HTTP] [corr:a691f49c8f1d3002-GRU cf:a691f49c8f1d3002-GRU] info: '
        '{"event":"http.response","method":"GET","route":"/notifications/unread",'
        '"statusCode":200,"responseTimeMs":34,"accountId":"acc-1","userId":"usr-1"}'
    )
    parsed = parse_nestjs_http_line("1797122511000000000", sample)
    assert parsed is not None
    assert parsed["ray_id"] == "a691f49c8f1d3002"
    assert parsed["user_id"] == "usr-1"
    assert parsed["account_id"] == "acc-1"
    assert parsed["status_code"] == 200
    assert parsed["response_time_ms"] == 34


def test_parse_netset_lines_parses_dual_stack_and_skips_comments() -> None:
    lines = [
        "# FireHOL comment",
        "",
        "192.0.2.0/24",
        "198.51.100.10",
        "2001:db8::/32",
        "invalid-line",
    ]
    rows = parse_netset_lines(lines, source="firehol_level1", ingested_at="2026-12-13T00:00:00Z")
    assert len(rows) == 3
    assert rows[0]["cidr"] == "192.0.2.0/24"
    assert rows[0]["ip_version"] == 4
    assert rows[0]["ip_end_int"] - rows[0]["ip_start_int"] == 255
    assert rows[1]["cidr"] == "198.51.100.10/32"
    assert rows[2]["cidr"] == "2001:db8::/32"
    assert rows[2]["ip_version"] == 6


def test_parse_plain_ip_lines() -> None:
    lines = ["# header", "203.0.113.5", "not-an-ip"]
    rows = parse_plain_ip_lines(lines, source="feodo_tracker", category="botnet_c2", ingested_at="2026-12-13T00:00:00Z")
    assert len(rows) == 1
    assert rows[0]["ip"] == "203.0.113.5"
    assert rows[0]["category"] == "botnet_c2"
