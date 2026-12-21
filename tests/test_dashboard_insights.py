import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1] / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from insights import (  # noqa: E402
    api_headline,
    build_overview_insights,
    fmt_int,
    geo_headline,
    overview_headline,
)


def test_fmt_int_uses_pt_thousands() -> None:
    assert fmt_int(41165) == "41.165"


def test_overview_headline_prioritizes_high_alerts() -> None:
    facts = {"high_alerts": 3, "alert_count": 3, "errors_5xx": 818}
    assert overview_headline(facts) == "3 alertas HIGH pedem revisão nesta janela"


def test_overview_headline_falls_back_to_5xx_when_no_alerts() -> None:
    facts = {"high_alerts": 0, "alert_count": 0, "errors_5xx": 12}
    assert "12 respostas 5xx" in overview_headline(facts)


def test_ti_allowed_insight_is_critical_only_when_waf_passed() -> None:
    blocked = build_overview_insights(
        {"total_events": 100, "allowed": 90, "blocked": 10, "alert_count": 0, "high_alerts": 0, "ti_hits": 10, "ti_allowed": 0}
    )
    allowed = build_overview_insights(
        {"total_events": 100, "allowed": 90, "blocked": 10, "alert_count": 0, "high_alerts": 0, "ti_hits": 10, "ti_allowed": 2}
    )
    assert any(item.tone == "positive" and "mitigados" in item.title for item in blocked)
    assert any(item.tone == "critical" and "passaram pelo WAF" in item.title for item in allowed)


def test_geo_and_api_headlines_use_computed_facts() -> None:
    geo = geo_headline({"top_country": "BR", "top_country_share": 0.98, "top_blocked_country": "US", "top_blocked_country_n": 362})
    api = api_headline({"errors_5xx": 818, "worst_p95_path": "/healthz", "worst_p95_ms": 6231.5})
    assert "BR concentra" in geo
    assert "US lidera mitigações" in geo
    assert "/healthz" in api
    assert "818" in api
