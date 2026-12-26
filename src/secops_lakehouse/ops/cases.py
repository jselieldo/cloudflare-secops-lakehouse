"""Lightweight incident cases persisted in Gold. Cloudflare challenge stays disabled."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

log = logging.getLogger(__name__)

OPEN_CASES_KEY = "cases/open.json"
EFFICACY_KEY = "_state/rule_efficacy.json"
HITL_AUDIT_KEY = "_state/hitl_audit.json"
PHASE3_OBSERVATION_KEY = "_state/phase3_observation.json"

VALID_CASE_STATUSES = {"open", "ack", "false_positive", "needs_hitl", "closed"}
FINALIZED_CASE_STATUSES = {"false_positive", "closed"}
DEFAULT_RETAIN_CLOSED_DAYS = 30
DEFAULT_MAX_CLOSED_CASES = 500


def case_id_for_alert(alert: dict[str, Any]) -> str:
    rule = str(alert.get("rule") or "unknown")
    entity = str(alert.get("entity") or "unknown")
    detected = str(alert.get("detected_at_utc") or "")[:19]
    return f"{rule}:{entity}:{detected}"


def prune_cases(
    cases: list[dict[str, Any]],
    now: datetime | None = None,
    retain_closed_days: int = DEFAULT_RETAIN_CLOSED_DAYS,
    max_closed: int = DEFAULT_MAX_CLOSED_CASES,
) -> list[dict[str, Any]]:
    """Keep all active cases and prune finalized (`false_positive`/`closed`) ones older than `retain_closed_days`."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=retain_closed_days)
    active: list[dict[str, Any]] = []
    finalized: list[dict[str, Any]] = []
    for case in cases:
        status = str(case.get("status") or "open")
        if status not in FINALIZED_CASE_STATUSES:
            active.append(case)
            continue
        raw_ts = case.get("updated_at_utc") or case.get("detected_at_utc") or ""
        try:
            ts = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except ValueError:
            log.warning("Pruning finalized case %s with unparseable timestamp: %r", case.get("case_id"), raw_ts)
            continue
        if ts >= cutoff:
            finalized.append(case)

    finalized.sort(key=lambda c: str(c.get("updated_at_utc") or c.get("detected_at_utc") or ""), reverse=True)
    combined = active + finalized[:max(0, max_closed)]
    return sorted(combined, key=lambda c: str(c.get("detected_at_utc") or ""), reverse=True)


def upsert_open_cases(
    existing: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    now: datetime | None = None,
    retain_closed_days: int = DEFAULT_RETAIN_CLOSED_DAYS,
    max_closed: int = DEFAULT_MAX_CLOSED_CASES,
) -> list[dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    by_id = {str(c.get("case_id")): dict(c) for c in existing if c.get("case_id")}
    for alert in alerts:
        cid = case_id_for_alert(alert)
        if cid in by_id and by_id[cid].get("status") in FINALIZED_CASE_STATUSES:
            continue
        current = by_id.get(cid, {})
        by_id[cid] = {
            "case_id": cid,
            "status": current.get("status") or "open",
            "rule": alert.get("rule"),
            "severity": alert.get("severity"),
            "entity": alert.get("entity"),
            "summary": alert.get("summary"),
            "detected_at_utc": alert.get("detected_at_utc") or now.isoformat(),
            "updated_at_utc": now.isoformat(),
            "human_approved": bool(alert.get("human_approved", False)),
        }
    return prune_cases(list(by_id.values()), now=now, retain_closed_days=retain_closed_days, max_closed=max_closed)


def apply_case_decision(
    cases: list[dict[str, Any]],
    case_id: str,
    status: str,
    actor: str,
    now: datetime | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if status not in VALID_CASE_STATUSES:
        raise ValueError(f"invalid case status: {status}")
    now = now or datetime.now(timezone.utc)
    updated: list[dict[str, Any]] = []
    found = None
    for case in cases:
        item = dict(case)
        if str(item.get("case_id")) == case_id:
            item["status"] = status
            item["updated_at_utc"] = now.isoformat()
            item["actor"] = actor
            found = item
        updated.append(item)
    if found is None:
        raise KeyError(case_id)
    audit = {
        "case_id": case_id,
        "status": status,
        "actor": actor,
        "decided_at_utc": now.isoformat(),
        "cloudflare_challenge": False,
    }
    return updated, audit


def summarize_rule_efficacy(cases: list[dict[str, Any]], alerts: list[dict[str, Any]]) -> dict[str, Any]:
    by_rule: dict[str, dict[str, int]] = {}
    for alert in alerts:
        rule = str(alert.get("rule") or "unknown")
        bucket = by_rule.setdefault(rule, {"alerts": 0, "false_positive": 0, "acked": 0, "needs_hitl": 0})
        bucket["alerts"] += 1
    for case in cases:
        rule = str(case.get("rule") or "unknown")
        bucket = by_rule.setdefault(rule, {"alerts": 0, "false_positive": 0, "acked": 0, "needs_hitl": 0})
        status = str(case.get("status") or "")
        if status == "false_positive":
            bucket["false_positive"] += 1
        elif status == "ack":
            bucket["acked"] += 1
        elif status == "needs_hitl":
            bucket["needs_hitl"] += 1
    return {
        "updated_at_utc": datetime.now(timezone.utc).isoformat(),
        "rules": by_rule,
        "open_cases": sum(1 for c in cases if c.get("status") == "open"),
        "cloudflare_node_enabled": False,
        "crowdsec_bouncer_enabled": False,
    }


def phase3_observation_report(
    cases: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    decisions: list[dict[str, Any]] | None = None,
    allowlist: list[str] | None = None,
) -> dict[str, Any]:
    decision_ips = {
        str(d.get("value") or d.get("ip") or "")
        for d in (decisions or [])
        if d.get("value") or d.get("ip")
    }
    alert_ips: set[str] = set()
    for alert in alerts:
        details = alert.get("details") or {}
        if details.get("ip"):
            alert_ips.add(str(details["ip"]))
        for ip in details.get("ips") or []:
            alert_ips.add(str(ip))
        if alert.get("ip_for_intel"):
            alert_ips.add(str(alert["ip_for_intel"]))
    allow = {str(x) for x in (allowlist or []) if str(x)}
    return {
        "updated_at_utc": datetime.now(timezone.utc).isoformat(),
        "mode": "simulation",
        "cloudflare_node_enabled": False,
        "crowdsec_bouncer_enabled": False,
        "alerts": len(alerts),
        "open_cases": sum(1 for c in cases if c.get("status") == "open"),
        "false_positives": sum(1 for c in cases if c.get("status") == "false_positive"),
        "crowdsec_decisions": len(decisions or []),
        "overlap_detector_ips": sorted(decision_ips & alert_ips),
        "allowlist_hits": sorted(decision_ips & allow),
        "enforcement_decisions_created": 0,
        "note": "CrowdSec permanece em observação. Challenge Cloudflare continua desligado e atrás de HITL.",
    }
