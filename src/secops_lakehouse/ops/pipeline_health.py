"""Pipeline health helpers: Logpush silence, stale heartbeats, and health alerts."""

from __future__ import annotations

import html
import json
import re
from datetime import datetime, timedelta, timezone
from statistics import median
from typing import Any

KEY_TS_RE = re.compile(r"(20\d{6}T\d{6}Z)")
HEALTH_DEDUP_KEY = "_state/health_alert_dedup.json"
LOGPUSH_VOLUME_KEY = "_state/logpush_hourly.json"
HEARTBEAT_STALE_MINUTES = 30
LOGPUSH_GAP_MINUTES = 30
HEALTH_ALERT_COOLDOWN_SECONDS = 7200


def parse_r2_key_timestamp(key: str) -> datetime | None:
    match = KEY_TS_RE.search(str(key))
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def hour_bucket(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).strftime("%Y%m%d%H")


def newest_key_timestamp(keys: list[str]) -> datetime | None:
    stamps = [parse_r2_key_timestamp(k) for k in keys]
    valid = [ts for ts in stamps if ts is not None]
    return max(valid) if valid else None


def typical_files_for_hour(volume_state: dict[str, Any], now: datetime) -> float:
    hours = volume_state.get("hours") if isinstance(volume_state.get("hours"), dict) else {}
    clock = now.astimezone(timezone.utc).strftime("%H")
    samples = [int(v) for k, v in hours.items() if str(k).endswith(clock)]
    if len(samples) >= 3:
        return float(median(samples))
    all_samples = [int(v) for v in hours.values()]
    if len(all_samples) >= 3:
        return float(median(all_samples))
    return 0.0


def update_hourly_volume(volume_state: dict[str, Any], keys: list[str], now: datetime, retain_hours: int = 72) -> dict[str, Any]:
    hours = dict(volume_state.get("hours") or {})
    counts: dict[str, int] = {}
    for key in keys:
        ts = parse_r2_key_timestamp(key)
        if ts is None:
            continue
        bucket = hour_bucket(ts)
        counts[bucket] = counts.get(bucket, 0) + 1
    hours.update(counts)
    cutoff = hour_bucket(now - timedelta(hours=retain_hours))
    kept = {k: int(v) for k, v in hours.items() if str(k) >= cutoff}
    return {"hours": kept, "updated_at_utc": now.isoformat()}


def detect_logpush_silence(
    discovered_keys: list[str],
    now: datetime,
    volume_state: dict[str, Any],
    gap_minutes: int = LOGPUSH_GAP_MINUTES,
) -> bool:
    """Return True when this hour usually has Logpush files but none arrived recently."""
    typical = typical_files_for_hour(volume_state, now)
    if typical < 1:
        return False
    newest = newest_key_timestamp(discovered_keys)
    if newest is None:
        return True
    return (now - newest) > timedelta(minutes=gap_minutes)


def heartbeat_age_minutes(heartbeat: dict[str, Any], now: datetime) -> float | None:
    raw = heartbeat.get("updated_at_utc")
    if not raw:
        return None
    try:
        ts = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return max(0.0, (now - ts).total_seconds() / 60.0)


def is_heartbeat_stale(heartbeat: dict[str, Any], now: datetime, max_age_minutes: int = HEARTBEAT_STALE_MINUTES) -> bool:
    age = heartbeat_age_minutes(heartbeat, now)
    return age is not None and age > max_age_minutes


def should_send_health_alert(dedup_state: dict[str, Any], alert_key: str, now: datetime) -> bool:
    last = dedup_state.get(alert_key)
    if last is None:
        return True
    try:
        last_ts = float(last)
    except (TypeError, ValueError):
        return True
    return (now.timestamp() - last_ts) >= HEALTH_ALERT_COOLDOWN_SECONDS


def mark_health_alert(dedup_state: dict[str, Any], alert_key: str, now: datetime) -> dict[str, Any]:
    updated = dict(dedup_state)
    updated[alert_key] = now.timestamp()
    cutoff = now.timestamp() - (HEALTH_ALERT_COOLDOWN_SECONDS * 4)
    return {k: v for k, v in updated.items() if isinstance(v, (int, float)) and float(v) >= cutoff}


def format_health_telegram(title: str, details: dict[str, Any]) -> str:
    lines = ["⚠️ <b>SecOps Saúde do Pipeline</b>", f"<b>{html.escape(title)}</b>"]
    for key, value in details.items():
        lines.append(f"• <b>{html.escape(str(key))}:</b> <code>{html.escape(str(value))}</code>")
    return "\n".join(lines)


def load_json_state(raw_or_default: dict[str, Any] | None) -> dict[str, Any]:
    return dict(raw_or_default or {})


def dumps_state(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
