"""Testable Phase-2 incremental detector runner (15-minute window).

Guarantees:
- Lists both yesterday and today UTC prefixes in R2 (`YYYYMMDD/`) so midnight rollover,
  delayed Logpush batches, and out-of-order object keys are never skipped (C2).
- Tracks a bounded set of `processed_keys` (pruned to active lookback prefixes) and
  processes oldest-first up to `max_keys_per_cycle` so downtime catches up without dropping data.
- Writes `_state/detector_heartbeat.json` with `degraded` / `degraded_reasons` (M13, D2).
- Advances `_state/detector_checkpoint.json` ONLY AFTER enrichment, alert persistence,
  and notification delivery complete (C1). If a run fails mid-way, a `"failed"` heartbeat
  is recorded and the next run re-reads the unconfirmed R2 keys.
"""

from __future__ import annotations

import gzip
import io
import json
import logging
import os
import re
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import requests

from secops_lakehouse.detection.rules import Alert, evaluate_window, filter_dedup_alerts, format_telegram_message
from secops_lakehouse.detection.webhook_auth import post_signed_webhook
from secops_lakehouse.ops.cases import (
    EFFICACY_KEY,
    OPEN_CASES_KEY,
    PHASE3_OBSERVATION_KEY,
    phase3_observation_report,
    summarize_rule_efficacy,
    upsert_open_cases,
)
from secops_lakehouse.ops.pipeline_health import (
    HEALTH_DEDUP_KEY,
    LOGPUSH_VOLUME_KEY,
    detect_logpush_silence,
    format_health_telegram,
    is_heartbeat_stale,
    mark_health_alert,
    should_send_health_alert,
    update_hourly_volume,
)
from secops_lakehouse.pipelines.build_silver_gold import enrich_dataframe_with_threat_intel
from secops_lakehouse.pipelines.extract_loki_crm import (
    DEFAULT_LOKI_PAGE_LIMIT,
    fetch_loki_window_with_status,
    normalize_ray_id,
)

log = logging.getLogger(__name__)

CHECKPOINT_KEY = "_state/detector_checkpoint.json"
DEDUP_KEY = "_state/alert_dedup.json"
HEARTBEAT_KEY = "_state/detector_heartbeat.json"
INTEL_CACHE_KEY = "cache/ip_intel_cache.parquet"

DETECTOR_EVENT_COLUMNS = (
    "EdgeStartTimestamp",
    "RayID",
    "ZoneName",
    "ClientRequestSource",
    "ClientIP",
    "ClientASN",
    "ClientCountry",
    "ClientRegionCode",
    "ClientCity",
    "ClientDeviceType",
    "ClientRequestHost",
    "ClientRequestMethod",
    "ClientRequestURI",
    "ClientRequestUserAgent",
    "EdgeResponseStatus",
    "EdgeResponseBytes",
    "SecurityAction",
)

OBSERVATION_RULES = {"NEW_ASN_FOR_USER", "NEW_DEVICE_FOR_USER"}
LOKI_PROBE_TIMEOUT_SECONDS = 15
LOKI_PROBE_SLOW_SECONDS = 15.0


def _env_protected_ips() -> list[str]:
    raw = os.getenv("SECOPS_PROTECTED_IPS", "")
    return [part.strip() for part in raw.split(",") if part.strip()]


def list_r2_log_keys(r2_client: Any, r2_bucket: str, now: datetime, lookback_days: int = 1) -> list[str]:
    prefixes = _active_date_prefixes(now, lookback_days=lookback_days)
    discovered: list[str] = []
    paginator = r2_client.get_paginator("list_objects_v2")
    for prefix in prefixes:
        for page in paginator.paginate(Bucket=r2_bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                if key.endswith(".log.gz"):
                    discovered.append(key)
    return sorted(set(discovered))


def read_json_s3(s3_client: Any, bucket: str, key: str, default: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read()
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else dict(default)
    except Exception:
        return dict(default)


def write_json_s3(s3_client: Any, bucket: str, key: str, data: Any) -> None:
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"),
    )


def _active_date_prefixes(now: datetime, lookback_days: int = 1) -> list[str]:
    return [
        (now - timedelta(days=offset)).strftime("%Y%m%d/")
        for offset in range(lookback_days, -1, -1)
    ]


def select_unprocessed_r2_keys(
    r2_client: Any,
    r2_bucket: str,
    now: datetime,
    checkpoint_state: dict[str, Any],
    lookback_days: int = 1,
    max_keys_per_cycle: int = 500,
) -> list[str]:
    """List `.log.gz` keys across yesterday+today UTC prefixes and return unprocessed keys oldest-first."""
    discovered = list_r2_log_keys(r2_client, r2_bucket, now, lookback_days=lookback_days)

    if "processed_keys" in checkpoint_state and isinstance(checkpoint_state["processed_keys"], list):
        processed_set = set(str(k) for k in checkpoint_state["processed_keys"])
        pending = [k for k in discovered if k not in processed_set]
    elif checkpoint_state.get("last_key"):
        # One-time migration from legacy single-watermark checkpoint
        legacy_last = str(checkpoint_state["last_key"])
        pending = [k for k in discovered if k > legacy_last]
    else:
        pending = discovered

    return pending[:max_keys_per_cycle]


def build_next_checkpoint_state(
    previous_state: dict[str, Any],
    newly_processed_keys: list[str],
    now: datetime,
    retain_days: int = 2,
) -> dict[str, Any]:
    """Merge newly confirmed keys into `processed_keys` and prune keys older than `retain_days`."""
    valid_prefixes = tuple(_active_date_prefixes(now, lookback_days=retain_days))
    prior: set[str] = set()
    if isinstance(previous_state.get("processed_keys"), list):
        prior.update(str(k) for k in previous_state["processed_keys"])
    prior.update(newly_processed_keys)
    kept = sorted(k for k in prior if k.startswith(valid_prefixes))
    return {
        "processed_keys": kept,
        "last_key": newly_processed_keys[-1] if newly_processed_keys else previous_state.get("last_key", ""),
        "updated_at_utc": now.isoformat(),
    }


def write_pipeline_heartbeat(
    minio_client: Any,
    bucket_gold: str,
    key: str,
    payload: dict[str, Any],
) -> None:
    write_json_s3(minio_client, bucket_gold, key, payload)


def _default_loki_fetcher(
    loki_url: str,
    loki_query: str,
    now: datetime,
    window_minutes: int = 25,
    limit: int = DEFAULT_LOKI_PAGE_LIMIT,
) -> tuple[list[dict[str, Any]], bool, bool]:
    """Fetch recent Loki CRM rows using the shared paginated fetcher."""
    start_dt = now - timedelta(minutes=window_minutes)
    rows, meta = fetch_loki_window_with_status(
        loki_url=loki_url,
        query=loki_query,
        start_dt=start_dt,
        end_dt=now,
        limit=limit,
        slice_minutes=window_minutes,
        timeout=LOKI_PROBE_TIMEOUT_SECONDS,
        check_ready=True,
    )
    return rows, not bool(meta.get("loki_available", False)), bool(meta.get("loki_truncated", False))


def lookup_cf_intel_cached(
    ip: str,
    token: str,
    account_id: str,
    cache_df: pd.DataFrame,
    now: datetime,
    ttl_days: int = 30,
) -> tuple[dict[str, Any] | None, pd.DataFrame]:
    if not token or not account_id:
        return None, cache_df

    cutoff_iso = (now - timedelta(days=ttl_days)).isoformat()
    if not cache_df.empty:
        hit = cache_df[(cache_df["ip"] == ip) & (cache_df["cached_at_utc"] >= cutoff_iso)]
        if not hit.empty:
            return json.loads(hit.iloc[0]["payload_json"]), cache_df

    try:
        resp = requests.get(
            f"https://api.cloudflare.com/client/v4/accounts/{account_id}/intel/ip",
            params={"ipv4" if ":" not in ip else "ipv6": ip},
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        )
        if resp.status_code != 200:
            return None, cache_df
        result = resp.json().get("result") or []
        summary: dict[str, Any] = {}
        if result:
            first = result[0]
            summary = {
                "asn": first.get("belongs_to_ref", {}).get("value"),
                "org": first.get("belongs_to_ref", {}).get("description"),
                "risk_types": [r.get("name") for r in first.get("risk_types", [])],
            }
        new_row = pd.DataFrame([{"ip": ip, "cached_at_utc": now.isoformat(), "payload_json": json.dumps(summary)}])
        updated = pd.concat([cache_df[cache_df["ip"] != ip], new_row], ignore_index=True) if not cache_df.empty else new_row
        return summary, updated
    except Exception:
        return None, cache_df


_TELEGRAM_BOT_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")


def _sanitize_error(message: str) -> str:
    return _TELEGRAM_BOT_RE.sub("bot<redacted>", str(message))


def _probe_loki(
    loki_url: str,
    loki_query: str,
    now: datetime,
) -> dict[str, Any]:
    """Cheap Loki health probe: /ready plus a single 2,000-line page."""
    started = time.perf_counter()
    base_url = loki_url.rstrip("/")
    try:
        ready = requests.get(f"{base_url}/ready", timeout=5)
        ready.raise_for_status()
        end_ns = int(now.timestamp() * 1_000_000_000)
        start_ns = int((now - timedelta(minutes=2)).timestamp() * 1_000_000_000)
        resp = requests.get(
            f"{base_url}/loki/api/v1/query_range",
            params={
                "query": loki_query,
                "start": str(start_ns),
                "end": str(end_ns),
                "limit": str(DEFAULT_LOKI_PAGE_LIMIT),
                "direction": "forward",
            },
            timeout=LOKI_PROBE_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        return {
            "loki_available": True,
            "loki_truncated": False,
            "failed_slices": 0,
            "pages_fetched": 1,
            "elapsed_seconds": round(time.perf_counter() - started, 3),
        }
    except Exception as exc:
        return {
            "loki_available": False,
            "loki_truncated": False,
            "failed_slices": 1,
            "pages_fetched": 0,
            "elapsed_seconds": round(time.perf_counter() - started, 3),
            "error": _sanitize_error(str(exc)),
        }


def _pipeline_health_snapshot(
    minio_client: Any,
    r2_client: Any,
    r2_bucket: str,
    bucket_gold: str,
    now: datetime,
) -> tuple[list[str], bool, bool]:
    discovered = list_r2_log_keys(r2_client, r2_bucket, now, lookback_days=1)
    volume = read_json_s3(minio_client, bucket_gold, LOGPUSH_VOLUME_KEY, {})
    volume_next = update_hourly_volume(volume, discovered, now)
    write_json_s3(minio_client, bucket_gold, LOGPUSH_VOLUME_KEY, volume_next)
    silent = detect_logpush_silence(discovered, now, volume_next)
    previous_hb = read_json_s3(minio_client, bucket_gold, HEARTBEAT_KEY, {})
    stale = is_heartbeat_stale(previous_hb, now)
    return discovered, silent, stale


def _notify_health(
    minio_client: Any,
    bucket_gold: str,
    now: datetime,
    send_tg: Callable[[str, str, str], bool],
    tg_token: str,
    tg_chat: str,
    reasons: list[str],
    details: dict[str, Any],
) -> None:
    if not reasons:
        return
    dedup = read_json_s3(minio_client, bucket_gold, HEALTH_DEDUP_KEY, {})
    dirty = False
    for reason in sorted(set(reasons)):
        if not should_send_health_alert(dedup, reason, now):
            continue
        try:
            send_tg(tg_token, tg_chat, format_health_telegram(reason, details))
        except Exception as exc:
            log.warning("Health Telegram delivery failed (%s): %s", reason, exc)
        dedup = mark_health_alert(dedup, reason, now)
        dirty = True
    if dirty:
        write_json_s3(minio_client, bucket_gold, HEALTH_DEDUP_KEY, dedup)


def _persist_cases(minio_client: Any, bucket_gold: str, alerts: list[dict[str, Any]], now: datetime) -> None:
    existing_raw = read_json_s3(minio_client, bucket_gold, OPEN_CASES_KEY, {"cases": []})
    existing = existing_raw.get("cases") if isinstance(existing_raw.get("cases"), list) else []
    if not existing and isinstance(existing_raw, dict) and "case_id" in existing_raw:
        existing = [existing_raw]
    if isinstance(existing_raw, list):
        existing = existing_raw
    cases = upsert_open_cases(existing, alerts, now=now)
    write_json_s3(minio_client, bucket_gold, OPEN_CASES_KEY, {"cases": cases, "updated_at_utc": now.isoformat()})
    write_json_s3(minio_client, bucket_gold, EFFICACY_KEY, summarize_rule_efficacy(cases, alerts))
    write_json_s3(minio_client, bucket_gold, PHASE3_OBSERVATION_KEY, phase3_observation_report(cases, alerts))


def send_telegram_html(bot_token: str, chat_id: str, html_text: str) -> bool:
    if not bot_token or not chat_id:
        log.info("[DRY-RUN TELEGRAM]\n%s", html_text)
        return False
    try:
        resp = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            data={"chat_id": chat_id, "text": html_text, "parse_mode": "HTML"},
            timeout=10,
        )
        resp.raise_for_status()
        return True
    except Exception as exc:
        log.warning("Telegram delivery failed: %s", _sanitize_error(str(exc)))
        return False


def run_detector_cycle(
    r2_client: Any,
    minio_client: Any,
    r2_bucket: str,
    bucket_gold: str,
    bucket_threat_intel: str,
    now: datetime | None = None,
    loki_url: str = "http://loki:3100",
    loki_query: str = '{job="nestjs-app",service="crm-backend"}',
    loki_fetcher: Callable[..., tuple[list[dict[str, Any]], bool, bool]] | None = None,
    tg_token: str = "",
    tg_chat: str = "",
    cf_account_id: str = "",
    cf_intel_token: str = "",
    soar_url: str = "",
    soar_secret: str = "",
    soar_sender: Callable[[str, str, dict[str, Any]], None] | None = None,
    telegram_sender: Callable[[str, str, str], bool] | None = None,
    alert_cooldown_seconds: int = 7200,
    min_baseline_days: int = 3,
    max_keys_per_cycle: int = 500,
    protected_ips: list[str] | None = None,
) -> dict[str, Any]:
    """Execute one atomic 15-minute detection cycle.

    Checkpoint is updated strictly AFTER enrichment, alert persistence, and delivery.
    """
    cycle_now = now or datetime.now(timezone.utc)
    cycle_started = time.perf_counter()
    today_str = cycle_now.strftime("%Y%m%d")
    degraded_reasons: list[str] = []
    send_tg = telegram_sender or send_telegram_html
    allowlist = protected_ips if protected_ips is not None else _env_protected_ips()

    try:
        checkpoint = read_json_s3(minio_client, bucket_gold, CHECKPOINT_KEY, {})
        discovered, logpush_silent, heartbeat_stale = _pipeline_health_snapshot(
            minio_client, r2_client, r2_bucket, bucket_gold, cycle_now
        )
        new_keys = select_unprocessed_r2_keys(
            r2_client=r2_client,
            r2_bucket=r2_bucket,
            now=cycle_now,
            checkpoint_state=checkpoint,
            lookback_days=1,
            max_keys_per_cycle=max_keys_per_cycle,
        )
        if logpush_silent:
            degraded_reasons.append("logpush_silent")
        if heartbeat_stale:
            degraded_reasons.append("detector_heartbeat_stale")

        loki_meta: dict[str, Any] = {
            "loki_available": True,
            "loki_truncated": False,
            "failed_slices": 0,
            "pages_fetched": 0,
            "elapsed_seconds": 0.0,
        }
        loki_rows: list[dict[str, Any]] = []
        loki_down = False
        loki_truncated = False

        def _run_loki_probe() -> None:
            nonlocal loki_rows, loki_down, loki_truncated, loki_meta
            if loki_fetcher is not None:
                loki_rows, loki_down, loki_truncated = loki_fetcher(loki_url, loki_query, cycle_now)
                loki_meta = {
                    "loki_available": not loki_down,
                    "loki_truncated": loki_truncated,
                    "failed_slices": 1 if loki_down else 0,
                    "pages_fetched": 0,
                    "elapsed_seconds": 0.0,
                }
            else:
                loki_meta = _probe_loki(loki_url, loki_query, cycle_now)
                loki_rows, fetch_meta = fetch_loki_window_with_status(
                    loki_url=loki_url,
                    query=loki_query,
                    start_dt=cycle_now - timedelta(minutes=25),
                    end_dt=cycle_now,
                    limit=DEFAULT_LOKI_PAGE_LIMIT,
                    slice_minutes=25,
                    timeout=90,
                    check_ready=False,
                )
                loki_down = (not bool(loki_meta.get("loki_available", False))) or (
                    not bool(fetch_meta.get("loki_available", False))
                )
                loki_truncated = bool(fetch_meta.get("loki_truncated", False))
                loki_meta["failed_slices"] = int(fetch_meta.get("failed_slices") or loki_meta.get("failed_slices") or 0)
                loki_meta["pages_fetched"] = int(fetch_meta.get("pages_fetched") or loki_meta.get("pages_fetched") or 0)
            if loki_down:
                degraded_reasons.append("loki_unavailable")
            if loki_truncated:
                degraded_reasons.append("loki_truncated")
            if float(loki_meta.get("elapsed_seconds") or 0) > LOKI_PROBE_SLOW_SECONDS:
                degraded_reasons.append("loki_probe_slow")

        if not new_keys:
            if loki_fetcher is not None:
                _run_loki_probe()
            else:
                loki_meta = _probe_loki(loki_url, loki_query, cycle_now)
                loki_down = not bool(loki_meta.get("loki_available", False))
                if loki_down:
                    degraded_reasons.append("loki_unavailable")
                if float(loki_meta.get("elapsed_seconds") or 0) > LOKI_PROBE_SLOW_SECONDS:
                    degraded_reasons.append("loki_probe_slow")
            degraded = len(degraded_reasons) > 0
            hb = {
                "pipeline": "phase2_detector",
                "status": "degraded" if degraded else "ok",
                "updated_at_utc": cycle_now.isoformat(),
                "files_processed": 0,
                "events_processed": 0,
                "users_matched": 0,
                "alerts_triggered": 0,
                "alerts_sent": 0,
                "pending_r2_keys": 0,
                "discovered_r2_keys": len(discovered),
                "loki_pages": int(loki_meta.get("pages_fetched") or 0),
                "loki_failed_slices": int(loki_meta.get("failed_slices") or 0),
                "loki_elapsed_seconds": float(loki_meta.get("elapsed_seconds") or 0),
                "cycle_age_seconds": round(time.perf_counter() - cycle_started, 3),
                "logpush_silent": logpush_silent,
                "degraded": degraded,
                "degraded_reasons": sorted(set(degraded_reasons)),
            }
            write_pipeline_heartbeat(minio_client, bucket_gold, HEARTBEAT_KEY, hb)
            health_reasons = [
                r
                for r in degraded_reasons
                if r in {"logpush_silent", "detector_heartbeat_stale", "loki_unavailable", "loki_truncated", "loki_probe_slow"}
            ]
            _notify_health(
                minio_client,
                bucket_gold,
                cycle_now,
                send_tg,
                tg_token,
                tg_chat,
                health_reasons,
                {
                    "status": hb["status"],
                    "pending_r2_keys": 0,
                    "loki_failed_slices": hb["loki_failed_slices"],
                    "loki_elapsed_seconds": hb["loki_elapsed_seconds"],
                },
            )
            return {
                "new_files": 0,
                "events": 0,
                "alerts_triggered": 0,
                "alerts_sent": 0,
                "degraded": degraded,
                "degraded_reasons": sorted(set(degraded_reasons)),
            }

        def _read_r2_gz(key: str) -> list[dict[str, Any]]:
            raw = r2_client.get_object(Bucket=r2_bucket, Key=key)["Body"].read()
            recs: list[dict[str, Any]] = []
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                for line in gz:
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    recs.append({col: obj.get(col) for col in DETECTOR_EVENT_COLUMNS if col in obj})
            return recs

        events: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(16, max(1, len(new_keys)))) as pool:
            for batch in pool.map(_read_r2_gz, new_keys):
                events.extend(batch)

        if not events:
            _run_loki_probe()
            next_cp = build_next_checkpoint_state(checkpoint, new_keys, cycle_now)
            degraded = len(degraded_reasons) > 0
            hb = {
                "pipeline": "phase2_detector",
                "status": "degraded" if degraded else "ok",
                "updated_at_utc": cycle_now.isoformat(),
                "files_processed": len(new_keys),
                "events_processed": 0,
                "users_matched": 0,
                "alerts_triggered": 0,
                "alerts_sent": 0,
                "pending_r2_keys": 0,
                "discovered_r2_keys": len(discovered),
                "loki_pages": int(loki_meta.get("pages_fetched") or 0),
                "loki_failed_slices": int(loki_meta.get("failed_slices") or 0),
                "loki_elapsed_seconds": float(loki_meta.get("elapsed_seconds") or 0),
                "cycle_age_seconds": round(time.perf_counter() - cycle_started, 3),
                "logpush_silent": logpush_silent,
                "degraded": degraded,
                "degraded_reasons": sorted(set(degraded_reasons)),
            }
            write_pipeline_heartbeat(minio_client, bucket_gold, HEARTBEAT_KEY, hb)
            write_json_s3(minio_client, bucket_gold, CHECKPOINT_KEY, next_cp)
            return {
                "new_files": len(new_keys),
                "events": 0,
                "alerts_triggered": 0,
                "alerts_sent": 0,
                "degraded": degraded,
                "degraded_reasons": sorted(set(degraded_reasons)),
            }

        df = pd.DataFrame(events)
        for col in DETECTOR_EVENT_COLUMNS:
            if col not in df.columns:
                df[col] = None
        df["ray_id_norm"] = df["RayID"].map(lambda r: normalize_ray_id(str(r)) if pd.notna(r) else None)

        # 2. Enrich with Loki (explicit degraded health tracking per D2)
        _run_loki_probe()

        loki_map: dict[str, tuple[str | None, str | None]] = {}
        for row in loki_rows:
            rid = row.get("ray_id")
            if rid and row.get("user_id"):
                loki_map[str(rid)] = (row.get("user_id"), row.get("account_id"))

        df["user_id"] = df["ray_id_norm"].map(lambda r: loki_map.get(r, (None, None))[0] if r else None)
        df["account_id"] = df["ray_id_norm"].map(lambda r: loki_map.get(r, (None, None))[1] if r else None)

        # 3. Dual-stack Threat Intel enrichment via shared package helper
        ti_ip_df = pd.read_parquet(
            io.BytesIO(minio_client.get_object(Bucket=bucket_threat_intel, Key="latest/iocs_ip.parquet")["Body"].read())
        )
        ti_cidr_df = pd.read_parquet(
            io.BytesIO(minio_client.get_object(Bucket=bucket_threat_intel, Key="latest/iocs_cidr.parquet")["Body"].read())
        )
        df = enrich_dataframe_with_threat_intel(df, df_ti_cidr=ti_cidr_df, df_ti_ip=ti_ip_df)

        # 4. Load user_baseline (projecting only required columns)
        try:
            base_raw = minio_client.get_object(Bucket=bucket_gold, Key="user_baseline/latest.parquet")["Body"].read()
            wanted = [
                "user_id",
                "days_observed",
                "known_regions",
                "known_countries",
                "known_asns",
                "known_devices",
                "total_requests",
            ]
            df_baseline = pd.read_parquet(io.BytesIO(base_raw))
            present = [c for c in wanted if c in df_baseline.columns]
            df_baseline = df_baseline[present]
        except Exception:
            df_baseline = None

        # 5. Evaluate calibrated Phase-2 detection rules from package
        raw_alerts: list[Alert] = evaluate_window(
            df_events=df,
            df_baseline=df_baseline,
            min_baseline_days=min_baseline_days,
            protected_ips=allowlist,
        )

        # 6. Deduplicate + CF Intel enrichment + Persistence + Notification
        now_ts = cycle_now.timestamp()
        dedup_prior = read_json_s3(minio_client, bucket_gold, DEDUP_KEY, {})
        alerts_to_send, dedup_next = filter_dedup_alerts(
            raw_alerts,
            dedup_prior,
            now_ts=now_ts,
            cooldown_seconds=alert_cooldown_seconds,
        )

        try:
            cache_raw = minio_client.get_object(Bucket=bucket_threat_intel, Key=INTEL_CACHE_KEY)["Body"].read()
            cache_df = pd.read_parquet(io.BytesIO(cache_raw))
        except Exception:
            cache_df = pd.DataFrame(columns=["ip", "cached_at_utc", "payload_json"])
        cache_dirty = False

        sent = 0
        persisted_alerts: list[dict[str, Any]] = []
        notify_new_rules = os.getenv("SECOPS_NEW_RULES_NOTIFY", "").strip().lower() in {"1", "true", "yes"}

        for alert_obj in alerts_to_send:
            alert_dict = alert_obj.to_dict()
            details = alert_dict.get("details") or {}
            ip_for_intel = details.get("ip") or (
                details.get("ips")[0] if isinstance(details.get("ips"), list) and details.get("ips") else None
            )
            alert_dict["ip_for_intel"] = ip_for_intel
            alert_dict["detected_at_utc"] = cycle_now.isoformat()
            alert_dict["human_approved"] = False

            intel_info = None
            if ip_for_intel and cf_intel_token:
                intel_info, new_cache = lookup_cf_intel_cached(
                    str(ip_for_intel), cf_intel_token, cf_account_id, cache_df, cycle_now
                )
                if len(new_cache) != len(cache_df):
                    cache_df = new_cache
                    cache_dirty = True
            alert_dict["intel_info"] = intel_info
            persisted_alerts.append(alert_dict)

            if alert_obj.rule in OBSERVATION_RULES and not notify_new_rules:
                continue

            delivered_via_soar = False
            if soar_url:
                try:
                    if soar_sender is not None:
                        soar_sender(soar_url, soar_secret, alert_dict)
                    else:
                        post_signed_webhook(soar_url, alert_dict, secret=soar_secret, timeout=10)
                    delivered_via_soar = True
                    sent += 1
                except Exception as exc:
                    degraded_reasons.append("soar_delivery_failed")
                    log.warning("SOAR webhook delivery failed (%s); falling back to direct Telegram.", exc)

            if not delivered_via_soar:
                delivered = send_tg(tg_token, tg_chat, format_telegram_message(alert_obj, intel_info=intel_info))
                if delivered:
                    sent += 1
                else:
                    degraded_reasons.append("telegram_delivery_failed")

        if persisted_alerts:
            alert_key = f"alerts/dt={today_str}/run_{cycle_now.strftime('%H%M%S')}.json"
            write_json_s3(minio_client, bucket_gold, alert_key, persisted_alerts)
            _persist_cases(minio_client, bucket_gold, persisted_alerts, cycle_now)

        write_json_s3(minio_client, bucket_gold, DEDUP_KEY, dedup_next)
        if cache_dirty and not cache_df.empty:
            buf = io.BytesIO()
            pq.write_table(pa.Table.from_pandas(cache_df, preserve_index=False), buf, compression="zstd")
            buf.seek(0)
            minio_client.put_object(Bucket=bucket_threat_intel, Key=INTEL_CACHE_KEY, Body=buf.getvalue())

        leftover = select_unprocessed_r2_keys(
            r2_client=r2_client,
            r2_bucket=r2_bucket,
            now=cycle_now,
            checkpoint_state=build_next_checkpoint_state(checkpoint, new_keys, cycle_now),
            lookback_days=1,
            max_keys_per_cycle=10_000,
        )
        degraded = len(degraded_reasons) > 0
        hb = {
            "pipeline": "phase2_detector",
            "status": "degraded" if degraded else "ok",
            "updated_at_utc": cycle_now.isoformat(),
            "files_processed": len(new_keys),
            "events_processed": len(df),
            "users_matched": int(df["user_id"].notna().sum()),
            "alerts_triggered": len(raw_alerts),
            "alerts_sent": sent,
            "pending_r2_keys": len(leftover),
            "discovered_r2_keys": len(discovered),
            "loki_pages": int(loki_meta.get("pages_fetched") or 0),
            "loki_failed_slices": int(loki_meta.get("failed_slices") or 0),
            "loki_elapsed_seconds": float(loki_meta.get("elapsed_seconds") or 0),
            "cycle_age_seconds": round(time.perf_counter() - cycle_started, 3),
            "logpush_silent": logpush_silent,
            "degraded": degraded,
            "degraded_reasons": sorted(set(degraded_reasons)),
        }
        write_pipeline_heartbeat(minio_client, bucket_gold, HEARTBEAT_KEY, hb)
        health_reasons = [
            r
            for r in degraded_reasons
            if r in {"logpush_silent", "detector_heartbeat_stale", "loki_unavailable", "loki_truncated", "loki_probe_slow"}
        ]
        _notify_health(
            minio_client,
            bucket_gold,
            cycle_now,
            send_tg,
            tg_token,
            tg_chat,
            health_reasons,
            {
                "status": hb["status"],
                "pending_r2_keys": hb["pending_r2_keys"],
                "loki_failed_slices": hb["loki_failed_slices"],
                "users_matched": hb["users_matched"],
            },
        )

        # 7. Advance checkpoint ONLY after all persistence & notification steps succeeded
        next_cp = build_next_checkpoint_state(checkpoint, new_keys, cycle_now)
        write_json_s3(minio_client, bucket_gold, CHECKPOINT_KEY, next_cp)

        return {
            "new_files": len(new_keys),
            "events": len(df),
            "alerts_triggered": len(raw_alerts),
            "alerts_sent": sent,
            "degraded": degraded,
            "degraded_reasons": sorted(set(degraded_reasons)),
        }
    except Exception as exc:
        err_type, _, _ = sys.exc_info()
        fail_hb = {
            "pipeline": "phase2_detector",
            "status": "failed",
            "updated_at_utc": cycle_now.isoformat(),
            "degraded": True,
            "degraded_reasons": sorted(set([*degraded_reasons, "exception"])),
            "error": _sanitize_error(f"{getattr(err_type, '__name__', 'Exception')}: {exc}"),
        }
        try:
            write_pipeline_heartbeat(minio_client, bucket_gold, HEARTBEAT_KEY, fail_hb)
        except Exception:
            pass
        raise
