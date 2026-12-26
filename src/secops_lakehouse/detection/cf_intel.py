"""Cached Cloudflare IP Intelligence API lookups (30-day Parquet TTL)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any

import pandas as pd
import requests


def lookup_cf_intel_cached(
    ip: str,
    token: str,
    account_id: str,
    cache_df: pd.DataFrame,
    now: datetime,
    ttl_days: int = 30,
) -> tuple[dict[str, Any] | None, pd.DataFrame]:
    """Return cached Cloudflare IP Intel metadata or fetch once and update `cache_df`."""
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
