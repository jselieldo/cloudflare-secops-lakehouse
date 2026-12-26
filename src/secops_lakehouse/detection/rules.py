"""High-confidence SecOps detection rules (Phase 2) calibrated from Day-1 findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import html
import ipaddress
import re
from typing import Any
from urllib.parse import unquote

import pandas as pd

from collections.abc import Iterable

from secops_lakehouse.detection.ip_safety import is_infra_allowlisted
from secops_lakehouse.detection.uri_redaction import redact_sensitive_uri

IGNORED_BENIGN_PATHS = {"/.well-known/security.txt", "/robots.txt", "/favicon.ico"}
# Static assets of the Cloudflare block/error page. They are served with 200 and an empty SecurityAction
# right after the WAF blocked the real request, so they would otherwise raise THREAT_INTEL_ALLOWED_200.
IGNORED_BENIGN_PATH_PREFIXES = ("/cdn-cgi/styles/",)
# Observation-style rules re-trigger until the daily baseline learns the new value; throttle them per day.
RULE_COOLDOWN_SECONDS: dict[str, int] = {
    "NEW_ASN_FOR_USER": 86400,
    "NEW_REGION_FOR_USER": 86400,
    "NEW_DEVICE_FOR_USER": 86400,
}
C2_FEED_KEYWORDS = ("feodo", "c2", "botnet")
LOGIN_AUTH_PREFIXES = ("/api/auth/callback/", "/api/auth/login", "/api/auth/signin")
SESSION_AUTH_PATH = "/api/auth/session"
SHARED_EGRESS_MIN_USERS = 5
SHARED_EGRESS_FAIL_SUCCESS_RATIO = 3


@dataclass
class Alert:
    rule: str
    severity: str
    entity: str
    summary: str
    details: dict[str, Any]
    detected_at_utc: str
    mitre_tactic: str = ""
    mitre_technique: str = ""

    def dedup_key(self) -> str:
        return f"{self.rule}:{self.entity}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _has_impossible_travel_within_gap(grp: pd.DataFrame, max_travel_gap_seconds: int) -> bool:
    """Return True if distinct `(geo_key, ClientIP)` observations occur within `max_travel_gap_seconds`.

    When `EdgeStartTimestamp` is absent or unparseable (e.g. minimal unit-test rows representing a single
    15-minute detector window), falls back to True because the caller already scoped the window.
    """
    if "EdgeStartTimestamp" not in grp.columns:
        return True
    ts_series = pd.to_datetime(grp["EdgeStartTimestamp"], utc=True, errors="coerce")
    if ts_series.isna().all():
        return True

    valid = grp.assign(event_ts=ts_series).dropna(subset=["event_ts", "ClientIP", "geo_key"]).sort_values("event_ts")
    if valid.empty:
        return True

    # Keep up to 2 most recent distinct-IP observations per geo_key to compute minimum cross-region gap in O(N)
    latest_by_geo: dict[str, list[tuple[pd.Timestamp, str]]] = {}
    for event_ts, geo_key, client_ip in zip(
        valid["event_ts"].tolist(),
        valid["geo_key"].astype(str).tolist(),
        valid["ClientIP"].astype(str).tolist(),
        strict=True,
    ):
        cur_ts = event_ts
        cur_geo = geo_key
        cur_ip = client_ip

        for prev_geo, entries in latest_by_geo.items():
            if prev_geo == cur_geo:
                continue
            for prev_ts, prev_ip in entries:
                if prev_ip != cur_ip and (cur_ts - prev_ts).total_seconds() <= max_travel_gap_seconds:
                    return True

        cur_entries = [item for item in latest_by_geo.get(cur_geo, []) if item[1] != cur_ip]
        cur_entries.append((cur_ts, cur_ip))
        latest_by_geo[cur_geo] = cur_entries[-2:]

    return False


def _classify_ti_mitre(sources: list[str]) -> tuple[str, str]:
    """Map Threat Intel match to C2 only when a C2/botnet feed matched; otherwise Initial Access."""
    lowered = " ".join(s.lower() for s in sources)
    if any(kw in lowered for kw in C2_FEED_KEYWORDS):
        return ("TA0011 - Command and Control", "T1071.001 - Web Protocols")
    return ("TA0001 - Initial Access", "T1190 - Exploit Public-Facing Application")


def _protected_ip_list(protected_ips: Iterable[str] | None) -> list[str]:
    return [str(x).strip() for x in (protected_ips or []) if str(x).strip()]


def _ip_allowlisted(ip: object, protected_ips: list[str]) -> bool:
    return is_infra_allowlisted(str(ip) if ip is not None else None, protected_ips)


def _client_network_origin(raw_ip: object) -> str:
    """Normalize client IP to its local network origin (/32 for IPv4 NAT, /64 LAN prefix for IPv6)."""
    text = str(raw_ip or "").strip()
    if not text:
        return ""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return text
    if addr.version == 6:
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return f"{addr}/32"


def _auth_path(uri: object) -> str:
    return str(uri or "").split("?", 1)[0]


def _normalize_uri_path(raw_uri: object) -> str:
    """Strip query/fragment, URL-decode percent-encodings (e.g. `%2e` -> `.`), collapse `//`, and lowercase.

    Parent-traversal segments (`..`) are intentionally NOT collapsed so traversal probes such as
    `/cdn-cgi/styles/../../.env` are never mistaken for benign static assets.
    """
    path = str(raw_uri or "").split("?", 1)[0].split("#", 1)[0]
    decoded = unquote(unquote(path)).strip()
    collapsed = re.sub(r"/+", "/", decoded)
    while "/./" in collapsed:
        collapsed = collapsed.replace("/./", "/")
    return collapsed.lower()


def _is_login_auth_path(uri: object) -> bool:
    path = _auth_path(uri)
    return any(path.startswith(prefix) for prefix in LOGIN_AUTH_PREFIXES)


def _is_auth_success_path(uri: object) -> bool:
    path = _auth_path(uri)
    return _is_login_auth_path(path) or path == SESSION_AUTH_PATH


def _rule_threat_intel_allowed_200(allowed: pd.DataFrame, now_iso: str) -> list[Alert]:
    alerts: list[Alert] = []
    ti_ok = allowed[(allowed["is_threat_intel_match"] == True) & (allowed["EdgeResponseStatus"] == 200)]  # noqa: E712
    for ip, grp in ti_ok.groupby("ClientIP"):
        sources = sorted({s for s in grp["threat_sources"].dropna().astype(str) if s})
        hosts = sorted(grp["ClientRequestHost"].dropna().astype(str).unique().tolist())[:3]
        uris = sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3]
        tactic, technique = _classify_ti_mitre(sources)
        alerts.append(
            Alert(
                rule="THREAT_INTEL_ALLOWED_200",
                severity="HIGH",
                entity=str(ip),
                summary=f"IP em Threat Intel ({','.join(sources)}) recebeu 200 OK ({len(grp)} reqs)",
                details={
                    "ip": str(ip),
                    "asn": int(grp["ClientASN"].iloc[0]) if pd.notna(grp["ClientASN"].iloc[0]) else None,
                    "country": str(grp["ClientCountry"].iloc[0]),
                    "region": str(grp["ClientRegionCode"].iloc[0]),
                    "sources": sources,
                    "hosts": hosts,
                    "uris": uris,
                    "hits": int(len(grp)),
                },
                detected_at_utc=now_iso,
                mitre_tactic=tactic,
                mitre_technique=technique,
            )
        )
    return alerts


def _rule_impossible_travel(users_df: pd.DataFrame, now_iso: str, max_travel_gap_seconds: int) -> list[Alert]:
    if users_df.empty:
        return []
    alerts: list[Alert] = []
    country_clean = users_df["ClientCountry"].fillna("").astype(str).str.strip().str.upper()
    region_clean = users_df["ClientRegionCode"].fillna("").astype(str).str.strip().str.upper()
    valid_geo_mask = (country_clean != "") & (region_clean != "")
    geo_users_df = users_df[valid_geo_mask].copy()
    geo_users_df["geo_key"] = country_clean[valid_geo_mask] + "-" + region_clean[valid_geo_mask]
    for uid, grp in geo_users_df.groupby("user_id"):
        geos = sorted(grp["geo_key"].unique().tolist())
        distinct_ips = sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())
        if len(geos) >= 2 and len(distinct_ips) >= 2 and _has_impossible_travel_within_gap(grp, max_travel_gap_seconds):
            asns = sorted({int(a) for a in grp["ClientASN"].dropna().unique()})
            alerts.append(
                Alert(
                    rule="IMPOSSIBLE_TRAVEL_REGION",
                    severity="HIGH",
                    entity=str(uid),
                    summary=f"Usuário {uid} ativo em {len(geos)} estados/países na mesma janela ({', '.join(geos)})",
                    details={"user_id": str(uid), "regions": geos, "ips": distinct_ips[:4], "asns": asns, "hits": int(len(grp))},
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0001 - Initial Access",
                    mitre_technique="T1078 - Valid Accounts",
                )
            )
    return alerts


def _rule_baseline_novelties(
    users_df: pd.DataFrame,
    df_baseline: pd.DataFrame | None,
    min_baseline_days: int,
    now_iso: str,
) -> list[Alert]:
    if df_baseline is None or df_baseline.empty or users_df.empty:
        return []
    alerts: list[Alert] = []
    mature = df_baseline[df_baseline["days_observed"] >= min_baseline_days].set_index("user_id")
    for uid, grp in users_df.groupby("user_id"):
        if uid not in mature.index:
            continue
        row = mature.loc[uid]
        known_regions = (
            {str(r).strip().upper() for r in row["known_regions"] if str(r).strip()}
            if row["known_regions"] is not None
            else set()
        )
        known_countries = (
            {str(c).strip().lower() for c in row["known_countries"] if str(c).strip()}
            if row["known_countries"] is not None
            else set()
        )
        seen_regions = {str(r).strip().upper() for r in grp["ClientRegionCode"].dropna().astype(str).unique() if str(r).strip()}
        seen_countries = {str(c).strip().lower() for c in grp["ClientCountry"].dropna().astype(str).unique() if str(c).strip()}
        new_regions = sorted(seen_regions - known_regions)
        new_countries = sorted(seen_countries - known_countries)
        if new_regions or new_countries:
            ips = sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())[:3]
            alerts.append(
                Alert(
                    rule="NEW_REGION_FOR_USER",
                    severity="MEDIUM",
                    entity=f"{uid}:{'/'.join(new_regions or new_countries)}",
                    summary=f"Usuário {uid} acessou de novo estado/país ({new_regions or new_countries})",
                    details={
                        "user_id": str(uid),
                        "new_regions": new_regions,
                        "new_countries": new_countries,
                        "known_regions": sorted(known_regions),
                        "ips": ips,
                        "hits": int(len(grp)),
                    },
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0001 - Initial Access",
                    mitre_technique="T1078 - Valid Accounts",
                )
            )
        known_asns = {int(a) for a in row["known_asns"] if pd.notna(a)} if "known_asns" in mature.columns and row.get("known_asns") is not None else set()
        known_devices = {str(d) for d in row["known_devices"] if str(d)} if "known_devices" in mature.columns and row.get("known_devices") is not None else set()
        seen_asns = {int(a) for a in grp["ClientASN"].dropna().unique()} if "ClientASN" in grp.columns else set()
        seen_devices = {str(d) for d in grp["ClientDeviceType"].dropna().astype(str).unique() if str(d)} if "ClientDeviceType" in grp.columns else set()
        new_asns = sorted(seen_asns - known_asns) if known_asns else []
        new_devices = sorted(seen_devices - known_devices) if known_devices else []
        if new_asns:
            alerts.append(
                Alert(
                    rule="NEW_ASN_FOR_USER",
                    severity="MEDIUM",
                    entity=f"{uid}:asn:{'/'.join(str(a) for a in new_asns)}",
                    summary=f"Usuário {uid} acessou de ASN inédito ({new_asns})",
                    details={
                        "user_id": str(uid),
                        "new_asns": new_asns,
                        "known_asns": sorted(known_asns),
                        "ips": sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())[:4],
                        "uris": sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3],
                        "hits": int(len(grp)),
                    },
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0001 - Initial Access",
                    mitre_technique="T1078 - Valid Accounts",
                )
            )
        if new_devices:
            alerts.append(
                Alert(
                    rule="NEW_DEVICE_FOR_USER",
                    severity="MEDIUM",
                    entity=f"{uid}:device:{'/'.join(new_devices)}",
                    summary=f"Usuário {uid} acessou de dispositivo inédito ({new_devices})",
                    details={
                        "user_id": str(uid),
                        "new_devices": new_devices,
                        "known_devices": sorted(known_devices),
                        "ips": sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())[:4],
                        "asns": sorted({int(a) for a in grp["ClientASN"].dropna().unique()}) if "ClientASN" in grp.columns else [],
                        "uris": sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3],
                        "hits": int(len(grp)),
                    },
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0001 - Initial Access",
                    mitre_technique="T1078 - Valid Accounts",
                )
            )
    return alerts


def _rule_auth_bruteforce_success(allowed: pd.DataFrame, is_auth_route: pd.Series, now_iso: str) -> list[Alert]:
    is_login_route = allowed["ClientRequestURI"].map(_is_login_auth_path)
    is_success_route = allowed["ClientRequestURI"].map(_is_auth_success_path)
    scored = allowed.assign(
        is_401_auth=((allowed["EdgeResponseStatus"] == 401) & is_auth_route).astype(int),
        is_login_200=((allowed["EdgeResponseStatus"] == 200) & is_login_route).astype(int),
        is_200_auth=((allowed["EdgeResponseStatus"] == 200) & is_success_route).astype(int),
    )
    by_ip = scored.groupby("ClientIP").agg(auth_401=("is_401_auth", "sum"), login_200=("is_login_200", "sum"), ok_200=("is_200_auth", "sum")).reset_index()
    users_by_ip = scored[scored["user_id"].notna()].groupby("ClientIP")["user_id"].nunique() if "user_id" in scored.columns else pd.Series(dtype="int64")
    alerts: list[Alert] = []
    for _, r in by_ip[(by_ip["auth_401"] >= 20) & (by_ip["ok_200"] >= 1)].iterrows():
        ip = str(r["ClientIP"])
        n_users = int(users_by_ip.get(ip, 0) or 0)
        login_200, auth_401 = int(r["login_200"]), int(r["auth_401"])
        if n_users >= SHARED_EGRESS_MIN_USERS and auth_401 <= max(login_200, 1) * SHARED_EGRESS_FAIL_SUCCESS_RATIO:
            continue
        alerts.append(
            Alert(
                rule="AUTH_BRUTEFORCE_SUCCESS",
                severity="HIGH",
                entity=ip,
                summary=f"Possível brute force bem-sucedido de {ip}: {auth_401}x 401 em /api/auth/ + {int(r['ok_200'])}x 200 de login/sessão",
                details={"ip": ip, "auth_401": auth_401, "ok_200": int(r["ok_200"]), "login_200": login_200, "users": n_users},
                detected_at_utc=now_iso,
                mitre_tactic="TA0006 - Credential Access",
                mitre_technique="T1110.004 - Credential Stuffing",
            )
        )
    return alerts


def _rule_concurrent_session(users_df: pd.DataFrame, now_iso: str) -> list[Alert]:
    if users_df.empty or "ClientDeviceType" not in users_df.columns:
        return []
    alerts: list[Alert] = []
    for uid, grp in users_df.groupby("user_id"):
        devices = sorted({str(d) for d in grp["ClientDeviceType"].dropna().astype(str).unique() if str(d)})
        ips = sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())
        networks = sorted({_client_network_origin(ip) for ip in ips if _client_network_origin(ip)})
        if len(devices) >= 2 and len(networks) >= 2:
            c_clean = grp["ClientCountry"].fillna("").astype(str).str.strip().str.upper() if "ClientCountry" in grp.columns else pd.Series([""] * len(grp), index=grp.index)
            r_clean = grp["ClientRegionCode"].fillna("").astype(str).str.strip().str.upper() if "ClientRegionCode" in grp.columns else pd.Series([""] * len(grp), index=grp.index)
            valid_geo = (c_clean != "") & (r_clean != "")
            regions = sorted((c_clean[valid_geo] + "-" + r_clean[valid_geo]).unique().tolist())
            asns = sorted({int(a) for a in grp["ClientASN"].dropna().unique()}) if "ClientASN" in grp.columns else []
            uris = sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3]
            alerts.append(
                Alert(
                    rule="CONCURRENT_SESSION_USER",
                    severity="MEDIUM",
                    entity=str(uid),
                    summary=f"Usuário {uid} ativo em {len(devices)} dispositivos e {len(networks)} redes na mesma janela",
                    details={"user_id": str(uid), "devices": devices, "ips": ips[:4], "networks": networks[:4], "regions": regions, "asns": asns, "uris": uris, "hits": int(len(grp))},
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0001 - Initial Access",
                    mitre_technique="T1078 - Valid Accounts",
                )
            )
    return alerts


def _rule_auth_stuffing_distributed(allowed: pd.DataFrame, is_auth_route: pd.Series, now_iso: str) -> list[Alert]:
    auth_df = allowed[is_auth_route].copy()
    if auth_df.empty:
        return []
    alerts: list[Alert] = []
    group_col = "account_id" if "account_id" in auth_df.columns and auth_df["account_id"].notna().any() else None
    groups = auth_df.groupby(group_col) if group_col else [(None, auth_df)]
    for acc_id, grp in groups:
        fail_ips = grp[grp["EdgeResponseStatus"] == 401]["ClientIP"].dropna().astype(str).unique().tolist()
        ok_hits = int((grp["EdgeResponseStatus"] == 200).sum())
        fail_hits = int((grp["EdgeResponseStatus"] == 401).sum())
        if len(fail_ips) >= 5 and fail_hits >= 20 and ok_hits >= 1:
            entity = str(acc_id) if acc_id is not None and str(acc_id) not in {"", "None", "nan"} else "distributed"
            alerts.append(
                Alert(
                    rule="AUTH_STUFFING_DISTRIBUTED",
                    severity="HIGH",
                    entity=entity,
                    summary=f"Possível stuffing distribuído ({entity}): {len(fail_ips)} IPs, {fail_hits}x 401 e {ok_hits}x 200 em /api/auth/*",
                    details={
                        "account_id": entity,
                        "ips": fail_ips[:8],
                        "auth_401": fail_hits,
                        "ok_200": ok_hits,
                        "uris": sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3],
                        "hits": int(len(grp)),
                    },
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0006 - Credential Access",
                    mitre_technique="T1110.004 - Credential Stuffing",
                )
            )
    return alerts


def _rule_auth_exfil_volume(allowed: pd.DataFrame, users_df: pd.DataFrame, df_baseline: pd.DataFrame | None, now_iso: str) -> list[Alert]:
    if "EdgeResponseBytes" not in allowed.columns or users_df.empty:
        return []
    alerts: list[Alert] = []
    scoped = allowed.assign(_bytes=pd.to_numeric(allowed["EdgeResponseBytes"], errors="coerce").fillna(0))
    api_mask = scoped["ClientRequestURI"].fillna("").astype(str).str.startswith("/api/")
    for uid, grp in scoped[scoped["user_id"].notna() & api_mask].groupby("user_id"):
        total_bytes, api_hits = int(grp["_bytes"].sum()), int(len(grp))
        baseline_daily = None
        if df_baseline is not None and not df_baseline.empty and "total_requests" in df_baseline.columns:
            match = df_baseline[df_baseline["user_id"] == uid]
            if not match.empty and "days_observed" in match.columns:
                days = max(int(match.iloc[0]["days_observed"] or 1), 1)
                baseline_daily = float(match.iloc[0]["total_requests"] or 0) / days
        span_ok = True
        if "EdgeStartTimestamp" in grp.columns:
            ts = pd.to_datetime(grp["EdgeStartTimestamp"], utc=True, errors="coerce").dropna()
            if len(ts) >= 2:
                span_ok = (ts.max() - ts.min()) <= pd.Timedelta(minutes=45)
        volume_spike = span_ok and api_hits >= 500 and baseline_daily is not None and api_hits > max(500.0, (baseline_daily / 96.0) * 12.0)
        if total_bytes >= 20_000_000 or volume_spike:
            alerts.append(
                Alert(
                    rule="AUTH_EXFIL_VOLUME",
                    severity="HIGH",
                    entity=str(uid),
                    summary=f"Usuário {uid} gerou volume autenticado anômalo ({total_bytes} bytes, {api_hits} reqs /api/)",
                    details={
                        "user_id": str(uid),
                        "bytes": total_bytes,
                        "api_hits": api_hits,
                        "ips": sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())[:4],
                        "asns": sorted({int(a) for a in grp["ClientASN"].dropna().unique()}) if "ClientASN" in grp.columns else [],
                        "uris": sorted({redact_sensitive_uri(u) for u in grp["ClientRequestURI"].dropna().astype(str).unique()})[:3],
                        "hits": api_hits,
                    },
                    detected_at_utc=now_iso,
                    mitre_tactic="TA0010 - Exfiltration",
                    mitre_technique="T1041 - Exfiltration Over C2 Channel",
                )
            )
    return alerts


def evaluate_window(
    df_events: pd.DataFrame,
    df_baseline: pd.DataFrame | None = None,
    min_baseline_days: int = 3,
    max_travel_gap_seconds: int = 3600,
    protected_ips: Iterable[str] | None = None,
) -> list[Alert]:
    """Run Phase-2 detection rules over an enriched event window DataFrame."""
    if df_events is None or df_events.empty:
        return []

    now_iso = datetime.now(timezone.utc).isoformat()
    sec = df_events["SecurityAction"].fillna("") if "SecurityAction" in df_events.columns else pd.Series([""] * len(df_events))
    uri = df_events["ClientRequestURI"].fillna("") if "ClientRequestURI" in df_events.columns else pd.Series([""] * len(df_events))
    uri_path_norm = uri.map(_normalize_uri_path)
    has_traversal = uri_path_norm.map(lambda p: ".." in p.split("/"))

    # Focus ONLY on traffic that passed WAF (SecurityAction == "") and exclude benign well-known scans
    benign_asset = (~has_traversal) & (
        uri_path_norm.isin(IGNORED_BENIGN_PATHS) | uri_path_norm.str.startswith(IGNORED_BENIGN_PATH_PREFIXES)
    )
    allowed = df_events[(sec == "") & (~benign_asset)].copy()
    if allowed.empty:
        return []

    allowlist = _protected_ip_list(protected_ips)
    allowed = allowed[~allowed["ClientIP"].map(lambda ip: _ip_allowlisted(ip, allowlist))].copy()
    if allowed.empty:
        return []

    users_df = allowed[allowed["user_id"].notna()].copy()
    is_auth_route = allowed["ClientRequestURI"].fillna("").astype(str).str.startswith("/api/auth/")

    alerts: list[Alert] = []
    alerts.extend(_rule_threat_intel_allowed_200(allowed, now_iso))
    alerts.extend(_rule_impossible_travel(users_df, now_iso, max_travel_gap_seconds))
    alerts.extend(_rule_baseline_novelties(users_df, df_baseline, min_baseline_days, now_iso))
    alerts.extend(_rule_auth_bruteforce_success(allowed, is_auth_route, now_iso))
    alerts.extend(_rule_concurrent_session(users_df, now_iso))
    alerts.extend(_rule_auth_stuffing_distributed(allowed, is_auth_route, now_iso))
    alerts.extend(_rule_auth_exfil_volume(allowed, users_df, df_baseline, now_iso))
    return alerts


def filter_dedup_alerts(
    alerts: list[Alert],
    dedup_state: dict[str, float],
    now_ts: float,
    cooldown_seconds: int = 7200,
    rule_cooldowns: dict[str, int] | None = None,
) -> tuple[list[Alert], dict[str, float]]:
    """Filter out alerts triggered within their cooldown window and prune expired entries.

    `rule_cooldowns` overrides the default cooldown per rule (defaults to `RULE_COOLDOWN_SECONDS`).
    """
    overrides = RULE_COOLDOWN_SECONDS if rule_cooldowns is None else rule_cooldowns
    retention = max([cooldown_seconds, *overrides.values()])
    new_state = {k: v for k, v in dedup_state.items() if (now_ts - v) < retention}
    to_send: list[Alert] = []
    for alert in alerts:
        key = alert.dedup_key()
        cooldown = overrides.get(alert.rule, cooldown_seconds)
        last = new_state.get(key)
        if last is None or (now_ts - last) >= cooldown:
            to_send.append(alert)
            new_state[key] = now_ts
    return to_send, new_state


def format_telegram_message(alert: Alert, intel_info: dict[str, Any] | None = None) -> str:
    """Format an Alert as sanitized HTML for Telegram (redacting sensitive query params & escaping HTML)."""
    esc = lambda val: html.escape(redact_sensitive_uri(str(val)), quote=True)  # noqa: E731
    badge = "🚨" if alert.severity == "HIGH" else "⚠️"
    lines = [
        f"{badge} <b>SecOps Alert [{esc(alert.severity)}]</b>",
        f"<b>Regra:</b> <code>{esc(alert.rule)}</code>",
        f"<b>Resumo:</b> {esc(alert.summary)}",
    ]
    for k, v in alert.details.items():
        rendered = [redact_sensitive_uri(str(x)) if isinstance(x, str) else x for x in v] if isinstance(v, list) else v
        lines.append(f"• <b>{esc(k)}:</b> <code>{html.escape(redact_sensitive_uri(str(rendered)), quote=True)}</code>")
    if intel_info:
        lines.append(f"🔎 <b>CF Intel:</b> <code>{esc(intel_info)}</code>")
    return "\n".join(lines)
