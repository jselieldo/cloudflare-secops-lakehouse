"""High-confidence SecOps detection rules (Phase 2) calibrated from Day-1 findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import pandas as pd

IGNORED_BENIGN_PATHS = {"/.well-known/security.txt"}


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


def evaluate_window(
    df_events: pd.DataFrame,
    df_baseline: pd.DataFrame | None = None,
    min_baseline_days: int = 3,
) -> list[Alert]:
    """Run all 4 Phase-2 detection rules over an enriched event window DataFrame.

    Expected columns in `df_events`:
    - ClientIP, ClientASN, ClientCountry, ClientRegionCode, ClientCity, ClientDeviceType
    - ClientRequestHost, ClientRequestURI, EdgeResponseStatus, SecurityAction
    - user_id, account_id, is_threat_intel_match, threat_sources
    """
    if df_events is None or df_events.empty:
        return []

    now_iso = datetime.now(timezone.utc).isoformat()
    alerts: list[Alert] = []

    sec = df_events["SecurityAction"].fillna("") if "SecurityAction" in df_events.columns else pd.Series([""] * len(df_events))
    uri = df_events["ClientRequestURI"].fillna("") if "ClientRequestURI" in df_events.columns else pd.Series([""] * len(df_events))

    # Focus ONLY on traffic that passed WAF and exclude benign well-known scans
    allowed = df_events[(sec == "") & (~uri.isin(IGNORED_BENIGN_PATHS))].copy()
    if allowed.empty:
        return []

    # Rule 1: Threat Intel IP received 200 OK
    ti_ok = allowed[(allowed["is_threat_intel_match"] == True) & (allowed["EdgeResponseStatus"] == 200)]  # noqa: E712
    for ip, grp in ti_ok.groupby("ClientIP"):
        sources = sorted({s for s in grp["threat_sources"].dropna().astype(str) if s})
        hosts = sorted(grp["ClientRequestHost"].dropna().astype(str).unique().tolist())[:3]
        uris = sorted(grp["ClientRequestURI"].dropna().astype(str).unique().tolist())[:3]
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
                mitre_tactic="TA0011 - Command and Control",
                mitre_technique="T1071.001 - Web Protocols",
            )
        )

    # Rule 2: Impossible Travel across distinct states/countries in same 15m window
    # Ignore missing/empty country or region (e.g. schema drift / GeoIP gaps producing "BR-")
    # and require >= 2 distinct client IPs to avoid GeoIP jitter on a single IP.
    users_df = allowed[allowed["user_id"].notna()].copy()
    if not users_df.empty:
        country_clean = users_df["ClientCountry"].fillna("").astype(str).str.strip().str.upper()
        region_clean = users_df["ClientRegionCode"].fillna("").astype(str).str.strip().str.upper()
        valid_geo_mask = (country_clean != "") & (region_clean != "")
        geo_users_df = users_df[valid_geo_mask].copy()
        geo_users_df["geo_key"] = country_clean[valid_geo_mask] + "-" + region_clean[valid_geo_mask]
        for uid, grp in geo_users_df.groupby("user_id"):
            geos = sorted(grp["geo_key"].unique().tolist())
            distinct_ips = sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())
            if len(geos) >= 2 and len(distinct_ips) >= 2:
                ips = distinct_ips[:4]
                asns = sorted({int(a) for a in grp["ClientASN"].dropna().unique()})
                alerts.append(
                    Alert(
                        rule="IMPOSSIBLE_TRAVEL_REGION",
                        severity="HIGH",
                        entity=str(uid),
                        summary=f"Usuário {uid} ativo em {len(geos)} estados/países na mesma janela ({', '.join(geos)})",
                        details={
                            "user_id": str(uid),
                            "regions": geos,
                            "ips": ips,
                            "asns": asns,
                            "hits": int(len(grp)),
                        },
                        detected_at_utc=now_iso,
                        mitre_tactic="TA0001 - Initial Access",
                        mitre_technique="T1078 - Valid Accounts",
                    )
                )

    # Rule 3: New state/country for a user with mature baseline (days_observed >= min_baseline_days)
    if df_baseline is not None and not df_baseline.empty and not users_df.empty:
        mature = df_baseline[df_baseline["days_observed"] >= min_baseline_days].set_index("user_id")
        for uid, grp in users_df.groupby("user_id"):
            if uid not in mature.index:
                continue
            row = mature.loc[uid]
            known_regions = set(row["known_regions"]) if row["known_regions"] is not None else set()
            known_countries = set(row["known_countries"]) if row["known_countries"] is not None else set()
            seen_regions = {r for r in grp["ClientRegionCode"].dropna().astype(str).unique() if r}
            seen_countries = {c for c in grp["ClientCountry"].dropna().astype(str).unique() if c}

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
                        mitre_technique="T1078.004 - Cloud Accounts",
                    )
                )

    # Rule 4: Auth brute force followed by 200 OK
    allowed["is_401_auth"] = (
        (allowed["EdgeResponseStatus"] == 200) * 0
        + ((allowed["EdgeResponseStatus"] == 401) & (allowed["ClientRequestURI"].fillna("").str.startswith("/api/auth/"))).astype(int)
    )
    allowed["is_200"] = (allowed["EdgeResponseStatus"] == 200).astype(int)
    by_ip = allowed.groupby("ClientIP").agg(auth_401=("is_401_auth", "sum"), ok_200=("is_200", "sum")).reset_index()
    brute = by_ip[(by_ip["auth_401"] >= 20) & (by_ip["ok_200"] >= 1)]
    for _, r in brute.iterrows():
        ip = str(r["ClientIP"])
        alerts.append(
            Alert(
                rule="AUTH_BRUTEFORCE_SUCCESS",
                severity="HIGH",
                entity=ip,
                summary=f"Possível brute force bem-sucedido de {ip}: {int(r['auth_401'])}x 401 em /api/auth/ + {int(r['ok_200'])}x 200",
                details={"ip": ip, "auth_401": int(r["auth_401"]), "ok_200": int(r["ok_200"])},
                detected_at_utc=now_iso,
                mitre_tactic="TA0006 - Credential Access",
                mitre_technique="T1110.004 - Credential Stuffing",
            )
        )

    return alerts


def filter_dedup_alerts(
    alerts: list[Alert],
    dedup_state: dict[str, float],
    now_ts: float,
    cooldown_seconds: int = 7200,
) -> tuple[list[Alert], dict[str, float]]:
    """Filter out alerts triggered within the cooldown window and prune expired entries."""
    new_state = {k: v for k, v in dedup_state.items() if (now_ts - v) < cooldown_seconds}
    to_send: list[Alert] = []
    for alert in alerts:
        key = alert.dedup_key()
        if key not in new_state:
            to_send.append(alert)
            new_state[key] = now_ts
    return to_send, new_state


def format_telegram_message(alert: Alert, intel_info: dict[str, Any] | None = None) -> str:
    """Format an Alert as clean HTML for Telegram."""
    badge = "🚨" if alert.severity == "HIGH" else "⚠️"
    lines = [
        f"{badge} <b>SecOps Alert [{alert.severity}]</b>",
        f"<b>Regra:</b> <code>{alert.rule}</code>",
        f"<b>Resumo:</b> {alert.summary}",
    ]
    for k, v in alert.details.items():
        lines.append(f"• <b>{k}:</b> <code>{v}</code>")
    if intel_info:
        lines.append(f"🔎 <b>CF Intel:</b> <code>{intel_info}</code>")
    return "\n".join(lines)
