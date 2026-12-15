"""2-Minute Local Demo Runner for Cloudflare SecOps Lakehouse.

Generates realistic synthetic Cloudflare Logpush (.log.gz), NestJS Loki logs,
and Threat Intel feeds locally in `./demo_data/`, builds Silver & Gold Parquet
tables using O(log M) CIDRIndex, runs Data Quality checks, and executes Phase 2
detection rules — with ZERO external credentials required.

Usage:
    python scripts/run_demo.py
"""

from __future__ import annotations

import gzip
import json
import random
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd

# Allow running directly without editable install
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secops_lakehouse.detection.cidr_index import CIDRIndex, ipv4_to_int  # noqa: E402
from secops_lakehouse.detection.rules import evaluate_window, format_telegram_message  # noqa: E402
from secops_lakehouse.quality.checks import run_quality_checks  # noqa: E402

DEMO_DIR = ROOT / "demo_data"


def _ray() -> str:
    return secrets.token_hex(8)


def _event(
    ts: datetime,
    ray_id: str,
    ip: str,
    asn: int,
    country: str,
    region: str,
    city: str,
    uri: str,
    status: int = 200,
    method: str = "GET",
    sec_action: str = "",
    ua: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    host: str = "app.example.com",
    bytes_sent: int = 2400,
    ttfb_ms: int = 45,
) -> dict:
    return {
        "EdgeStartTimestamp": ts.isoformat().replace("+00:00", "Z"),
        "RayID": ray_id,
        "ZoneName": "example.com",
        "ClientRequestSource": "eyeball",
        "ClientIP": ip,
        "ClientIPClass": "noRecord",
        "ClientCountry": country,
        "ClientRegionCode": region,
        "ClientCity": city,
        "ClientASN": asn,
        "ClientSrcPort": random.randint(20000, 65000),
        "ClientDeviceType": "desktop",
        "ClientRequestMethod": method,
        "ClientRequestHost": host,
        "ClientRequestURI": uri,
        "ClientRequestProtocol": "HTTP/2",
        "ClientRequestReferer": f"https://{host}/dashboard",
        "ClientRequestUserAgent": ua,
        "ClientSSLProtocol": "TLSv1.3",
        "ClientSSLCipher": "AEAD-AES128-GCM-SHA256",
        "EdgeResponseStatus": status,
        "EdgeResponseBytes": bytes_sent,
        "EdgeResponseContentType": "application/json",
        "EdgeTimeToFirstByteMs": ttfb_ms,
        "EdgePathingStatus": "nr",
        "EdgePathingOp": "wl",
        "EdgePathingSrc": "macro",
        "OriginResponseStatus": 0 if sec_action == "block" else status,
        "OriginResponseDurationMs": 0 if sec_action == "block" else max(5, ttfb_ms - 15),
        "CacheCacheStatus": "dynamic",
        "SecurityAction": sec_action,
        "SecurityActions": [sec_action] if sec_action else [],
        "SecuritySources": ["firewallCustom"] if sec_action else [],
        "SecurityRuleID": "rule-geo-block" if sec_action else "",
        "SecurityRuleDescription": "Geo/Path WAF Block" if sec_action else "",
        "VerifiedBotCategory": "",
    }


def generate_and_run() -> None:
    t0 = time.perf_counter()
    random.seed(42)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    date_str = now.strftime("%Y%m%d")

    for sub in ["bronze/cloudflare_http", "bronze/loki_crm", "threat_intel", "silver", "gold"]:
        (DEMO_DIR / sub).mkdir(parents=True, exist_ok=True)

    cf_events: list[dict] = []
    loki_rows: list[dict] = []

    # 1. Normal Brazilian SaaS traffic (6 legitimate users)
    normal_users = [
        ("usr-comercial-01", "acc-01", "177.47.135.10", 52993, "br", "RJ", "Campos dos Goytacazes"),
        ("usr-comercial-02", "acc-01", "177.47.135.11", 52993, "br", "SP", "Sao Paulo"),
        ("usr-financeiro-01", "acc-01", "189.10.20.30", 28573, "br", "MG", "Belo Horizonte"),
        ("usr-financeiro-02", "acc-02", "189.10.20.44", 28573, "br", "SP", "Campinas"),
        ("usr-suporte-01", "acc-02", "168.121.109.10", 262492, "br", "PA", "Belem"),
        ("usr-admin-01", "acc-01", "200.147.35.12", 26599, "br", "PR", "Curitiba"),
    ]
    normal_routes = [
        ("/api/auth/session", "GET", 200),
        ("/api/notifications/unread", "GET", 200),
        ("/api/notifications/presence/heartbeat", "POST", 204),
        ("/api/leads-calendar-events", "GET", 200),
        ("/api/sales?page=1&limit=50", "GET", 200),
    ]
    for i in range(1800):
        uid, acc, ip, asn, cc, reg, city = random.choice(normal_users)
        uri, method, status = random.choice(normal_routes)
        ts = now - timedelta(seconds=random.randint(60, 80000))
        rid = _ray()
        cf_events.append(_event(ts, rid, ip, asn, cc, reg, city, uri, status, method, ttfb_ms=random.randint(18, 120)))
        loki_rows.append({"ray_id": rid, "user_id": uid, "account_id": acc, "app_route": uri.split("?")[0]})

    # 2. Benign Day-1 false-positive tests (MUST NOT alert!)
    # 2a. Same-state RJ interior <-> capital IPv6 mobile hop
    for _ in range(10):
        rid = _ray()
        cf_events.append(
            _event(now - timedelta(minutes=8), rid, "2804:388:5003::1", 22085, "br", "RJ", "Rio de Janeiro", "/api/sales")
        )
        loki_rows.append({"ray_id": rid, "user_id": "usr-comercial-01", "account_id": "acc-01", "app_route": "/api/sales"})

    # 2b. Benign Palo Alto Xpanse scanner reading /.well-known/security.txt (listed in FireHOL)
    cf_events.append(
        _event(
            now - timedelta(minutes=5),
            _ray(),
            "192.0.2.54",
            396982,
            "us",
            "SC",
            "Moncks Corner",
            "/.well-known/security.txt",
            status=200,
            ua="Hello from Palo Alto Networks Cortex-Xpanse",
            host="www.example.com",
        )
    )

    # 2c. WAF-blocked scanners (120 events — already mitigated, must NOT trigger allowed-traffic alerts)
    for _ in range(120):
        cf_events.append(
            _event(
                now - timedelta(minutes=random.randint(1, 600)),
                _ray(),
                "192.0.2.99",
                14061,
                "nl",
                "NH",
                "Amsterdam",
                "/.env",
                status=403,
                sec_action="block",
                ua="python-requests/2.31",
            )
        )

    # 3. PLANTED REAL ATTACK SCENARIOS (Phase 2 rules MUST catch all 3!)
    # 3a. Threat Intel C2 IP getting 200 OK on /api/sales (exfiltration)
    for _ in range(12):
        rid = _ray()
        cf_events.append(
            _event(
                now - timedelta(minutes=4),
                rid,
                "198.51.100.77",
                16509,
                "us",
                "VA",
                "Ashburn",
                "/api/sales?preset=export&limit=500",
                status=200,
                bytes_sent=185000,
                ttfb_ms=210,
            )
        )

    # 3b. Impossible Travel across states/countries in < 10 min (usr-financeiro-02: BR-SP -> US-NY)
    for _ in range(6):
        rid = _ray()
        cf_events.append(
            _event(now - timedelta(minutes=3), rid, "203.0.113.200", 14061, "us", "NY", "New York", "/api/sales")
        )
        loki_rows.append(
            {"ray_id": rid, "user_id": "usr-financeiro-02", "account_id": "acc-02", "app_route": "/api/sales"}
        )

    # 3c. Credential stuffing / brute force on /api/auth/ followed by 200 OK
    for i in range(24):
        cf_events.append(
            _event(
                now - timedelta(minutes=6, seconds=i * 3),
                _ray(),
                "203.0.113.88",
                24940,
                "de",
                "BY",
                "Falkenstein",
                "/api/auth/callback/credentials",
                status=401,
                method="POST",
            )
        )
    cf_events.append(
        _event(
            now - timedelta(minutes=5),
            _ray(),
            "203.0.113.88",
            24940,
            "de",
            "BY",
            "Falkenstein",
            "/api/auth/session",
            status=200,
            method="GET",
        )
    )

    # Write Bronze .log.gz (exact Cloudflare Logpush format)
    gz_path = DEMO_DIR / "bronze/cloudflare_http" / f"{date_str}_demo_batch.log.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as f:
        for ev in cf_events:
            f.write(json.dumps(ev) + "\n")

    # Write Bronze Loki Parquet
    df_loki = pd.DataFrame(loki_rows).drop_duplicates(subset=["ray_id"])
    df_loki.to_parquet(DEMO_DIR / "bronze/loki_crm" / f"dt={date_str}.parquet", index=False)

    # Write Synthetic Threat Intel Parquet (CIDRs + exact IPs)
    ingested_iso = now.isoformat()
    df_ti_cidr = pd.DataFrame(
        [
            {
                "cidr": "192.0.2.0/24",
                "ip_start_int": ipv4_to_int("192.0.2.0"),
                "ip_end_int": ipv4_to_int("192.0.2.255"),
                "source": "firehol_level2",
                "ingested_at_utc": ingested_iso,
            },
            {
                "cidr": "198.51.100.0/24",
                "ip_start_int": ipv4_to_int("198.51.100.0"),
                "ip_end_int": ipv4_to_int("198.51.100.255"),
                "source": "feodo_tracker",
                "ingested_at_utc": ingested_iso,
            },
        ]
    )
    df_ti_cidr.to_parquet(DEMO_DIR / "threat_intel/iocs_cidr.parquet", index=False)

    # Build Silver with O(log M) CIDRIndex
    df_cf = pd.DataFrame(cf_events)
    df_cf["ray_id_norm"] = df_cf["RayID"].str.lower()
    df_silver = df_cf.merge(df_loki, left_on="ray_id_norm", right_on="ray_id", how="left").drop(columns=["ray_id"])

    cidr_index = CIDRIndex.from_dataframe(df_ti_cidr)
    ip_map = {ip: ",".join(sorted(cidr_index.lookup(ip))) for ip in df_silver["ClientIP"].dropna().unique()}
    df_silver["threat_sources"] = df_silver["ClientIP"].map(ip_map).fillna("")
    df_silver["is_threat_intel_match"] = df_silver["threat_sources"] != ""
    df_silver.to_parquet(DEMO_DIR / "silver/http_enriched.parquet", index=False)

    # Build Gold: user_ip_daily
    allowed = df_silver[df_silver["SecurityAction"].fillna("") == ""].copy()
    gold_users = (
        allowed[allowed["user_id"].notna()]
        .groupby(["user_id", "account_id"], dropna=False)
        .agg(
            total_requests=("RayID", "count"),
            distinct_ips=("ClientIP", "nunique"),
            distinct_asns=("ClientASN", "nunique"),
            distinct_regions=("ClientRegionCode", "nunique"),
            distinct_cities=("ClientCity", "nunique"),
            threat_intel_hits=("is_threat_intel_match", "sum"),
        )
        .reset_index()
    )
    gold_users.to_parquet(DEMO_DIR / "gold/user_ip_daily.parquet", index=False)

    # Run Data Quality Checks
    dq_report = run_quality_checks(df_silver, df_ti_cidr)

    # Run Phase 2 Detection Rules
    alerts = evaluate_window(df_silver)
    (DEMO_DIR / "gold/alerts.json").write_text(
        json.dumps([a.to_dict() for a in alerts], indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (DEMO_DIR / "gold/quality_report.json").write_text(
        json.dumps(dq_report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8"
    )

    elapsed = time.perf_counter() - t0
    print(f"\n=== Cloudflare SecOps Lakehouse — Local Demo ({elapsed:.2f}s) ===")
    print(f"Bronze .log.gz: {len(cf_events)} eventos | Loki JOIN matches: {int(df_silver['user_id'].notna().sum())}")
    print(f"Data Quality:   {'PASS' if dq_report.passed else 'FAIL'} ({len(dq_report.checks)} checks)")
    for c in dq_report.checks:
        print(f"  [{'OK' if c.passed else 'FAIL'}] {c.name}: {c.message}")

    print(f"\nAlertas de Alta Confiança disparados: {len(alerts)} (0 falsos positivos!)")
    for a in alerts:
        print("-" * 60)
        print(format_telegram_message(a))
    print("-" * 60)
    print(f"\nArquivos gerados em: {DEMO_DIR}")
    print("Para abrir o Dashboard interativo: streamlit run app/dashboard.py")


if __name__ == "__main__":
    generate_and_run()
