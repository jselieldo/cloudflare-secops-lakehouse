"""Airflow 3.3.1 DAG — Fase 2B: Detector SecOps em Baixa Latência (a cada 15 min).

Lê apenas os arquivos `.log.gz` novos do R2 (via checkpoint no MinIO), cruza com
os últimos 20 min do Loki (`nest-api-crm`) via `RayID`, aplica as 4 regras de alta
confiança calibradas, enriquece IPs alertados na Cloudflare Intel API com cache de
30 dias e envia alertas deduplicados no Telegram.

Airflow Variables opcionais (Admin -> Variables):
- `secops_telegram_bot_token`: token do bot Telegram (se vazio, roda em dry-run)
- `secops_telegram_chat_id`: chat ID destino no Telegram
- `cf_intel_api_token`: token Cloudflare com `Account: Intel: Read` (opcional, cache 30d)
"""

from __future__ import annotations

import bisect
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import requests
from airflow.providers.amazon.aws.hooks.s3 import S3Hook
from airflow.sdk import Variable, dag, task

log = logging.getLogger(__name__)

R2_CONN_ID = os.getenv("SECOPS_R2_CONN_ID", "cloudflare_r2")
MINIO_CONN_ID = os.getenv("SECOPS_MINIO_CONN_ID", "minio_lakehouse")

CF_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID", "")
R2_BUCKET = os.getenv("SECOPS_R2_BUCKET", "cloudflare-http-logs")
BUCKET_GOLD = os.getenv("SECOPS_BUCKET_GOLD", "secops-gold")
BUCKET_THREAT_INTEL = os.getenv("SECOPS_BUCKET_THREAT_INTEL", "secops-threat-intel")

CHECKPOINT_KEY = "_state/detector_checkpoint.json"
DEDUP_KEY = "_state/alert_dedup.json"
INTEL_CACHE_KEY = "cache/ip_intel_cache.parquet"

LOKI_URL = os.getenv("LOKI_URL", "http://loki:3100")
LOKI_CRM_QUERY = os.getenv("LOKI_CRM_QUERY", '{job="nestjs-app",service="crm-backend"}')
CF_RAY_RE = re.compile(r"cf:([a-fA-F0-9]+)(?:-[A-Z0-9]+)?")

IGNORED_BENIGN_PATHS = {"/.well-known/security.txt"}
ALERT_COOLDOWN_SECONDS = 7200  # 2h
INTEL_CACHE_TTL_DAYS = 30
MIN_BASELINE_DAYS = 3


def _get_var(key: str, default: str = "") -> str:
    try:
        val = Variable.get(key, default=default)
        return str(val or default).strip()
    except Exception:
        return default


def _read_json_s3(s3_client, bucket: str, key: str, default: dict) -> dict:
    try:
        raw = s3_client.get_object(Bucket=bucket, Key=key)["Body"].read()
        return json.loads(raw)
    except Exception:
        return dict(default)


def _write_json_s3(s3_client, bucket: str, key: str, data: dict) -> None:
    s3_client.put_object(Bucket=bucket, Key=key, Body=json.dumps(data, indent=2).encode("utf-8"))


def _ipv4_to_int(ip_str: str | None) -> int | None:
    if not ip_str:
        return None
    try:
        ip = ipaddress.ip_address(ip_str)
        return int(ip) if ip.version == 4 else None
    except ValueError:
        return None


def _normalize_ray(raw: str | None) -> str | None:
    if not raw:
        return None
    return raw.strip().split("-", 1)[0].lower() or None


def _lookup_cf_intel_cached(ip: str, token: str, cache_df: pd.DataFrame) -> tuple[dict | None, pd.DataFrame]:
    """Query Cloudflare Intel API for an IP only if not in 30-day cache."""
    if not token:
        return None, cache_df

    now = datetime.now(timezone.utc)
    cutoff_iso = (now - timedelta(days=INTEL_CACHE_TTL_DAYS)).isoformat()
    if not cache_df.empty:
        hit = cache_df[(cache_df["ip"] == ip) & (cache_df["cached_at_utc"] >= cutoff_iso)]
        if not hit.empty:
            return json.loads(hit.iloc[0]["payload_json"]), cache_df

    try:
        resp = requests.get(
            f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/intel/ip",
            params={"ipv4" if ":" not in ip else "ipv6": ip},
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        )
        if resp.status_code != 200:
            return None, cache_df
        result = resp.json().get("result") or []
        summary = {}
        if result:
            first = result[0]
            summary = {
                "asn": first.get("belongs_to_ref", {}).get("value"),
                "org": first.get("belongs_to_ref", {}).get("description"),
                "risk_types": [r.get("name") for r in first.get("risk_types", [])],
            }
        new_row = pd.DataFrame(
            [{"ip": ip, "cached_at_utc": now.isoformat(), "payload_json": json.dumps(summary)}]
        )
        updated = pd.concat([cache_df[cache_df["ip"] != ip], new_row], ignore_index=True) if not cache_df.empty else new_row
        return summary, updated
    except Exception:
        return None, cache_df


def _send_telegram(bot_token: str, chat_id: str, html_text: str) -> bool:
    if not bot_token or not chat_id:
        print(f"[DRY-RUN TELEGRAM]\n{html_text}\n")
        return False
    resp = requests.post(
        f"https://api.telegram.org/bot{bot_token}/sendMessage",
        data={"chat_id": chat_id, "text": html_text, "parse_mode": "HTML"},
        timeout=10,
    )
    resp.raise_for_status()
    return True


@dag(
    dag_id="cloudflare_secops_phase2_detector",
    description="Fase 2B: Detector SecOps incremental (15 min) com alertas deduplicados no Telegram",
    schedule="*/15 * * * *",
    start_date=datetime(2026, 12, 13, tzinfo=timezone.utc),
    catchup=False,
    max_active_runs=1,
    tags=["secops", "phase2", "realtime", "alerts", "telegram"],
)
def cloudflare_secops_phase2_detector():
    @task
    def detect_and_alert() -> dict:
        r2 = S3Hook(aws_conn_id=R2_CONN_ID).get_conn()
        minio = S3Hook(aws_conn_id=MINIO_CONN_ID).get_conn()

        now = datetime.now(timezone.utc)
        today_str = now.strftime("%Y%m%d")
        checkpoint = _read_json_s3(minio, BUCKET_GOLD, CHECKPOINT_KEY, {"last_key": ""})
        last_key = checkpoint.get("last_key", "")

        # 1. Listar apenas arquivos novos do R2 de hoje (ou últimos 15 min se primeiro run)
        all_today_keys = []
        for page in r2.get_paginator("list_objects_v2").paginate(Bucket=R2_BUCKET, Prefix=f"{today_str}/"):
            for obj in page.get("Contents", []):
                if obj["Key"].endswith(".log.gz"):
                    all_today_keys.append(obj["Key"])
        all_today_keys.sort()

        if last_key and last_key.startswith(f"{today_str}/"):
            new_keys = [k for k in all_today_keys if k > last_key]
        else:
            # Primeiro run do dia: pega apenas os últimos 25 lotes (~15 min)
            new_keys = all_today_keys[-25:]

        if not new_keys:
            return {"new_files": 0, "events": 0, "alerts_sent": 0}

        def _read_r2_gz(key: str) -> list[dict]:
            raw = r2.get_object(Bucket=R2_BUCKET, Key=key)["Body"].read()
            recs = []
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                for line in gz:
                    line = line.strip()
                    if line:
                        recs.append(json.loads(line))
            return recs

        events = []
        with ThreadPoolExecutor(max_workers=16) as pool:
            for batch in pool.map(_read_r2_gz, new_keys):
                events.extend(batch)

        # Atualizar checkpoint mesmo se 0 eventos
        _write_json_s3(minio, BUCKET_GOLD, CHECKPOINT_KEY, {"last_key": new_keys[-1], "updated_at_utc": now.isoformat()})

        if not events:
            return {"new_files": len(new_keys), "events": 0, "alerts_sent": 0}

        df = pd.DataFrame(events)
        df["ray_id_norm"] = df["RayID"].astype(str).str.lower()

        # 2. Enriquecer com Loki (últimos 25 min para garantir sobreposição)
        loki_map: dict[str, tuple[str | None, str | None]] = {}
        try:
            start_ns = str(int((now - timedelta(minutes=25)).timestamp() * 1e9))
            end_ns = str(int(now.timestamp() * 1e9))
            resp = requests.get(
                f"{LOKI_URL}/loki/api/v1/query_range",
                params={"query": LOKI_CRM_QUERY, "start": start_ns, "end": end_ns, "limit": "5000", "direction": "forward"},
                timeout=15,
            )
            if resp.status_code == 200:
                for stream in resp.json().get("data", {}).get("result", []):
                    for _, line in stream.get("values", []):
                        if '"event":"http.response"' not in line:
                            continue
                        js = line.find("{")
                        if js == -1:
                            continue
                        try:
                            p = json.loads(line[js:])
                        except json.JSONDecodeError:
                            continue
                        raw_ray = p.get("cfRay") or p.get("correlationId") or p.get("requestId")
                        if not raw_ray:
                            m = CF_RAY_RE.search(line)
                            raw_ray = m.group(1) if m else None
                        rid = _normalize_ray(raw_ray)
                        if rid and p.get("userId"):
                            loki_map[rid] = (p.get("userId"), p.get("accountId"))
        except Exception as exc:
            print(f"[WARN] Falha ao consultar Loki: {exc}")

        df["user_id"] = df["ray_id_norm"].map(lambda r: loki_map.get(r, (None, None))[0])
        df["account_id"] = df["ray_id_norm"].map(lambda r: loki_map.get(r, (None, None))[1])

        # 3. Match Threat Intel local em O(log M) via bisect
        ti_ip_df = pd.read_parquet(io.BytesIO(minio.get_object(Bucket=BUCKET_THREAT_INTEL, Key="latest/iocs_ip.parquet")["Body"].read()))
        ti_cidr_df = pd.read_parquet(io.BytesIO(minio.get_object(Bucket=BUCKET_THREAT_INTEL, Key="latest/iocs_cidr.parquet")["Body"].read()))
        exact_map = ti_ip_df.groupby("ip")["source"].apply(lambda s: ",".join(sorted(set(s)))).to_dict()
        valid_cidrs = ti_cidr_df[ti_cidr_df["ip_start_int"].notna() & ti_cidr_df["ip_end_int"].notna()]
        sorted_cidrs = sorted(
            zip(valid_cidrs["ip_start_int"].astype(int), valid_cidrs["ip_end_int"].astype(int), valid_cidrs["source"].astype(str)),
            key=lambda x: (x[0], -x[1]),
        )
        c_starts = [x[0] for x in sorted_cidrs]
        c_ends = [x[1] for x in sorted_cidrs]
        c_srcs = [x[2] for x in sorted_cidrs]
        c_pmax = []
        rmax = -1
        for e in c_ends:
            if e > rmax:
                rmax = e
            c_pmax.append(rmax)

        ip_threat_map = {}
        for ip_str in df["ClientIP"].dropna().unique():
            srcs = set()
            if ip_str in exact_map:
                srcs.add(exact_map[ip_str])
            ip_int = _ipv4_to_int(ip_str)
            if ip_int is not None and c_starts:
                idx = bisect.bisect_right(c_starts, ip_int) - 1
                while idx >= 0 and c_pmax[idx] >= ip_int:
                    if c_ends[idx] >= ip_int:
                        srcs.add(c_srcs[idx])
                    idx -= 1
            if srcs:
                ip_threat_map[ip_str] = ",".join(sorted(srcs))

        df["threat_sources"] = df["ClientIP"].map(ip_threat_map).fillna("")
        df["is_threat_intel_match"] = df["threat_sources"] != ""

        # 4. Carregar user_baseline (se existir)
        try:
            base_raw = minio.get_object(Bucket=BUCKET_GOLD, Key="user_baseline/latest.parquet")["Body"].read()
            df_baseline = pd.read_parquet(io.BytesIO(base_raw))
        except Exception:
            df_baseline = None

        # 5. Avaliar regras apenas em tráfego permitido (excluindo /.well-known/security.txt)
        sec = df["SecurityAction"].fillna("") if "SecurityAction" in df.columns else ""
        uri = df["ClientRequestURI"].fillna("") if "ClientRequestURI" in df.columns else ""
        allowed = df[(sec == "") & (~uri.isin(IGNORED_BENIGN_PATHS))].copy()

        alerts = []
        # Regra 1: Threat Intel + 200 OK
        ti_ok = allowed[(allowed["is_threat_intel_match"]) & (allowed["EdgeResponseStatus"] == 200)]
        for ip, grp in ti_ok.groupby("ClientIP"):
            srcs = sorted({s for s in grp["threat_sources"].dropna() if s})
            alerts.append(
                {
                    "rule": "THREAT_INTEL_ALLOWED_200",
                    "severity": "HIGH",
                    "entity": str(ip),
                    "ip_for_intel": str(ip),
                    "summary": f"IP em Threat Intel ({','.join(srcs)}) recebeu 200 OK ({len(grp)} reqs)",
                    "details": {
                        "ip": str(ip),
                        "asn": int(grp["ClientASN"].iloc[0]) if pd.notna(grp["ClientASN"].iloc[0]) else None,
                        "geo": f"{grp['ClientCountry'].iloc[0]}/{grp['ClientRegionCode'].iloc[0]}",
                        "hosts": sorted(grp["ClientRequestHost"].dropna().unique().tolist())[:3],
                        "uris": sorted(grp["ClientRequestURI"].dropna().unique().tolist())[:3],
                    },
                }
            )

        # Regra 2 & 3: Por usuário autenticado
        users_df = allowed[allowed["user_id"].notna()].copy()
        if not users_df.empty:
            c_clean = users_df["ClientCountry"].fillna("").astype(str).str.strip().str.upper()
            r_clean = users_df["ClientRegionCode"].fillna("").astype(str).str.strip().str.upper()
            valid_geo = (c_clean != "") & (r_clean != "")
            geo_users_df = users_df[valid_geo].copy()
            geo_users_df["geo_key"] = c_clean[valid_geo] + "-" + r_clean[valid_geo]
            for uid, grp in geo_users_df.groupby("user_id"):
                geos = sorted(grp["geo_key"].unique().tolist())
                distinct_ips = sorted(grp["ClientIP"].dropna().astype(str).unique().tolist())
                if len(geos) >= 2 and len(distinct_ips) >= 2:
                    ips = distinct_ips[:4]
                    alerts.append(
                        {
                            "rule": "IMPOSSIBLE_TRAVEL_REGION",
                            "severity": "HIGH",
                            "entity": str(uid),
                            "ip_for_intel": ips[0] if ips else None,
                            "summary": f"Usuário {uid} ativo em {len(geos)} estados/países em 15 min ({', '.join(geos)})",
                            "details": {"user_id": str(uid), "regions": geos, "ips": ips, "hits": len(grp)},
                        }
                    )

            if df_baseline is not None and not df_baseline.empty:
                mature = df_baseline[df_baseline["days_observed"] >= MIN_BASELINE_DAYS].set_index("user_id")
                for uid, grp in users_df.groupby("user_id"):
                    if uid not in mature.index:
                        continue
                    row = mature.loc[uid]
                    known_r = set(row["known_regions"]) if row["known_regions"] is not None else set()
                    known_c = set(row["known_countries"]) if row["known_countries"] is not None else set()
                    new_r = sorted({str(r) for r in grp["ClientRegionCode"].dropna().unique() if str(r)} - known_r)
                    new_c = sorted({str(c) for c in grp["ClientCountry"].dropna().unique() if str(c)} - known_c)
                    if new_r or new_c:
                        ips = sorted(grp["ClientIP"].dropna().unique().tolist())[:3]
                        alerts.append(
                            {
                                "rule": "NEW_REGION_FOR_USER",
                                "severity": "MEDIUM",
                                "entity": f"{uid}:{'/'.join(new_r or new_c)}",
                                "ip_for_intel": ips[0] if ips else None,
                                "summary": f"Usuário {uid} acessou de novo estado/país ({new_r or new_c})",
                                "details": {
                                    "user_id": str(uid),
                                    "new_regions": new_r,
                                    "known_regions": sorted(known_r),
                                    "ips": ips,
                                },
                            }
                        )

        # Regra 4: Brute force em /api/auth/ seguido de 200 OK
        if not allowed.empty:
            allowed["is_401_auth"] = (
                (allowed["EdgeResponseStatus"] == 401)
                & (allowed["ClientRequestURI"].fillna("").str.startswith("/api/auth/"))
            ).astype(int)
            allowed["is_200"] = (allowed["EdgeResponseStatus"] == 200).astype(int)
            by_ip = allowed.groupby("ClientIP").agg(auth_401=("is_401_auth", "sum"), ok_200=("is_200", "sum")).reset_index()
            for _, r in by_ip[(by_ip["auth_401"] >= 20) & (by_ip["ok_200"] >= 1)].iterrows():
                ip = str(r["ClientIP"])
                alerts.append(
                    {
                        "rule": "AUTH_BRUTEFORCE_SUCCESS",
                        "severity": "HIGH",
                        "entity": ip,
                        "ip_for_intel": ip,
                        "summary": f"Brute force bem-sucedido de {ip}: {int(r['auth_401'])}x 401 + {int(r['ok_200'])}x 200",
                        "details": {"ip": ip, "auth_401": int(r["auth_401"]), "ok_200": int(r["ok_200"])},
                    }
                )

        # 6. Deduplicação (cooldown 2h) + Enriquecimento CF Intel (cache 30d) + Telegram
        now_ts = time.time()
        dedup_state = _read_json_s3(minio, BUCKET_GOLD, DEDUP_KEY, {})
        dedup_state = {k: v for k, v in dedup_state.items() if (now_ts - v) < ALERT_COOLDOWN_SECONDS}

        tg_token = _get_var("secops_telegram_bot_token")
        tg_chat = _get_var("secops_telegram_chat_id")
        cf_intel_token = _get_var("cf_intel_api_token")
        soar_url = _get_var("secops_soar_webhook_url")
        soar_secret = _get_var("secops_soar_webhook_secret")

        try:
            cache_raw = minio.get_object(Bucket=BUCKET_THREAT_INTEL, Key=INTEL_CACHE_KEY)["Body"].read()
            cache_df = pd.read_parquet(io.BytesIO(cache_raw))
        except Exception:
            cache_df = pd.DataFrame(columns=["ip", "cached_at_utc", "payload_json"])
        cache_dirty = False

        mitre_map = {
            "THREAT_INTEL_ALLOWED_200": ("TA0011 - Command and Control", "T1071.001 - Web Protocols"),
            "IMPOSSIBLE_TRAVEL_REGION": ("TA0001 - Initial Access", "T1078 - Valid Accounts"),
            "NEW_REGION_FOR_USER": ("TA0001 - Initial Access", "T1078.004 - Cloud Accounts"),
            "AUTH_BRUTEFORCE_SUCCESS": ("TA0006 - Credential Access", "T1110.004 - Credential Stuffing"),
        }

        sent = 0
        persisted_alerts = []
        for a in alerts:
            dkey = f"{a['rule']}:{a['entity']}"
            if dkey in dedup_state:
                continue
            dedup_state[dkey] = now_ts

            tactic, technique = mitre_map.get(a["rule"], ("", ""))
            enriched_alert = {
                **a,
                "mitre_tactic": tactic,
                "mitre_technique": technique,
                "detected_at_utc": now.isoformat(),
            }

            intel_info = None
            if a.get("ip_for_intel") and cf_intel_token:
                intel_info, new_cache = _lookup_cf_intel_cached(a["ip_for_intel"], cf_intel_token, cache_df)
                if len(new_cache) != len(cache_df):
                    cache_df = new_cache
                    cache_dirty = True

            enriched_alert["intel_info"] = intel_info
            persisted_alerts.append(enriched_alert)

            # Se Mini-SOAR (n8n) estiver configurado, assina com HMAC-SHA256 + timestamp e encaminha para o webhook
            if soar_url:
                try:
                    raw_body = json.dumps(enriched_alert, separators=(",", ":")).encode("utf-8")
                    headers = {"Content-Type": "application/json"}
                    if soar_secret:
                        ts_now = str(int(time.time()))
                        sig = hmac.new(
                            soar_secret.encode("utf-8"),
                            f"{ts_now}.".encode("utf-8") + raw_body,
                            hashlib.sha256,
                        ).hexdigest()
                        headers["X-SecOps-Secret"] = soar_secret
                        headers["X-SecOps-Timestamp"] = ts_now
                        headers["X-SecOps-Signature"] = f"sha256={sig}"
                    requests.post(soar_url, data=raw_body, headers=headers, timeout=10).raise_for_status()
                    sent += 1
                    continue
                except Exception as exc:
                    log.warning("Falha ao enviar para SOAR (%s); fazendo fallback para Telegram direto.", exc)

            badge = "🚨" if a["severity"] == "HIGH" else "⚠️"
            lines = [
                f"{badge} <b>SecOps Alert [{a['severity']}]</b>",
                f"<b>Regra:</b> <code>{a['rule']}</code>",
                f"<b>Resumo:</b> {a['summary']}",
            ]
            for dk, dv in a["details"].items():
                lines.append(f"• <b>{dk}:</b> <code>{dv}</code>")
            if intel_info:
                lines.append(f"🔎 <b>CF Intel:</b> <code>{intel_info}</code>")

            _send_telegram(tg_token, tg_chat, "\n".join(lines))
            sent += 1

        if persisted_alerts:
            alert_key = f"alerts/dt={today_str}/run_{now.strftime('%H%M%S')}.json"
            _write_json_s3(minio, BUCKET_GOLD, alert_key, persisted_alerts)

        _write_json_s3(minio, BUCKET_GOLD, DEDUP_KEY, dedup_state)
        if cache_dirty and not cache_df.empty:
            buf = io.BytesIO()
            pq.write_table(pa.Table.from_pandas(cache_df, preserve_index=False), buf, compression="zstd")
            buf.seek(0)
            minio.put_object(Bucket=BUCKET_THREAT_INTEL, Key=INTEL_CACHE_KEY, Body=buf.getvalue())

        return {
            "new_files": len(new_keys),
            "events": len(df),
            "alerts_triggered": len(alerts),
            "alerts_sent": sent,
        }

    detect_and_alert()


cloudflare_secops_phase2_detector()
