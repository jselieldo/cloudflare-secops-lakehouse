"""Phase 1 (Idea 2c): Build Silver and Gold Parquet tables in MinIO using DuckDB.

Reads:
- Bronze Cloudflare HTTP logs (`secops-bronze/cloudflare_http/<YYYYMMDD>/*.log.gz`)
- Bronze Loki CRM logs (`secops-bronze/loki_crm/dt=<YYYYMMDD>/*.parquet`, optional)
- Threat Intel feeds (`secops-threat-intel/latest/iocs_*.parquet`)

Writes:
- Silver: `secops-silver/http_enriched/dt=<YYYYMMDD>/data.parquet`
- Gold:
  - `secops-gold/user_ip_daily/dt=<YYYYMMDD>/data.parquet`
  - `secops-gold/suspicious_allowed_ips/dt=<YYYYMMDD>/data.parquet`
"""

from __future__ import annotations

import argparse
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import duckdb

from secops_lakehouse.config import Settings, load_settings

DATE_RE = re.compile(r"^\d{8}$")


def validate_date_str(date_str: str) -> str:
    """Strictly validate YYYYMMDD date string to prevent SQL/path injection."""
    if not DATE_RE.match(date_str):
        raise ValueError(f"Invalid date_str '{date_str}': expected YYYYMMDD")
    datetime.strptime(date_str, "%Y%m%d")
    return date_str


def _sql_escape(val: str) -> str:
    return val.replace("'", "''")


def _configure_duckdb_s3(con: duckdb.DuckDBPyConnection, cfg: Settings) -> None:
    parsed = urlparse(cfg.minio_endpoint_url)
    endpoint = _sql_escape(parsed.netloc or parsed.path)
    use_ssl = "true" if parsed.scheme == "https" else "false"
    key_id = _sql_escape(cfg.minio_access_key_id)
    secret = _sql_escape(cfg.minio_secret_access_key)
    con.execute("INSTALL httpfs; LOAD httpfs;")
    con.execute(
        f"""
        CREATE OR REPLACE SECRET minio_s3 (
            TYPE S3,
            KEY_ID '{key_id}',
            SECRET '{secret}',
            ENDPOINT '{endpoint}',
            USE_SSL {use_ssl},
            URL_STYLE 'path'
        );
        """
    )


def build(date_str: str, settings: Settings | None = None) -> dict[str, int]:
    date_str = validate_date_str(date_str)
    cfg = settings or load_settings()
    con = duckdb.connect()
    _configure_duckdb_s3(con, cfg)

    cf_glob = f"s3://{cfg.minio_bucket_bronze}/cloudflare_http/{date_str}/*.log.gz"
    loki_glob = f"s3://{cfg.minio_bucket_bronze}/loki_crm/dt={date_str}/*.parquet"
    ti_ip = f"s3://{cfg.minio_bucket_threat_intel}/latest/iocs_ip.parquet"
    ti_cidr = f"s3://{cfg.minio_bucket_threat_intel}/latest/iocs_cidr.parquet"

    # Load Bronze Cloudflare logs
    con.execute(
        f"""
        CREATE OR REPLACE TEMP VIEW cf_raw AS
        SELECT
            *,
            LOWER(RayID) AS ray_id_norm,
            CASE
                WHEN regexp_matches(ClientIP, '^([0-9]{{1,3}}\\.){{3}}[0-9]{{1,3}}$') THEN
                    (CAST(split_part(ClientIP, '.', 1) AS BIGINT) << 24) +
                    (CAST(split_part(ClientIP, '.', 2) AS BIGINT) << 16) +
                    (CAST(split_part(ClientIP, '.', 3) AS BIGINT) << 8) +
                    CAST(split_part(ClientIP, '.', 4) AS BIGINT)
                ELSE NULL
            END AS client_ip_int
        FROM read_json_auto('{cf_glob}', format='newline_delimited', ignore_errors=true);
        """
    )

    # Optional Loki CRM view (gracefully empty if not extracted yet)
    try:
        con.execute(f"CREATE OR REPLACE TEMP VIEW loki_crm AS SELECT * FROM read_parquet('{loki_glob}');")
    except duckdb.IOException:
        con.execute(
            """
            CREATE OR REPLACE TEMP VIEW loki_crm AS
            SELECT
                CAST(NULL AS VARCHAR) AS ray_id,
                CAST(NULL AS VARCHAR) AS user_id,
                CAST(NULL AS VARCHAR) AS account_id,
                CAST(NULL AS VARCHAR) AS route
            WHERE 1 = 0;
            """
        )

    # Load Threat Intel views
    con.execute(f"CREATE OR REPLACE TEMP VIEW ti_ip AS SELECT * FROM read_parquet('{ti_ip}');")
    con.execute(f"CREATE OR REPLACE TEMP VIEW ti_cidr AS SELECT * FROM read_parquet('{ti_cidr}');")

    # Build Silver enriched table
    con.execute(
        """
        CREATE OR REPLACE TEMP TABLE silver_enriched AS
        WITH ti_matches AS (
            SELECT DISTINCT
                c.ray_id_norm,
                COALESCE(i.source, r.source) AS threat_source
            FROM cf_raw c
            LEFT JOIN ti_ip i ON c.ClientIP = i.ip
            LEFT JOIN ti_cidr r
                ON c.client_ip_int IS NOT NULL
                AND c.client_ip_int BETWEEN r.ip_start_int AND r.ip_end_int
            WHERE i.source IS NOT NULL OR r.source IS NOT NULL
        ),
        ti_agg AS (
            SELECT
                ray_id_norm,
                TRUE AS is_threat_intel_match,
                string_agg(DISTINCT threat_source, ',') AS threat_sources
            FROM ti_matches
            GROUP BY ray_id_norm
        )
        SELECT
            c.*,
            l.user_id,
            l.account_id,
            l.route AS app_route,
            COALESCE(t.is_threat_intel_match, FALSE) AS is_threat_intel_match,
            COALESCE(t.threat_sources, '') AS threat_sources
        FROM cf_raw c
        LEFT JOIN loki_crm l ON c.ray_id_norm = l.ray_id
        LEFT JOIN ti_agg t ON c.ray_id_norm = t.ray_id_norm;
        """
    )

    silver_out = f"s3://{cfg.minio_bucket_silver}/http_enriched/dt={date_str}/data.parquet"
    con.execute(f"COPY silver_enriched TO '{silver_out}' (FORMAT PARQUET, COMPRESSION ZSTD);")

    # Gold 1: user_ip_daily (detect multiple IPs / regions / cities / ASNs per userId)
    gold_user_ip = f"s3://{cfg.minio_bucket_gold}/user_ip_daily/dt={date_str}/data.parquet"
    con.execute(
        f"""
        COPY (
            SELECT
                '{date_str}' AS dt,
                user_id,
                account_id,
                COUNT(*) AS total_requests,
                COUNT(DISTINCT ClientIP) AS distinct_ips,
                COUNT(DISTINCT ClientASN) AS distinct_asns,
                COUNT(DISTINCT ClientRegionCode) AS distinct_regions,
                COUNT(DISTINCT ClientCity) AS distinct_cities,
                COUNT(DISTINCT ClientDeviceType) AS distinct_devices,
                SUM(CASE WHEN is_threat_intel_match THEN 1 ELSE 0 END) AS threat_intel_hits,
                list(DISTINCT ClientIP) AS ips,
                list(DISTINCT ClientRegionCode) AS regions,
                list(DISTINCT ClientCity) AS cities
            FROM silver_enriched
            WHERE user_id IS NOT NULL
              AND (SecurityAction IS NULL OR SecurityAction = '')
            GROUP BY user_id, account_id
        ) TO '{gold_user_ip}' (FORMAT PARQUET, COMPRESSION ZSTD);
        """
    )

    # Gold 2: suspicious_allowed_ips (ignores /.well-known/security.txt and calibrates 401->200)
    gold_suspicious = f"s3://{cfg.minio_bucket_gold}/suspicious_allowed_ips/dt={date_str}/data.parquet"
    con.execute(
        f"""
        COPY (
            SELECT
                '{date_str}' AS dt,
                ClientIP,
                ClientASN,
                ClientCountry,
                ClientRegionCode,
                ClientCity,
                ClientIPClass,
                MAX(threat_sources) AS threat_sources,
                COUNT(*) AS total_requests,
                SUM(CASE WHEN EdgeResponseStatus = 200 THEN 1 ELSE 0 END) AS status_200,
                SUM(CASE WHEN EdgeResponseStatus = 401 THEN 1 ELSE 0 END) AS status_401,
                SUM(CASE WHEN EdgeResponseStatus = 401 AND ClientRequestURI LIKE '/api/auth/%' THEN 1 ELSE 0 END) AS status_401_auth,
                SUM(CASE WHEN EdgeResponseStatus = 403 THEN 1 ELSE 0 END) AS status_403,
                COUNT(DISTINCT user_id) AS distinct_users
            FROM silver_enriched
            WHERE (SecurityAction IS NULL OR SecurityAction = '')
              AND COALESCE(ClientRequestURI, '') <> '/.well-known/security.txt'
            GROUP BY ClientIP, ClientASN, ClientCountry, ClientRegionCode, ClientCity, ClientIPClass
            HAVING MAX(CAST(is_threat_intel_match AS INT)) = 1
                OR (SUM(CASE WHEN EdgeResponseStatus = 401 AND ClientRequestURI LIKE '/api/auth/%' THEN 1 ELSE 0 END) >= 20
                    AND SUM(CASE WHEN EdgeResponseStatus = 200 THEN 1 ELSE 0 END) >= 1)
                OR (SUM(CASE WHEN EdgeResponseStatus = 401 THEN 1 ELSE 0 END) >= 30
                    AND SUM(CASE WHEN EdgeResponseStatus = 200 THEN 1 ELSE 0 END) >= 1)
                OR COUNT(DISTINCT user_id) >= 3
        ) TO '{gold_suspicious}' (FORMAT PARQUET, COMPRESSION ZSTD);
        """
    )

    silver_count = con.execute("SELECT COUNT(*) FROM silver_enriched;").fetchone()[0]
    return {"silver_rows": int(silver_count)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Silver and Gold Parquet tables in MinIO via DuckDB.")
    default_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y%m%d")
    parser.add_argument("--date", default=default_date, help="UTC date in YYYYMMDD format (default: yesterday)")
    args = parser.parse_args()

    result = build(args.date)
    print(f"Silver & Gold built ({args.date}): {result}")


if __name__ == "__main__":
    main()
