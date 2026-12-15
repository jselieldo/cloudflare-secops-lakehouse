-- Queries exploratórias DuckDB para análise de segurança na camada Silver/Gold
-- Foco: tráfego NÃO bloqueado pelo WAF (SecurityAction vazio)

-- 1. Contas de usuário acessadas por múltiplos estados/países ou múltiplos IPs no mesmo dia
SELECT
    dt,
    user_id,
    account_id,
    distinct_regions,
    distinct_ips,
    distinct_cities,
    distinct_asns,
    total_requests,
    regions,
    cities,
    ips
FROM read_parquet('s3://secops-gold/user_ip_daily/dt=*/data.parquet')
WHERE distinct_regions >= 2 OR distinct_ips >= 2
ORDER BY distinct_regions DESC, distinct_ips DESC
LIMIT 50;

-- 2. IPs que passaram pelo WAF (200 OK) mas constam em feeds de Threat Intel
SELECT
    dt,
    ClientIP,
    ClientASN,
    ClientCountry,
    ClientCity,
    threat_sources,
    status_200,
    status_401,
    distinct_users
FROM read_parquet('s3://secops-gold/suspicious_allowed_ips/dt=*/data.parquet')
WHERE threat_sources <> '' AND status_200 > 0
ORDER BY status_200 DESC
LIMIT 50;

-- 3. Possível brute force / credential stuffing bem-sucedido (muitos 401 + 200)
SELECT
    dt,
    ClientIP,
    ClientASN,
    ClientCity,
    status_401,
    status_200,
    distinct_users
FROM read_parquet('s3://secops-gold/suspicious_allowed_ips/dt=*/data.parquet')
WHERE status_401 >= 5 AND status_200 >= 1
ORDER BY status_401 DESC
LIMIT 50;

-- 4. Possível extração em massa (scraping autenticado) em endpoints /api/sales ou /api/leads
SELECT
    ClientIP,
    ClientASN,
    user_id,
    COUNT(*) AS reqs,
    SUM(EdgeResponseBytes) / (1024.0 * 1024.0) AS total_mb
FROM read_parquet('s3://secops-silver/http_enriched/dt=*/data.parquet')
WHERE (SecurityAction IS NULL OR SecurityAction = '')
  AND EdgeResponseStatus = 200
  AND (ClientRequestURI LIKE '/api/sales%' OR ClientRequestURI LIKE '/api/leads%')
GROUP BY ClientIP, ClientASN, user_id
ORDER BY total_mb DESC
LIMIT 30;
