# Dicionário de Dados

## 1. Camada Bronze — Cloudflare Logpush (`http_requests`, 36 campos)

Formato: NDJSON compactado em Gzip (`.log.gz`), particionado por data UTC (`YYYYMMDD/`).

| Categoria | Campos | Uso analítico / segurança |
| :--- | :--- | :--- |
| **Identificação & Tempo** | `EdgeStartTimestamp`, `RayID`, `ZoneName`, `ClientRequestSource` | Chave temporal, chave de JOIN (`RayID`) com `nest-api-crm` no Loki, filtro de domínio |
| **Cliente / Rede / Geo** | `ClientIP`, `ClientIPClass`, `ClientCountry`, `ClientRegionCode`, `ClientCity`, `ClientASN`, `ClientSrcPort`, `ClientDeviceType` | Baseline de IPs/ASNs, detecção de *impossible travel*, cruzamento com Threat Intel e detecção de VPN/Datacenter |
| **Requisição & TLS** | `ClientRequestMethod`, `ClientRequestHost`, `ClientRequestURI`, `ClientRequestProtocol`, `ClientRequestReferer`, `ClientRequestUserAgent`, `ClientSSLProtocol`, `ClientSSLCipher` | Detecção de SQLi/XSS/enumeração via query string (`ClientRequestURI`), spoofing de cliente, assinaturas TLS incomuns |
| **Edge / Origin / Cache** | `EdgeResponseStatus`, `EdgeResponseBytes`, `EdgeResponseContentType`, `EdgeTimeToFirstByteMs`, `EdgePathingStatus`, `EdgePathingOp`, `EdgePathingSrc`, `OriginResponseStatus`, `OriginResponseDurationMs`, `CacheCacheStatus` | Disponibilidade (SLA), detecção de erros `401`/`403`/`429`/`5xx`, latência de origem e exfiltração de volume (`EdgeResponseBytes`) |
| **Segurança & Bots** | `SecurityAction`, `SecurityActions`, `SecuritySources`, `SecurityRuleID`, `SecurityRuleDescription`, `VerifiedBotCategory` | Separar tráfego bloqueado pelo WAF do tráfego que passou pela borda |

---

## 2. Camada Bronze — Loki (`nest-api-crm`)

Extraído do Loki (`{job="nestjs-app",service="crm-backend"}`, configurável via `LOKI_CRM_QUERY`) em Parquet particionado por data (`dt=YYYYMMDD`):

| Coluna | Origem no log NestJS | Descrição |
| :--- | :--- | :--- |
| `ts_utc` | Timestamp do stream Loki | Horário UTC do evento |
| `ray_id` | `cfRay` / `correlationId` / `requestId`, ou regex `cf:` na linha; sufixo `-COLO` removido | Normalizado para casar com `RayID` do Logpush (hex minúsculo) |
| `user_id` | JSON `userId` | Identificador do usuário autenticado |
| `account_id` | JSON `accountId` | Tenant / conta do CRM |
| `route` | JSON `route` | Rota NestJS atendida |
| `method` | JSON `method` | Método HTTP |
| `status_code` | JSON `statusCode` | Status HTTP devolvido pelo NestJS |
| `response_time_ms` | JSON `responseTimeMs` | Latência interna da API |

---

## 3. Camada Threat Intel (`secops-threat-intel`)

Feeds abertos consolidados em Parquet:
- `latest/iocs_ip.parquet` e `dt=YYYYMMDD/iocs_ip.parquet`: `ip`, `ip_version`, `ip_int` (IPv4), `source` (`feodo_tracker`), `category`, `ingested_at_utc`. Cada objeto tem sidecar `.sha256`.
- `latest/iocs_cidr.parquet` e `dt=YYYYMMDD/iocs_cidr.parquet`: `cidr`, `ip_version`, `ip_start_int`/`ip_end_int` (preenchidos só em IPv4), `source` (`firehol_level1`, `firehol_level2`), `ingested_at_utc`. Lookup de produção usa `CIDRIndex` sobre `cidr`, inclusive IPv6.

---

## 4. Camada Silver (`secops-silver/http_enriched/dt=YYYYMMDD/`)

Tabela unificada em Parquet resultante de:
1. Leitura dos `.log.gz` do dia (`cloudflare-http-logs`).
2. `LEFT JOIN` com `loki_crm` via `RayID == ray_id` (trazendo `user_id` e `account_id`).
3. `LEFT JOIN` com `iocs_ip` e `iocs_cidr` (adicionando `is_threat_intel_match` e `threat_sources`).

## 5. Camada Gold (`secops-gold/`)

Visões agregadas diárias em Parquet:
- `user_ip_daily`: por `user_id`, lista de `ClientIP`, `ClientASN`, `ClientCity`, `ClientDeviceType`, total de requests e contagem de IPs/cidades distintos (base para detectar compartilhamento/sequestro de conta).
- `suspicious_allowed_ips`: IPs que **não** foram bloqueados (`SecurityAction == ""`), mas deram match em Threat Intel, ou apresentaram sequência `401 → 200`, ou volume anômalo em endpoints `/api/`.
- `user_baseline/latest.parquet`: baseline de 30 dias por `user_id`.
- `alerts/dt=YYYYMMDD/`: alertas persistidos pelo detector de 15 min.
- `quality_reports/dt=YYYYMMDD.json`: relatório de Data Quality da Fase 1.
- Saúde da API (volume, 4xx/5xx, p50/p95) é calculada no dashboard sobre Silver; não há tabela Gold `api_health_hourly`.
