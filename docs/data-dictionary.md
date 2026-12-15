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

Extraído do Loki (`{job="nestjs",service="crm-backend"}`) em Parquet particionado por data (`dt=YYYYMMDD`):

| Coluna | Origem no log NestJS | Descrição |
| :--- | :--- | :--- |
| `ts_utc` | Timestamp do stream Loki | Horário UTC do evento |
| `ray_id` | Campo `cf` (sem o sufixo `-GRU`) | Normalizado para casar com `RayID` do Logpush (16 chars hex) |
| `user_id` | JSON `userId` | Identificador do usuário autenticado |
| `account_id` | JSON `accountId` | Tenant / conta do CRM |
| `route` | JSON `route` | Rota NestJS atendida |
| `method` | JSON `method` | Método HTTP |
| `status_code` | JSON `statusCode` | Status HTTP devolvido pelo NestJS |
| `response_time_ms` | JSON `responseTimeMs` | Latência interna da API |

---

## 3. Camada Threat Intel (`secops-threat-intel`)

Feeds abertos consolidados em Parquet:
- `iocs_ip.parquet`: `ip`, `source` (`feodo_tracker`, `threatfox`), `category`, `first_seen`, `ingested_at_utc`.
- `iocs_cidr.parquet`: `cidr`, `ip_start_int`, `ip_end_int`, `source` (`firehol_level1`, `firehol_level2`), `ingested_at_utc`.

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
- `api_health_hourly`: volume, taxa de erro (`4xx`/`5xx`) e latência p50/p95 por host e rota.
