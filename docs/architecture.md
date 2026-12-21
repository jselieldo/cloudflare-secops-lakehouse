# Arquitetura do Cloudflare SecOps Lakehouse

## 1. Contexto de Infraestrutura

O ambiente envolve três camadas já existentes:

1. **Borda (Cloudflare — Plano Free):**
   - Zonas monitoradas: múltiplos domínios da conta (ex.: `app.example.com`, `api.example.com`, `ops.example.com`).
   - **Logpush Job** (`account-http-logs-r2`, escopo da conta):
     - Identificador do job: placeholder `<LOGPUSH_JOB_ID>` (não versionar o ID real).
     - Dataset: `http_requests` (`ndjson`, timestamps `rfc3339`, compactado `.log.gz`).
     - Filtros: `ClientRequestSource == "eyeball"` e `filter_attack_traffic: true` (proteção de franquia; o conjunto omitido não é medido neste repositório).
     - Agrupamento: `max_upload_interval_seconds: 300`, `max_upload_bytes: 50MB`, `max_upload_records: 100000`.
     - Destino: **Cloudflare R2** (`cloudflare-http-logs/{DATE}`), classe `Standard`, com regra de ciclo de vida (`expire-http-logs-30d`) apagando objetos após 30 dias.
2. **Produção (`vps-prd`):**
   - `cloudflared` → `npm` (Nginx Proxy Manager) → `next-front-crm-prd` / `nest-api-crm`.
   - `container_promtail` envia logs estruturados do `nest-api-crm` (contendo `RayID` em `cfRay`/`correlationId`/`requestId` ou prefixo `cf:`, além de `userId`, `accountId`, `route`, `statusCode`, `responseTimeMs`) para o Loki na `vps-dev`.
3. **Observabilidade & Dados (`vps-dev`):** Loki e MinIO são descritos neste host. As DAGs Airflow foram validadas em `vps-oci-dev`, com acesso Tailscale ao Loki. Os dois nomes aparecem na documentação operacional; este arquivo não unifica os hosts.
   - `container_loki`, `minio`, `postgres_container`, `redis_container`, `prometheus`, `alertmanager` e `cloudflare-exporter`.

## 2. Fluxo de Dados (Arquitetura Medallion)

```mermaid
flowchart TD
    subgraph Cloudflare["Cloudflare (Custo US$ 0,00/mês)"]
        LP["Logpush Job\n(36 campos, eyeball)"] --> R2["R2: cloudflare-http-logs\n(Retenção 30d)"]
    end

    subgraph ExternalFeeds["Feeds Abertos de Threat Intel"]
        FH["FireHOL (level1/level2)"]
        AB["Abuse.ch Feodo Tracker"]
    end

    subgraph VPS_DEV["vps-dev (Lakehouse SecOps)"]
        LOKI["Grafana Loki\n(nest-api-crm logs)"]
        B["MinIO: secops-bronze\n(cloudflare_http/*.log.gz + loki_crm/*.parquet)"]
        TI["MinIO: secops-threat-intel\n(iocs_ip.parquet + iocs_cidr.parquet)"]
        S["MinIO: secops-silver\n(http_enriched/dt=YYYYMMDD/*.parquet)"]
        G["MinIO: secops-gold\n(user_ip_daily, suspicious_allowed_ips, user_baseline, alerts, quality_reports)"]
        DUCK["DuckDB Engine\n(JOIN RayID + CIDR + Analytics)"]
    end

    R2 -->|"sync_r2_to_minio.py"| B
    LOKI -->|"extract_loki_crm.py"| B
    FH -->|"ingest_threat_intel.py"| TI
    AB -->|"ingest_threat_intel.py"| TI
    B --> DUCK
    TI --> DUCK
    DUCK --> S
    S --> DUCK
    DUCK --> G
```

## 3. Modelo de Custos Validado (Cloudflare)

Baseado na medição real das primeiras 15 horas de coleta + histórico de 30 dias da conta:

| Recurso Cloudflare | Uso mensal estimado | Franquia gratuita / mês | Custo |
| :--- | :---: | :---: | :---: |
| Logpush → R2 (não compactado, só `eyeball`) | ~5,5 – 6,5 GB | 25 GB | US$ 0,00 |
| R2 Storage Standard (`.log.gz`, retenção 30d) | ~0,7 – 1,0 GB | 10 GB-mês | US$ 0,00 |
| R2 Operações Classe A (`PutObject` + `ListObjects`) | ~80k – 95k | 1.000.000 | US$ 0,00 |
| R2 Operações Classe B (`GetObject` via sync) | ~80k | 10.000.000 | US$ 0,00 |
| R2 Egress (transferência para `vps-dev`/MinIO) | ~1 GB | Ilimitado | US$ 0,00 |

## 4. Princípios de Segurança do Próprio Pipeline

- **Menor privilégio:** o token usado pelo Logpush tem escopo exclusivo de escrita no bucket `cloudflare-http-logs`; o token usado pelo `sync_r2_to_minio.py` deve ser **Object Read Only** no mesmo bucket.
- **Zero segredos no repositório:** todas as credenciais são carregadas exclusivamente via variáveis de ambiente (`.env` ignorado no `.gitignore`).
- **Foco em tráfego permitido (`SecurityAction == ""`):** ataques já bloqueados pelo WAF são contabilizados apenas como métrica, enquanto o esforço analítico foca em tráfego que **passou** pela borda.
