# ADR-0003: Arquitetura Lakehouse Medallion com MinIO + DuckDB na `vps-dev`

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

A `vps-dev` já executa `minio`, `container_loki`, `postgres_container` e `redis_container`. Para o estudo de Engenharia de Dados + SecOps, precisamos de uma arquitetura leve, sem necessidade de subir clusters pesados (como Spark/OpenSearch/OpenCTI) logo na Fase 1, e que suporte consultas analíticas rápidas sobre milhões de eventos mensais.

## Decisão

Adotar uma arquitetura **Medallion (Bronze / Silver / Gold)** armazenada no **MinIO** (S3-compatible) da `vps-dev`, usando **DuckDB** como motor de processamento analítico embarcado em Python:
- **Bronze (`secops-bronze`):** cópia fiel dos arquivos `.log.gz` do R2 + extrações brutas do Loki (`nest-api-crm`), particionados por `YYYYMMDD`.
- **Threat Intel (`secops-threat-intel`):** feeds gratuitos (FireHOL, Abuse.ch) normalizados em Parquet.
- **Silver (`secops-silver`):** logs HTTP enriquecidos com identidade (`user_id`, `account_id`) e flags de Threat Intel em formato **Parquet** compactado (ZSTD).
- **Gold (`secops-gold`):** tabelas agregadas diárias para dashboards, baselines comportamentais e detecção de anomalias.

## Consequências

- **Positivas:** consumo mínimo de RAM/CPU na `vps-dev`, leitura direta de `.log.gz` e S3/MinIO pelo DuckDB, arquivos Parquet ~10× mais rápidos de consultar que milhares de `.log.gz` pequenos, e base pronta para orquestração via Airflow.
- **Negativas / Trade-offs:** processamento em batch (diário na Fase 1), que será complementado por um worker incremental de 5–15 min na Fase 2 para alertas quase em tempo real.
