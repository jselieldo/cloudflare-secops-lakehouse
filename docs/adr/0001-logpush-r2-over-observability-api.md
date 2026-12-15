# ADR-0001: Uso de Cloudflare Logpush + R2 em vez da API de Observability

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

O objetivo inicial era extrair grandes volumes de logs da Cloudflare em formato JSON (ex.: 1 mês inteiro) para estudo de Engenharia de Dados e Segurança. Na interface web do Workers Observability, a exportação é limitada a 2.000 linhas por vez.

Durante a avaliação empírica via Cloudflare MCP:
1. O **Workers Observability** possui retenção máxima de **3 dias no plano Free** (7 dias no Paid) — impossibilitando extração retroativa de 1 mês — e cobre apenas logs de Workers (não tráfego HTTP das zonas).
2. A conta possui 3 zonas no plano Free com ~5,5M requisições reais (`eyeball`)/mês e 0 invocações de Workers.
3. Desde set/2026, o **Logpush** para `http_requests` está disponível no plano Free com **25 GB/mês inclusos** para destinos internos (R2/Pipelines), e o **R2** oferece **10 GB/mês grátis + 1M escritas + 10M leituras + egress gratuito**.

## Decisão

Adotar **Cloudflare Logpush (`account-scoped`, dataset `http_requests`) → Cloudflare R2 (`cloudflare-http-logs`)** com:
- Classe de armazenamento `Standard` (elegível ao Free Tier);
- Regra de ciclo de vida (`expire-http-logs-30d`) apagando objetos automaticamente após 30 dias;
- Agrupamento máximo de lotes (`max_upload_interval_seconds: 300`, `max_upload_bytes: 50MB`, `max_upload_records: 100000`).

## Consequências

- **Positivas:** custo projetado e validado em **US$ 0,00/mês**, entregas automáticas em `.log.gz` (NDJSON) a cada 1–5 minutos, retenção deslizante garantida de 30 dias e download ilimitado (egress grátis) para o MinIO/Airflow.
- **Negativas / Trade-offs:** exige manter um token R2 dedicado para entrega (escopo mínimo restrito ao bucket) e exige que o histórico maior que 30 dias seja copiado para o MinIO local.
