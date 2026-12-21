# Roadmap de Implementação

## Fase 1 — Base de Dados & Threat Intel (Concluída & Em Calibragem)
**Foco:** Visibilidade completa com risco zero em produção (100% leitura na `vps-oci-dev`).

- [x] Ativar R2 (`cloudflare-http-logs`, Standard, retenção automática de 30 dias).
- [x] Ativar Logpush `account-scoped` (job da conta, 36 campos, filtro `ClientRequestSource == "eyeball"`, `filter_attack_traffic: true`).
- [x] Criar estrutura do repositório, documentação e ADRs (`0001` a `0004`).
- [x] Implementar scripts da Fase 1 (`ingest_threat_intel`, `sync_r2_to_minio`, `extract_loki_crm`, `build_silver_gold`) + DAG Airflow 3.3.1 (`dags/cloudflare_secops_phase1.py`).
- [x] Gerar token R2 *Object Read Only*, liberar acesso Tailscale `tag:oci-dev -> tag:dev:3100` (Loki) e validar execução ponta a ponta na `vps-oci-dev` (37.446 linhas Silver, 13.977 matches com `userId`, 22.388 CIDRs FireHOL).
- [x] Calibrar camada Gold com achados reais do Dia 1: ignorar `/.well-known/security.txt` em alertas, exigir `401 -> 200` (`status_401_auth >= 20` e `status_200_auth >= 1`, ou `status_401 >= 30` com algum `200`) e adicionar `distinct_regions` (`ClientRegionCode`) em `user_ip_daily`.
- [ ] Acompanhar execução de dia útil cheio (segunda-feira) e consolidar baselines de 7–30 dias (ASNs, estados e perfis por `userId`).

## Fase 2 — Detecção quase em tempo real (15 minutos)
**Foco:** Reduzir a latência de detecção de 24h para <= 15 minutos mantendo custo US$ 0,00.

- [x] Documentar arquitetura e decisões no [ADR-0005](adr/0005-near-realtime-detection-baseline-and-intel-cache.md).
- [x] Implementar módulo testável de regras de alta confiança (`src/secops_lakehouse/detection/rules.py`) + testes unitários (`tests/test_phase2_rules.py`).
- [x] Implementar DAG `cloudflare_secops_phase2_baseline` (`dags/cloudflare_secops_phase2_baseline.py`) para baseline de 30 dias por `userId` (`secops-gold/user_baseline/latest.parquet`).
- [x] Implementar DAG `cloudflare_secops_phase2_detector` (`dags/cloudflare_secops_phase2_detector.py`, `*/15 * * * *`) com checkpoint no MinIO, JOIN com Loki, cache de 30 dias da Cloudflare Intel API e alertas deduplicados no Telegram.
- [x] Configurar Airflow Variables (`secops_telegram_bot_token`, `secops_telegram_chat_id`, `cf_intel_api_token`) e validar execução das duas DAGs da Fase 2 na `vps-oci-dev`.

## Fase 3 — Proteção Ativa & Automação (SOAR / TIP)
**Foco:** Resposta automatizada segura (`managed_challenge` / simulação primeiro) sem falsos positivos.

- [x] Documentar arquitetura e decisões no [ADR-0006](adr/0006-crowdsec-cloudflare-bouncer-and-n8n-soar.md).
- [x] Criar templates IaC do **CrowdSec + Cloudflare Bouncer** (`infra/phase3/crowdsec/`) com whitelist completa (`whitelists.yaml`), logs `npm` somente leitura (`docker_npm_data:ro`) e modo `managed_challenge`.
- [x] Criar workflow importável de **SOAR unificado no `n8n`** (`infra/phase3/n8n/secops_ai_soar_workflow.json`) com HMAC, LLM opcional, HITL e nó Cloudflare IP Access Rule (`managed_challenge`, `disabled: true` por padrão).
- [ ] Subir container `crowdsec` na `vps-prd` em modo simulação (1 semana de observação antes de ativar bouncer).
- [ ] Importar `secops_ai_soar_workflow.json` no `n8n` e configurar `secops_soar_webhook_url` / `secops_soar_webhook_secret` no Airflow.
- [ ] Laboratório avançado de TIP (**MISP** ou **OpenCTI** em ambiente dedicado) para ingestão/publicação STIX/TAXII.
