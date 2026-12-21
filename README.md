# 🛡️ Cloudflare SecOps Lakehouse

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Airflow 3.3](https://img.shields.io/badge/Airflow-3.3-017CEE.svg)](https://airflow.apache.org/)
[![Cloudflare FinOps](https://img.shields.io/badge/Cloudflare%20Cost-US%24%200.00%2Fmo-brightgreen.svg)](#finops--benchmarks-reais)

> **Observabilidade e Segurança Custo Zero para SaaS na Era da IA.**  
> Um Lakehouse Medallion + Detection Engineering + Threat Intelligence + SOAR assistido por IA processando milhões de requisições/mês com **US$ 0,00/mês** na Cloudflare.

---

## Por que este projeto existe?

Hoje é possível lançar um SaaS funcional com IA em um fim de semana — mas a maioria das arquiteturas nasce **cega após 3 dias** e confia apenas no WAF. O perigo real (**Account Takeover**, credenciais vazadas, sessões sequestradas e extração autenticada) **passa pelo WAF com `200 OK`**.

Este repositório entrega uma arquitetura completa, aberta e validada em produção que resolve isso sem exigir SIEMs caros (Datadog/Splunk/Elastic):

- **Retenção e volume sem limite de 2.000 linhas:** Cloudflare Logpush (`http_requests`, 36 campos, filtro `ClientRequestSource == "eyeball"`) → **Cloudflare R2** (retenção automática de 30 dias, egress US$ 0,00).
- **Correlação Borda ↔ Backend sem expor cookies/JWT:** `JOIN` exato pelo **`RayID`** entre logs HTTP da Cloudflare e logs estruturados do backend no **Grafana Loki** (`userId`, `accountId`).
- **Threat Intelligence local em $O(\log M)$:** ingestão diária gratuita de **22.000+ CIDRs** (FireHOL + Abuse.ch) com busca binária (`bisect`) + cache de 30 dias da Cloudflare Intel API.
- **Detecção em <= 15 minutos + Data Quality:** baseline comportamental de 30 dias por `userId`, regras calibradas contra falsos positivos reais (ex.: `security.txt`, IPv6 interior↔capital) e checagens automáticas de integridade.
- **SOC Copilot Multi-LLM + MITRE ATT&CK:** agente investigativo somente leitura sobre o DuckDB com suporte nativo a **DeepSeek**, **OpenAI**, **OpenRouter**, **Google Gemini** e **Anthropic Claude** (zero SDKs proprietários), mapeamento MITRE ATT&CK (`T1071.001`, `T1078`, `T1110.004`) e defesa testada contra **Prompt Injection via logs HTTP**.
- **Proteção Ativa + AI-SOAR (*Human-in-the-Loop*):** **CrowdSec** lendo logs do Nginx Proxy Manager + workflow **n8n** com triagem opcional via LLM, alertas no Telegram e resposta segura via **Cloudflare IP Access Rules (`managed_challenge`)**.

---

## Arquitetura Completa

```mermaid
flowchart LR
    CF["Cloudflare Edge\n(Logpush 36 campos, eyeball)"] -->|"Lotes <= 5 min (.log.gz)"| R2["Cloudflare R2\n(Retenção 30d, Egress US$ 0)"]
    APP["Backend API\n(RayID + userId)"] -->|"Promtail"| LOKI["Grafana Loki"]
    NPM["Nginx Proxy Manager\n(Access/Error Logs)"] -->|":ro"| CS["CrowdSec\n(Observação / Detecção)"]
    FEEDS["Threat Intel\n(FireHOL + Abuse.ch)"] -->|"Daily Parquet"| TI["MinIO: threat-intel\n(Índice CIDR bisect)"]
    R2 -->|"Airflow 3.3\n(Sync 16 threads)"| BR["MinIO: Bronze"]
    LOKI -->|"Extract RayID/userId"| BR
    BR -->|"Silver/Gold + DQ Checks"| SG["MinIO: Silver & Gold\n(Parquet ZSTD)"]
    TI --> SG
    SG -->|"Detector 15 min\n+ Baseline 30d"| SOAR["n8n AI-SOAR\n(LLM Triage + Telegram)"]
    CS -->|"HTTP Plugin"| SOAR
    SOAR -->|"Human-in-the-Loop\nmanaged_challenge"| CF_AR["Cloudflare IP Access Rules"]
    SG -->|"DuckDB"| DASH["Streamlit Dashboard\n(SecOps + FinOps)"]
```

---

## ⚡ Teste Local em 2 Minutos (Sem Cloudflare, Sem VPS!)

Você pode rodar o pipeline completo localmente com dados sintéticos realistas (incluindo ataques plantados e falsos positivos reais):

```bash
# 1. Instalar dependências (inclui Dashboard e testes)
python -m venv .venv
.venv\Scripts\activate      # Windows (ou: source .venv/bin/activate no Linux/Mac)
pip install -e ".[dev,dashboard]"

# 2. Executar o pipeline Demo end-to-end (< 3 segundos)
python scripts/run_demo.py

# 3. Abrir o Dashboard interativo (SecOps + FinOps)
streamlit run app/dashboard.py

# 4. Rodar a suíte de testes unitários
pytest -v
```

**O que o modo Demo demonstra automaticamente:**
- Gera logs `.log.gz` no formato exato do Cloudflare Logpush + logs NestJS + Threat Intel em `./demo_data/`;
- Executa **Data Quality Checks** (schema, preenchimento de `RayID`, pureza do filtro `eyeball`, frescor dos feeds);
- **Detecta os ataques plantados:** `THREAT_INTEL_ALLOWED_200`, `IMPOSSIBLE_TRAVEL_REGION` (`BR-SP → US-NY`), `AUTH_BRUTEFORCE_SUCCESS` (`24× 401 → 200`), `NEW_ASN_FOR_USER`, `NEW_DEVICE_FOR_USER`, `CONCURRENT_SESSION_USER`, `AUTH_STUFFING_DISTRIBUTED` e `AUTH_EXFIL_VOLUME`;
- **Ignora corretamente os falsos positivos calibrados:** scanner benigno lendo `/.well-known/security.txt`, troca de cidade/IP no mesmo estado e dispositivo (`RJ`), IP da allowlist de infra, NAT de escritório com muitos usuários e logins misturados, e tráfego já bloqueado pelo WAF (`403`).

---

## FinOps & Benchmarks Reais

Valores validados em produção (plano Free da Cloudflare, ~5,5M requisições `eyeball`/mês):

| Camada / Métrica | Consumo Medido / Projetado | Franquia Gratuita / Mês | Custo |
| :--- | :---: | :---: | :---: |
| **Cloudflare Logpush → R2** *(36 campos, `eyeball`)* | ~5,5 – 6,5 GB *(bruto)* | 25 GB | **US$ 0,00** |
| **Cloudflare R2 Storage** *(`.log.gz`, retenção 30d)* | ~0,7 – 1,0 GB | 10 GB-mês | **US$ 0,00** |
| **R2 Operações Classe A / B + Egress** | ~80k A / ~80k B / ~1 GB | 1M A / 10M B / Egress ilimitado | **US$ 0,00** |
| **Cloudflare Intel API** *(cache 30d sob demanda)* | < 15 reqs/mês | 100 reqs/mês | **US$ 0,00** |
| **Streaming Silver/Gold** *(37k eventos, ParquetWriter)* | ~44s no Airflow 3.3 | Self-hosted | **US$ 0,00** |
| **Dual-Stack CIDR Lookup** *(22.500 CIDRs × 5.000 IPs)* | **18,1 ms** *(vs. 6.215 ms linear — **343,9× mais rápido**)* | `python scripts/benchmark_cidr.py` | **US$ 0,00** |

---

## Segurança & Hardening do Próprio Pipeline

- **Zero SQL Injection:** DuckDB configurado com `CREATE SECRET` + validação estrita `^\d{8}$` para partições de data.
- **Anti-Replay no SOAR:** detector e dashboard assinam o corpo bruto com **HMAC-SHA256 + timestamp** (`X-SecOps-Timestamp` + `X-SecOps-Signature`, janela de 5 min). O n8n verifica a assinatura antes de responder HTTP 200. O plugin HTTP do CrowdSec não calcula HMAC por requisição; ele usa um endpoint separado autenticado por bearer token (`CROWDSEC_WEBHOOK_TOKEN`).
- **Guard-Rail Anti-Auto-DoS:** o workflow `secops_ai_soar_workflow.json` só encaminha `managed_challenge` depois de guard-rail (RFC1918, CGNAT/Tailscale, loopback, IPv6 local, `SECOPS_PROTECTED_IPS`) **e** aprovação humana. O nó Cloudflare permanece `disabled: true` até o rollout.
- **Anti-OOM em Dias de Pico:** `build_silver_and_gold` processa arquivos em chunks de 250 `.log.gz` gravando direto em disco via `pyarrow.ParquetWriter` (memória constante).
- **Dual-Stack IPv4 + IPv6:** `CIDRIndex` indexa redes IPv4 (32-bit) e IPv6 (128-bit) em $O(\log M)$ com `bisect`.

---

## Documentação & Architecture Decision Records (ADRs)

- [Arquitetura detalhada](docs/architecture.md) · [Dicionário de dados](docs/data-dictionary.md) · [Roadmap](docs/roadmap.md) · [Deploy Produção do Dashboard (Docker + Tailscale + Cloudflare Access)](infra/dashboard/README.md)
- [ADR-0001: Cloudflare Logpush + R2 vs. Observability API](docs/adr/0001-logpush-r2-over-observability-api.md)
- [ADR-0002: Filtro `eyeball` e seleção de 36 campos de segurança](docs/adr/0002-eyeball-filter-and-36-security-fields.md)
- [ADR-0003: Lakehouse Medallion com MinIO + DuckDB](docs/adr/0003-medallion-lakehouse-minio-duckdb.md)
- [ADR-0004: Correlação cross-source por `RayID` (Cloudflare + Loki) e Threat Intel local](docs/adr/0004-cross-source-rayid-join-loki-threat-intel.md)
- [ADR-0005: Detecção em baixa latência (15 min), baseline por `userId` e cache de Threat Intel](docs/adr/0005-near-realtime-detection-baseline-and-intel-cache.md)
- [ADR-0006: Proteção ativa com CrowdSec + Cloudflare Bouncer (`managed_challenge`) e SOAR unificado no n8n](docs/adr/0006-crowdsec-cloudflare-bouncer-and-n8n-soar.md)
- [ADR-0007: Busca binária CIDR (`bisect`), Data Quality Checks e Triagem Assistida por IA](docs/adr/0007-bisect-cidr-data-quality-and-ai-triage.md)
- [ADR-0008: SOC Copilot Multi-LLM (DeepSeek, OpenAI, OpenRouter, Gemini, Claude), MITRE ATT&CK e Defesa contra Prompt Injection](docs/adr/0008-multi-llm-soc-copilot-mitre-and-prompt-injection-defense.md)

---

## Limitações Honestas (O que este projeto NÃO resolve)

- **Não é um IPS síncrono em milissegundos:** o detector da Fase 2 atua em janelas de 15 minutos; bloqueio instantâneo de L7/DDoS continua sendo papel do WAF + Rate Limiting + CrowdSec.
- **Não substitui AppSec:** não inspeciona `POST body` nem corrige falhas lógicas de autorização (ex.: IDOR) no backend.
- **Não substitui SIEM/SOC 24×7 Enterprise:** ideal para **100k a ~25M reqs/mês** (Micro-SaaS, PMEs e startups); operações com compliance regulatório pesado (PCI-DSS / SOC 2 Type II / bilhões de eventos/dia) demandam arquitetura dedicada.
- **Dependência do Loki para identidade:** se o Loki cair ou truncar, o Silver diário ainda é gravado, o Data Quality falha e o detector marca heartbeat degradado. Regras por `user_id` não disparam sem JOIN.
- **CrowdSec → n8n:** o plugin HTTP envia headers estáticos; não há HMAC por evento nesse caminho.
- **Fase 3:** templates CrowdSec/n8n existem no repositório; o roadmap ainda trata a implantação em produção como pendente.

---

## Estrutura do Projeto

```text
├── .github/workflows/ci.yml           # CI: ruff + pytest + validação JSON + demo smoke test
├── app/dashboard.py                   # Dashboard interativo Streamlit + DuckDB (SecOps + FinOps)
├── dags/                              # DAGs prontas para Apache Airflow 3.3+
│   ├── cloudflare_secops_phase1.py    # Fase 1: Threat Intel + R2 + Loki -> Bronze/Silver/Gold
│   ├── cloudflare_secops_phase2_baseline.py # Fase 2A: Baseline comportamental 30d por user_id
│   └── cloudflare_secops_phase2_detector.py # Fase 2B: Detector incremental 15m + Telegram/SOAR
├── docs/                              # Arquitetura, dicionário de dados, roadmap e 8 ADRs
├── infra/phase3/
│   ├── crowdsec/                      # Docker Compose, acquis, whitelists, HTTP plugin n8n
│   └── n8n/                           # Workflow SOAR unificado (HMAC, LLM opcional, HITL)
├── scripts/run_demo.py                # Gerador sintético + execução local em < 3s
├── src/secops_lakehouse/
│   ├── copilot/                       # SOC Copilot read-only (prompt único + DuckDB)
│   ├── detection/                     # CIDRIndex dual-stack, regras, HMAC, detector 15 min
│   ├── pipelines/                     # Pipelines compartilhados pelas DAGs e pelo CLI
│   ├── quality/                       # Data Quality Checks automatizados
│   ├── storage/                       # Leitor S3/MinIO do dashboard
│   └── queries/                       # Queries SQL DuckDB prontas
└── tests/                             # Testes unitários e regressões da auditoria
```
