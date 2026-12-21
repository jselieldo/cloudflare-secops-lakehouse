# ADR-0008: SOC Copilot Multi-LLM (DeepSeek, OpenAI, Gemini, Claude), MITRE ATT&CK e Defesa contra Prompt Injection

- **Status:** Aceito
- **Data:** 2026-12-14

## Contexto

Alertas técnicos isolados exigem tempo de correlação manual pelo analista/desenvolvedor (consultar histórico do IP, rotas acessadas, baseline do usuário e Threat Intel). Queremos evoluir o projeto com um **SOC Copilot assistido por IA** que:
1. Seja **agnóstico de fornecedor (Multi-LLM)**: suporte nativo a **DeepSeek**, **OpenAI**, **Google Gemini** e **Anthropic Claude** sem acoplar SDKs pesados;
2. Fale a linguagem padrão da indústria (**MITRE ATT&CK**);
3. Seja **seguro por design** contra **Prompt Injection via logs HTTP** (ex.: payload malicioso embutido em `User-Agent` ou `ClientRequestURI`) e contra execução de SQL destrutivo.

## Decisão

1. **Mapeamento MITRE ATT&CK nas regras de detecção (`src/secops_lakehouse/detection/rules.py`):**
   - Cada alerta emite `mitre_tactic` e `mitre_technique`. Regras atuais usam `T1071.001` (C2), `T1190` (Initial Access em FireHOL não-C2), `T1078` (contas válidas) e `T1110.004` (credential stuffing).
2. **Cliente Multi-LLM leve em Python puro (`src/secops_lakehouse/copilot/llm_client.py`):**
   - Usa apenas `requests` (zero dependência de SDKs proprietários):
     - `openai` → `/v1/chat/completions` (`gpt-4o-mini`)
     - `deepseek` → `https://api.deepseek.com/v1/chat/completions` (`deepseek-chat`)
     - `gemini` → `https://generativelanguage.googleapis.com/v1beta/openai/chat/completions` (`gemini-2.5-flash`)
     - `claude` → `https://api.anthropic.com/v1/messages` (`claude-3-5-haiku-latest`, header `x-api-key` + `anthropic-version`)
   - Inclui modo `offline` (heurístico determinístico) para demonstração sem API key.
3. **SOC Copilot Read-Only com Defesa contra Prompt Injection (`src/secops_lakehouse/copilot/agent.py`):**
   - **Zero ações destrutivas autônomas:** o Copilot é investigativo. Python coleta evidência com `investigate_ip` / `investigate_user` e envia um prompt único ao LLM. Não há tool-calling. `run_readonly_sql` existe como guard de SELECT, sem funções de arquivo/rede, e não é exposto como ferramenta do modelo.
   - **SQL Guard (`validate_readonly_sql`):** permite apenas `SELECT` único, bloqueando DDL/DML (`DROP`, `DELETE`, `COPY`, `ATTACH`, `CREATE`, `SET`, `;`).
   - **Sanitização & Delimitação de Dados Não Confiáveis:** campos controlados pelo atacante (`ClientRequestURI`, `ClientRequestUserAgent`, `ClientRequestReferer`) são truncados, limpos de caracteres de controle e isolados em tags `<untrusted_log_data>` com instrução explícita no system prompt para ignorar qualquer comando embutido nos logs.

## Consequências

- **Positivas:** o usuário escolhe livremente entre DeepSeek, OpenAI, Gemini ou Claude (inclusive otimizando custo de tokens com DeepSeek/Gemini Flash); cobertura MITRE ATT&CK visível no Dashboard; demonstração prática de **AI Security aplicada a SecOps**.
- **Negativas / Trade-offs:** o copilot é investigativo (somente leitura) — decisões de bloqueio na Cloudflare continuam atrás de aprovação humana (*Human-in-the-Loop*).
