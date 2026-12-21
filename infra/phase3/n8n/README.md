# Fase 3B — SOAR unificado no n8n (`workflow.example.com`)

## Como importar e ativar com segurança

1. No n8n (`https://workflow.example.com`), vá em **Workflows → Import from File** e selecione `secops_ai_soar_workflow.json` (HMAC + LLM opcional + Telegram + HITL).
2. Configure as variáveis de ambiente no container `n8n`:
   - `SECOPS_WEBHOOK_SECRET`: segredo HMAC compartilhado com Airflow e dashboard
   - `CROWDSEC_WEBHOOK_TOKEN`: bearer exclusivo do webhook CrowdSec (`/webhook/secops-crowdsec`)
   - `SECOPS_APPROVAL_TOKEN`: token exigido no wait webhook de aprovação (`decision=approve`)
   - `SECOPS_TELEGRAM_BOT_TOKEN` e `SECOPS_TELEGRAM_CHAT_ID` (IDs de grupo/canal usam o sinal `-`)
   - `CLOUDFLARE_ACCOUNT_ID` e `CF_ACCESS_RULES_TOKEN` (`Account → Account Firewall Access Rules: Edit`)
   - `SECOPS_PROTECTED_IPS`: IPs/CIDRs que nunca devem receber challenge
   - *(Opcional)* `LLM_API_URL`, `LLM_API_KEY`, `LLM_MODEL`
   - No n8n 2.x: `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` (valor exatamente `false`, sem aspas) para os nós Code/expressões lerem `$env`
   - `NODE_FUNCTION_ALLOW_BUILTIN=crypto,net` e `N8N_CUSTOM_EXTENSIONS_ENV_ALLOWED_MODULES=crypto,net` (HMAC e guard-rail de IP)
   - Depois de `import:workflow` / `publish:workflow` via CLI, reinicie o n8n se o webhook de produção responder 404. Os nós Webhook precisam de `webhookId`.
3. No Airflow (**Admin → Variables**):
   - `secops_soar_webhook_url`: `https://workflow.example.com/webhook/secops-alert`
   - `secops_soar_webhook_secret`: mesmo valor de `SECOPS_WEBHOOK_SECRET`
4. Autenticação:
   - Detector e dashboard enviam `X-SecOps-Timestamp` + `X-SecOps-Signature` sobre o corpo bruto.
   - O webhook usa `responseMode: responseNode`. Falha de HMAC/timestamp responde **401**. Sucesso **200** só depois do Telegram.
   - CrowdSec não calcula HMAC por requisição; use o endpoint e o bearer documentados em `infra/phase3/crowdsec/notifications/http.yaml.example`.
5. **Modo simulação primeiro:** o nó **Cloudflare IP Access Rule (Managed Challenge)** vem `disabled: true`. Challenge só ocorre com guard-rail positivo e aprovação humana. Não habilite o nó antes de 7 dias sem falso positivo.
