# Fase 3B — Mini-SOAR no n8n (`workflow.example.com`)

## Como importar e ativar com segurança

1. No n8n (`https://workflow.example.com`), vá em **Workflows → Import from File** e selecione:
   - `secops_mini_soar_workflow.json` (versão enxuta: Webhook → Secret → Telegram → Cloudflare IP Access Rule); ou
   - `secops_ai_soar_workflow.json` (versão com **Triagem Assistida por IA + Human-in-the-Loop**).
2. Configure as variáveis de ambiente no container `n8n` (ou substitua nas Credentials do n8n):
   - `SECOPS_WEBHOOK_SECRET`: segredo aleatório forte (compartilhado com o Airflow e o CrowdSec)
   - `SECOPS_TELEGRAM_BOT_TOKEN` e `SECOPS_TELEGRAM_CHAT_ID` (lembre do sinal `-100...` para supergrupos)
   - `CLOUDFLARE_ACCOUNT_ID` e `CF_ACCESS_RULES_TOKEN` (`Account → Account Firewall Access Rules: Edit`)
   - *(Opcional para versão IA)* `LLM_API_URL`, `LLM_API_KEY`, `LLM_MODEL` (compatível com OpenAI / Gemini OpenAI-compat / Ollama)
3. No Airflow (**Admin → Variables**), adicione:
   - `secops_soar_webhook_url`: `https://workflow.example.com/webhook/secops-alert`
   - `secops_soar_webhook_secret`: mesmo valor de `SECOPS_WEBHOOK_SECRET`
4. **Modo Simulação primeiro:** o nó **`Cloudflare IP Access Rule (Managed Challenge)`** vem **desabilitado por padrão (`disabled: true`)** — o workflow apenas valida o segredo, enriquece e notifica no Telegram. Só habilite depois de validar 7 dias sem falsos positivos.
