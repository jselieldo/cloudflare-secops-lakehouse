# Fase 3A — CrowdSec + Cloudflare Bouncer (`vps-prd`)

## Estratégia de Rollout Seguro (Zero Risco ao CRM)

Antes de subir:

```bash
cp notifications/http.yaml.example notifications/http.yaml
# preencher CROWDSEC_WEBHOOK_TOKEN; não commitar o arquivo real
cp cloudflare-bouncer.yaml.example cloudflare-bouncer.yaml
```

As imagens estão pinadas em `crowdsecurity/crowdsec:v1.8.3` e `crowdsecurity/cloudflare-bouncer:v0.3.0`.

O relatório de observação fica em `secops-gold/_state/phase3_observation.json`. Ele registra decisões CrowdSec quando existirem, overlap com alertas do detector e IPs da allowlist. Esse relatório **não** cria decision de enforcement. O bouncer e o nó Cloudflare do n8n permanecem desligados.

1. **Semana 1 (Modo Simulação / Observação Pura):**
   - Subir **apenas o container `crowdsec`** (`docker compose up -d crowdsec`), sem iniciar o `cloudflare-bouncer`.
   - Acompanhar as decisões geradas com:
     ```bash
     docker exec crowdsec cscli metrics
     docker exec crowdsec cscli alerts list
     docker exec crowdsec cscli decisions list
     ```
   - Verificar se nenhum IP de usuário legítimo do CRM caiu em falso positivo.

2. **Semana 2 (Ativação em modo `managed_challenge`):**
   - Gerar a chave LAPI do bouncer:
     ```bash
     docker exec crowdsec cscli bouncers add cloudflare-bouncer
     ```
   - Copiar `cloudflare-bouncer.yaml.example` → `cloudflare-bouncer.yaml` e preencher:
     - `crowdsec_lapi_key`
     - `token` Cloudflare com permissões mínimas:
       - `Account → Account Filter Lists: Edit` *(se usar listas em plano Paid)* ou `Zone → Firewall Services: Edit` + `Zone → Zone: Read`
   - Subir o bouncer:
     ```bash
     docker compose up -d cloudflare-bouncer
     ```
   - O perfil local do CrowdSec emite decisão `ban` (4h). O bouncer traduz para `default_action: managed_challenge` na Cloudflare. São camadas diferentes: decisão local versus ação na borda.

> **Atenção ao limite de 1 Custom List no plano Free:** como sua conta já usa `1 / 1` Custom List (`$facebook`), o `crowdsec-cloudflare-bouncer` pode reportar limite ao tentar criar uma nova IP List. Nesse caso, há duas alternativas gratuitas:
> 1. Usar o **SOAR no n8n** (Fase 3B) criando **Cloudflare IP Access Rules** (`POST /accounts/{account_id}/firewall/access_rules/rules` — o workflow chama o endpoint de conta e **não** usa Custom List); ou
> 2. Usar o **CrowdSec Nginx Bouncer** diretamente no `npm` (bloqueio/challenge local sem consumir Custom List da Cloudflare).
