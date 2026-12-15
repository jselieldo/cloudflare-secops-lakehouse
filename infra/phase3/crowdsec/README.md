# Fase 3A — CrowdSec + Cloudflare Bouncer (`vps-prd`)

## Estratégia de Rollout Seguro (Zero Risco ao CRM)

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
   - Como `default_action: managed_challenge`, qualquer IP sinalizado recebe apenas um desafio Turnstile/Cloudflare (usuários humanos passam, bots travam).

> **Atenção ao limite de 1 Custom List no plano Free:** como sua conta já usa `1 / 1` Custom List (`$facebook`), o `crowdsec-cloudflare-bouncer` pode reportar limite ao tentar criar uma nova IP List. Nesse caso, há duas alternativas gratuitas:
> 1. Usar o **Mini-SOAR no n8n** (Fase 3B) criando **Cloudflare IP Access Rules** (`POST /zones/{zone_id}/firewall/access_rules/rules` — limite generoso no plano Free e **não** usa Custom List!); ou
> 2. Usar o **CrowdSec Nginx Bouncer** diretamente no `npm` (bloqueio/challenge local sem consumir Custom List da Cloudflare).
