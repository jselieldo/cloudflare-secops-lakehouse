# ADR-0006: Proteção Ativa com CrowdSec + Cloudflare Bouncer (`managed_challenge`) e SOAR unificado no n8n

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

Com as Fases 1 e 2 em operação (Lakehouse no MinIO + detector comportamental a cada 15 min), o próximo passo é adicionar **proteção ativa colaborativa** e **automação de resposta (SOAR)** sem introduzir risco de falsos positivos no SaaS em produção e respeitando o limite de 1 Custom List do plano Free da Cloudflare.

## Decisão

1. **CrowdSec + Cloudflare Bouncer na `vps-prd` (em modo seguro `managed_challenge`):**
   - O **CrowdSec** lê os logs de acesso do Nginx Proxy Manager (`proxy-host-*_access.log`, somente leitura) e `/var/log/auth.log`.
   - O **Cloudflare Bouncer** traduz decisões do CrowdSec em **Cloudflare IP Access Rules / Custom Lists** na borda com `default_action: managed_challenge` (nunca `block` direto no rollout inicial).
   - **Whitelist explícita obrigatória (`whitelists.yaml`):** inclui os IPs das VPSs próprias, IPs de webhooks parceiros, rede Tailscale (`100.64.0.0/10`) e RFC1918 — evitando auto-bloqueio ou quebra de integrações.
   - Rejeitamos `Fail2Ban + iptables` para HTTP porque todo o tráfego entra via **Cloudflare Tunnel** (`cloudflared`), onde o `iptables` não enxerga o IP real do cliente.

2. **SOAR unificado no `n8n` (template no repositório; implantação em produção ainda pendente no roadmap) em vez de subir Shuffle agora:**
   - A DAG `cloudflare_secops_phase2_detector` envia alertas via webhook autenticado com HMAC-SHA256 + timestamp para o workflow unificado `SecOps Unified SOAR` no n8n. O HTTP 200 só volta depois da verificação e do Telegram.
   - CrowdSec notifica um endpoint separado (`/webhook/secops-crowdsec`) com bearer `CROWDSEC_WEBHOOK_TOKEN`, porque o plugin HTTP não assina HMAC por requisição.
   - O n8n sanitiza evidência, envia Telegram e só cria **Cloudflare IP Access Rule** (`POST /accounts/{id}/firewall/access_rules/rules`) após guard-rail e aprovação humana (dashboard HITL assinado, ou wait webhook com `decision=approve` e `SECOPS_APPROVAL_TOKEN`). O nó Cloudflare permanece desabilitado no JSON importável.

## Consequências

- **Positivas:** mitigação automática na borda da Cloudflare antes de consumir CPU do Next.js/NestJS; rollout seguro com `managed_challenge` e whitelist completa; reaproveitamento do `n8n` já operacional sem adicionar sobrecarga de RAM.
- **Negativas / Trade-offs:** exige gerar um API Token Cloudflare específico para o Bouncer (`Account: Account Firewall Access Rules: Edit` + `Zone: Firewall Services: Edit`) e importar o workflow JSON no `n8n`.
