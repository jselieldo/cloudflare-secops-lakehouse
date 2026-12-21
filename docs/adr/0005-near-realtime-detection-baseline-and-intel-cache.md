# ADR-0005: Detecção em Baixa Latência (15 min), Baseline por `userId` e Cache de Threat Intel

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

A Fase 1 validou o Lakehouse diário (Cloudflare R2 + Loki + FireHOL/Abuse.ch → MinIO Bronze/Silver/Gold), mas com latência de até 24 horas. Para detectar incidentes ativos (*Account Takeover*, *impossible travel*, brute force bem-sucedido e acessos permitidos de IPs maliciosos), precisamos de detecção em minutos — mantendo:
1. Custo **US$ 0,00/mês** na Cloudflare;
2. Baixo índice de falsos positivos (incorporando os aprendizados do Dia 1: ignorar `/.well-known/security.txt`, calibrar `401 -> 200` e usar estado/país em vez de cidade isolada);
3. Respeito estrito à cota gratuita da **Cloudflare Intel API** (100 chamadas/mês).

## Decisão

Implementar a **Fase 2** no Airflow 3.3.1 da `vps-oci-dev` com duas DAGs complementares:

1. **Baseline diária (`cloudflare_secops_phase2_baseline`, 02:15 UTC):**
   - Consolida até 30 dias da camada Silver (`secops-silver/http_enriched/dt=*/data.parquet`) em `secops-gold/user_baseline/latest.parquet`.
   - Armazena por `user_id`: estados (`known_regions`), países (`known_countries`), ASNs (`known_asns`), devices (`known_devices`) e `days_observed`.
   - A detecção de "novo estado/país" só dispara para usuários com baseline madura (`days_observed >= 3`), evitando falsos positivos nos primeiros dias.

2. **Detector incremental a cada 15 minutos (`cloudflare_secops_phase2_detector`, `*/15 * * * *`):**
   - Mantém checkpoint no MinIO (`secops-gold/_state/detector_checkpoint.json`) para ler **apenas os novos `.log.gz`** entregues no R2 desde a última execução.
   - Consulta a janela recente (25 min) do Loki (`{job="nestjs-app",service="crm-backend"}`) com paginação e faz JOIN por `RayID`.
   - Lista prefixos R2 de ontem e hoje, rastreia `processed_keys` e só avança o checkpoint depois de persistir alertas. Heartbeat em `secops-gold/_state/detector_heartbeat.json`.
   - Avalia regras de alta confiança sobre tráfego **não bloqueado** (`SecurityAction == ""`), ignorando IPs da allowlist de infra (`SECOPS_PROTECTED_IPS`, RFC1918, CGNAT/Tailscale):
     1. `THREAT_INTEL_ALLOWED_200`: IP em FireHOL/Abuse.ch recebendo `200 OK` (exceto `/.well-known/security.txt`).
     2. `IMPOSSIBLE_TRAVEL_REGION`: mesmo `user_id` em `>= 2` estados (`ClientRegionCode`) ou países distintos dentro da janela de 15 min.
     3. `NEW_REGION_FOR_USER`: `user_id` com baseline (`days_observed >= 3`) acessado de um estado ou país inédito.
     4. `AUTH_BRUTEFORCE_SUCCESS`: IP com `>= 20` erros `401` em `/api/auth/*` e `>= 1` `200` de login (`/api/auth/callback/*`, `/login`, `/signin`) ou `/api/auth/session`. NAT compartilhado com `>= 5` usuários e falhas até 3× os logins bem-sucedidos permanece silencioso.
     5. `NEW_ASN_FOR_USER` / `NEW_DEVICE_FOR_USER`: baseline madura com ASN ou dispositivo inédito.
     6. `CONCURRENT_SESSION_USER`: mesmo usuário em `>= 2` IPs e `>= 2` tipos de dispositivo na janela (hop do mesmo dispositivo permanece silencioso).
     7. `AUTH_STUFFING_DISTRIBUTED`: `>= 5` IPs, `>= 20` `401` e `>= 1` `200` em `/api/auth/*`, de preferência no mesmo `account_id`.
     8. `AUTH_EXFIL_VOLUME`: usuário autenticado com `>= 20 MB` em `/api/` ou pico de requests na janela acima do histórico.
   - Heartbeat do detector grava probe do Loki, fila R2 pendente e silêncio de Logpush; alertas viram casos em `cases/open.json`. `NEW_ASN`/`NEW_DEVICE` ficam em observação no Telegram até `SECOPS_NEW_RULES_NOTIFY=true`.
   - **Enriquecimento sob demanda com cache:** chama `GET /accounts/{id}/intel/ip` apenas para IPs que dispararam alerta e ainda não estão no cache de 30 dias (`secops-threat-intel/cache/ip_intel_cache.parquet`).
   - **Deduplicação de alertas:** registra cooldown de 2 horas por `(rule, entity)` em `secops-gold/_state/alert_dedup.json` antes de enviar notificação HTML ao Telegram.

## Consequências

- **Positivas:** latência de detecção cai de 24h para <= 15 min; custo adicional no R2 continua **US$ 0,00/mês** (~2.880 `ListObjects`/mês extras, somando < 10% do Free Tier de 1M); consumo da Cloudflare Intel API fica em poucos chamados/mês graças ao cache de 30 dias.
- **Negativas / Trade-offs:** depende de Airflow Variables (`secops_telegram_bot_token`, `secops_telegram_chat_id` e opcionalmente `cf_intel_api_token`) configuradas na UI do Airflow; sem elas, o detector roda em modo *dry-run* registrando alertas apenas nos logs e na camada Gold.
