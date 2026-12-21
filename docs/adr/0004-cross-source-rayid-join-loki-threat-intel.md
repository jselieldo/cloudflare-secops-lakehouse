# ADR-0004: Correlação Cross-Source por `RayID` (Cloudflare + Loki) e Threat Intel Local

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

O foco de segurança deste projeto não é reanalisar tráfego já bloqueado pelo WAF, mas detectar ameaças que **passaram** pela borda — em especial *Account Takeover (ATO)*, IPs/ASNs inéditos acessando rotas autenticadas e múltiplos IPs/cidades usando a mesma conta de usuário.

Os logs da Cloudflare (Logpush) possuem telemetria rica de rede/TLS/geo, mas não possuem `userId` (pois cookies/JWT não devem ser logados na borda). Por outro lado, o backend `nest-api-crm` já envia ao Loki logs estruturados contendo `userId`, `accountId` e o RayID (`cfRay` / `correlationId` / `requestId`, ou o prefixo `cf:` na linha, com sufixo do PoP, ex.: `a691f49c8f1d3002-GRU`).

Além disso, a Cloudflare Intel API no plano Free tem limite de 100 consultas/mês, inviabilizando consultas em massa para todos os IPs.

## Decisão

1. **Correlação por `RayID`:** normalizar o RayID do `nest-api-crm` removendo o sufixo `-<COLO>` (ex.: `-GRU`) para realizar `LEFT JOIN` exato com o campo `RayID` do Logpush na camada Silver.
2. **Threat Intel em dois níveis:**
   - **Nível 1 (em massa, local, custo zero):** baixar diariamente feeds abertos (**FireHOL** level1/level2 e **Abuse.ch Feodo Tracker**) para Parquet no MinIO e cruzar IPs localmente com `CIDRIndex` dual-stack.
   - **Nível 2 (sob demanda, Fase 2):** acionar **Cloudflare Intel API** (`/intel/ip`) apenas para IPs que dispararem alerta, com cache parquet de 30 dias em `secops-threat-intel/cache/ip_intel_cache.parquet`. AlienVault OTX e cache Postgres/Redis não fazem parte da implementação atual.

## Consequências

- **Positivas:** permite detectar anomalias por `userId` (como *impossible travel* e sessões concorrentes de ASNs distintos) sem expor tokens/cookies na Cloudflare, e mantém o uso da Cloudflare Intel API muito abaixo das 100 chamadas/mês.
- **Negativas / Trade-offs:** a correlação de `userId` cobre requisições que chegam ao `nest-api-crm` (endpoints que registram o log HTTP estruturado com RayID).
