# ADR-0002: Filtro `ClientRequestSource == "eyeball"` e seleção de 36 campos de segurança

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

O Logpush mede consumo por **bytes não compactados entregues** (franquia gratuita de 25 GB/mês). Além disso, durante a análise das últimas 24h na API principal, descobrimos que ~50% das requisições registradas no Edge eram sub-requisições internas (`ClientRequestSource: "earlyHintsCache"`, com `EdgeResponseStatus: 504` e `OriginResponseStatus: 0`) causadas pela feature `Early Hints` ativada na zona. O Logpush, diferentemente do Dashboard, envia essas sub-requisições por padrão.

## Decisão

1. Aplicar no job de Logpush os filtros nativos na origem:
   - `filter`: `{"where":{"key":"ClientRequestSource","operator":"eq","value":"eyeball"}}`
   - `filter_attack_traffic`: `true` (proteção contra picos de DDoS estourarem a franquia de 25 GB).
2. Selecionar **36 campos** focados em segurança, rede, TLS, performance e identificação (substituindo `ClientRequestPath` por `ClientRequestURI` para capturar query strings, mas evitando campos pesados/sensíveis como `Cookies`, `RequestHeaders` e `ResponseHeaders`).
3. **Não** filtrar endpoints específicos da aplicação na origem, deixando filtragens de ruído de negócio para a camada analítica (DuckDB/Airflow).

## Consequências

- **Positivas:** elimina ~45–50% de ruído interno (falsos `504`), reduz o volume mensal não compactado para **~5,5–6,5 GB/mês** (~25% da franquia gratuita) e mantém visibilidade total de segurança sobre todos os hosts e rotas.
- **Negativas / Trade-offs:** sub-requisições internas de edge/workers não são registradas nesse job (o que é desejado para análise de ameaças externas). `filter_attack_traffic: true` existe para proteger a franquia de 25 GB em picos classificados como ataque; este repositório não mede quais eventos a Cloudflare omite com esse filtro. O dashboard trata `SecurityAction` vazio como permitido, o mesmo critério das regras.
