# ADR-0007: Busca Binária para CIDR Matching, Data Quality Checks e Triagem Assistida por IA (Human-in-the-Loop)

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

Com as Fases 1, 2 e 3 operacionais, identificamos três oportunidades de elevar a maturidade de engenharia e o valor prático do projeto para qualquer SaaS moderno (especialmente aplicações construídas rapidamente com IA que negligenciam observabilidade e segurança):

1. **Performance do CIDR matching:** na primeira versão, cada IP único era comparado linearmente ($O(N \times M)$) contra ~22.388 CIDRs do FireHOL.
2. **Confiabilidade do pipeline:** sem *Data Quality Checks* automatizados, uma mudança silenciosa no schema do Logpush, queda do Promtail/Loki (reduzindo a taxa de JOIN por `RayID`) ou congelamento de um feed de Threat Intel poderia passar despercebido.
3. **Fadiga de alertas & resposta segura:** alertas brutos em JSON exigem contexto rápido para decisão. Usar um LLM leve na camada SOAR para sintetizar hipóteses mantendo aprovação humana (*Human-in-the-Loop*) reduz o tempo médio de triagem (MTTR) sem o risco de bloqueios autônomos errados.

## Decisão

1. **Índice CIDR ordenado com busca binária (`bisect`):** consolidar e fundir intervalos IPv4 sobrepostos (`merge_intervals`) e realizar lookup em $O(\log M)$ (~15 comparações por IP em vez de ~22.000), reduzindo o tempo de enriquecimento em mais de 100×.
2. **Suite de Data Quality (`src/secops_lakehouse/quality/checks.py`):** validar automaticamente campos obrigatórios do Logpush, volume mínimo, taxa de preenchimento de `RayID` e frescor dos feeds de Threat Intel.
3. **Triagem assistida por IA no n8n (`secops_ai_soar_workflow.json`):** adicionar etapa opcional de LLM (API compatível com OpenAI/Gemini/Ollama) que gera resumo executivo, hipótese de ataque e ação sugerida no alerta do Telegram — mantendo a ação de `managed_challenge` na Cloudflare atrás de validação explícita (*Human-in-the-Loop*).
4. **Modo Demo 100% reproduzível + Dashboard Streamlit/DuckDB:** fornecer gerador sintético realista (`scripts/run_demo.py`) e painel visual (`app/dashboard.py`) para que qualquer desenvolvedor teste o Lakehouse completo em < 2 minutos sem precisar de credenciais externas.

## Consequências

- **Positivas:** projeto pronto para portfólio open-source, 100% sanitizado, reproduzível localmente, com CI automatizado (`ruff` + `pytest`) e demonstração prática de FinOps + SecOps + Engenharia de Dados + IA defensiva.
- **Negativas / Trade-offs:** exige manter a sincronia entre o modo Demo local e os conectores S3/MinIO de produção.
