# ADR-0007: Busca Binária para CIDR Matching, Data Quality Checks e Triagem Assistida por IA (Human-in-the-Loop)

- **Status:** Aceito
- **Data:** 2026-12-13

## Contexto

Com as Fases 1 e 2 implementadas no código e a Fase 3 ainda em rollout (templates no repositório, implantação pendente no roadmap), identificamos três oportunidades de elevar a maturidade de engenharia e o valor prático do projeto:

1. **Performance do CIDR matching:** na primeira versão, cada IP único era comparado linearmente ($O(N \times M)$) contra ~22.388 CIDRs do FireHOL.
2. **Confiabilidade do pipeline:** sem *Data Quality Checks* automatizados, uma mudança silenciosa no schema do Logpush, queda do Promtail/Loki (reduzindo a taxa de JOIN por `RayID`) ou congelamento de um feed de Threat Intel poderia passar despercebido.
3. **Fadiga de alertas & resposta segura:** alertas brutos em JSON exigem contexto rápido para decisão. Usar um LLM leve na camada SOAR para sintetizar hipóteses mantendo aprovação humana (*Human-in-the-Loop*) reduz o tempo médio de triagem (MTTR) sem o risco de bloqueios autônomos errados.

## Decisão

1. **Índice CIDR ordenado com busca binária (`bisect`):** `CIDRIndex` dual-stack percorre intervalos ordenados com prefix-max; intervalos sobrepostos permanecem separados para preservar a fonte. Lookup em $O(\log M)$ por IP.
2. **Suite de Data Quality (`src/secops_lakehouse/quality/checks.py`):** a DAG diária chama essa suíte, grava `quality_reports/dt=YYYYMMDD.json` e falha a run se Loki estiver indisponível/truncado, o JOIN autenticado for 0, o schema quebrar ou o feed de TI estiver vazio/velho. Silver ainda é persistido quando o Loki cai.
3. **Triagem assistida por IA no n8n (`secops_ai_soar_workflow.json`):** LLM opcional sobre evidência sanitizada; `managed_challenge` permanece atrás de guard-rail e aprovação humana. O nó Cloudflare vem desabilitado.
4. **Modo Demo 100% reproduzível + Dashboard Streamlit/DuckDB:** fornecer gerador sintético realista (`scripts/run_demo.py`) e painel visual (`app/dashboard.py`) para que qualquer desenvolvedor teste o Lakehouse completo em < 2 minutos sem precisar de credenciais externas.

## Consequências

- **Positivas:** projeto pronto para portfólio open-source, 100% sanitizado, reproduzível localmente, com CI automatizado (`ruff` + `pytest`) e demonstração prática de FinOps + SecOps + Engenharia de Dados + IA defensiva.
- **Negativas / Trade-offs:** exige manter a sincronia entre o modo Demo local e os conectores S3/MinIO de produção.
