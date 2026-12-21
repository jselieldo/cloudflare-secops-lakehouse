# Contributing

Contribuições são muito bem-vindas! Este projeto nasceu para ajudar engenheiros de dados, SREs e criadores de SaaS a implementar observabilidade e segurança real com custo zero na nuvem.

## Como contribuir

1. Faça um fork e crie sua branch (`git checkout -b feat/minha-melhoria`).
2. Instale o ambiente de desenvolvimento:
   ```bash
   pip install -e ".[dev,dashboard]"
   ```
3. Rode os testes, o linter e o smoke test do modo Demo antes de abrir o PR:
   ```bash
   ruff check src tests scripts app dags
   pytest -v
   python scripts/run_demo.py
   ```
4. **Segurança / OpSec:** nunca commite tokens, `.env`, Account IDs, Zone IDs ou IPs reais de produção. Use sempre placeholders RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) e `example.com`.
