# Modo Starter — 1 VPS, Sem Airflow, Sem n8n, Sem Loki

Este compose roda o **Cloudflare SecOps Lakehouse** de forma enxuta (~`350–500 MB` de RAM somados):

- **`s3`** (`versity/versitygw`, ~20 MB RAM, Apache 2.0): expõe os arquivos Parquet puros em `./lakehouse-data` via API S3 local (alternativa: `rustfs/rustfs:1.0.7` se quiser console web na porta `9001`).
- **`secops-worker`**: reutiliza a mesma imagem Python do projeto para executar o CLI `secops-lakehouse` (`detector` a cada 15 min, `daily` às `01:00 UTC` e `baseline` às `02:15 UTC`).
- **`secops-dashboard`**: painel Streamlit + DuckDB com bind em `127.0.0.1:8501` (use Tailscale ou Cloudflare Tunnel).

## Como subir

1. Copie `.env.example` da raiz para `infra/starter/.env` e preencha:
   - `R2_ENDPOINT_URL`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET`
   - `MINIO_ACCESS_KEY_ID` e `MINIO_SECRET_ACCESS_KEY` (defina uma senha forte)
   - `SECOPS_TELEGRAM_BOT_TOKEN` e `SECOPS_TELEGRAM_CHAT_ID`
   - `SECOPS_LOKI_ENABLED=false` (mude para `true` e defina `LOKI_URL` quando integrar o Loki)
2. Crie os buckets (pastas) no volume POSIX do VersityGW:
   ```bash
   mkdir -p ./lakehouse-data/secops-bronze ./lakehouse-data/secops-silver ./lakehouse-data/secops-gold ./lakehouse-data/secops-threat-intel
   ```
3. Suba os serviços (passe `--env-file` para interpolar as chaves do serviço `s3`):
   ```bash
   docker compose --env-file infra/starter/.env -f infra/starter/docker-compose.yml up -d --build
   ```
4. Rode uma carga inicial imediata (opcional):
   ```bash
   docker exec secops-worker secops-lakehouse ingest-ti
   docker exec secops-worker secops-lakehouse detector
   ```

> **Sem Loki:** ficam ativas as regras por IP/rota (`THREAT_INTEL_ALLOWED_200`, `AUTH_BRUTEFORCE_SUCCESS`, `AUTH_STUFFING_DISTRIBUTED`), Saúde da API, FinOps R2 e SOC Copilot. As regras por `user_id` ligam automaticamente assim que você ativar `SECOPS_LOKI_ENABLED=true`.
