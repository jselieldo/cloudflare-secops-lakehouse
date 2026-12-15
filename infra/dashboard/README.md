# SecOps Dashboard — Deploy em Produção (Tailscale + Cloudflare Access)

Este diretório sobe o **Dashboard SecOps + SOC Copilot** em container Docker conectado **ao vivo no MinIO** (via DuckDB `httpfs` + `CREATE SECRET`), com suporte simultâneo para:

- **Opção A — Tailscale (Zero exposição pública):** bind exclusivo no IP Tailscale do servidor (`DASHBOARD_BIND_IP=100.x.y.z`), protegido pelas ACLs do Tailscale.
- **Opção B — Cloudflare Tunnel + Cloudflare Access (Zero Trust):** acesso HTTPS em domínio próprio (ex.: `secops.example.com`) exigindo autenticação SSO/OTP na borda da Cloudflare antes de chegar ao Streamlit.

---

## 1. Crie uma chave Read-Only no MinIO (Princípio do Menor Privilégio)

No Console do MinIO (ou via `mc`), crie uma policy `secops-dashboard-readonly` com permissão apenas de leitura nos buckets `secops-silver` e `secops-gold`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::secops-silver", "arn:aws:s3:::secops-gold"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": ["arn:aws:s3:::secops-silver/*", "arn:aws:s3:::secops-gold/*"]
    }
  ]
}
```

---

## 2. Configure o `.env`

```bash
cd infra/dashboard
cp .env.example .env
nano .env
```

- **Para usar a rede Docker do seu MinIO:** descomente `minio_network` no `docker-compose.yml` e use `MINIO_ENDPOINT=minio:9000` (ou o nome do container do MinIO).
- **Para Opção A (Tailscale):** defina `DASHBOARD_BIND_IP=<ip-tailscale-do-servidor>`.
- **Para Opção B (Cloudflare Tunnel + Access):**
  1. No Cloudflare Zero Trust → **Networks → Tunnels**, crie um túnel e copie o `CLOUDFLARE_TUNNEL_TOKEN` para o `.env`;
  2. Em **Public Hostname**, aponte `secops.seu-dominio.com` → `HTTP` → `secops-dashboard:8501`;
  3. Em **Access → Applications → Add an application → Self-hosted**, proteja `secops.seu-dominio.com` com uma política exigindo apenas seu e-mail autorizado (OTP ou Google/GitHub).

---

## 3. Suba o stack

```bash
# Apenas Opção A (Tailscale)
docker compose up -d --build

# Opção A (Tailscale) + Opção B (Cloudflare Tunnel + Access) juntas
docker compose --profile tunnel up -d --build
```

Verifique o healthcheck:
```bash
docker compose ps
docker compose logs -f secops-dashboard
```

---

## Segurança em Produção
- Container roda com usuário **não-root** (`uid 10001`).
- Com `SECOPS_PROD_MODE=true`, a `LLM_API_KEY` carregada do ambiente fica **ocultada e travada** na interface.
- O DuckDB opera estritamente em modo **somente leitura** e a extensão `httpfs` já vem pré-instalada no build da imagem.
- O botão opcional **Human-in-the-Loop** envia requisições ao n8n assinadas com **HMAC-SHA256 + timestamp** (`X-SecOps-Timestamp` + `X-SecOps-Signature`).
