# Deploy de produção — `api.zylara.dev`

Stack do `docker-compose.prod.yml`:

- **caddy** (`caddy:2.11-alpine`): termina TLS 1.3 com `X25519MLKEM768`, emite/renova
  o certificado e faz proxy para `api:8080` (logs sem query strings sensíveis).
- **api** (`zylara-api`, target `runtime` do Dockerfile): `APP_ENV=production`,
  migrations aplicadas no boot, healthcheck em `/healthz`.
- **db** (`postgres:17-alpine`): Postgres com TLS obrigatório (CA própria gerada por
  `make-pg-certs.sh`; o container da API valida `sslmode=verify-full` com essa CA).
- **node-exporter** (`prom/node-exporter:v1.8.2`): métricas do host/VPS para `/admin/performance`;
  fica apenas na rede interna `zylara` (sem portas publicadas) e monta `/proc`, `/sys` e `/`
  em modo somente leitura. A API coleta via `HOST_METRICS_URL=http://172.30.0.5:9100/metrics`.

## Pré-requisitos (uma vez)

1. **DNS**: registro `A` com nome `api` apontando para o IPv4 da VPS no provedor do
   domínio (`zylara.dev`). Confirmar com `dig +short api.zylara.dev` (ou
   `Resolve-DnsName api.zylara.dev`) antes de subir o Caddy.
2. **Firewall**: liberar TCP `80` e `443` (e `443/udp` para HTTP/3) no painel da VPS
   e no `ufw`, mantendo `22` para SSH.
3. **Docker** com o plugin `docker compose` na VPS.

## Provisionamento

```bash
# 1. Copiar o código para /opt/zylara-api (sem target/ e sem .env local)
sudo mkdir -p /opt/zylara-api

# 2. Certificados do Postgres (CA + server com SAN DNS:db)
sudo bash /opt/zylara-api/deploy/production/make-pg-certs.sh

# 3. .env de produção (nunca commitar)
cd /opt/zylara-api
sudo cp .env.production.example .env
sudo chmod 600 .env
# gerar e preencher POSTGRES_PASSWORD, DATA_ENCRYPTION_KEYS, BLIND_INDEX_KEY
# e as integrações (SMTP, Google, Stripe, upstreams)

# 4. Subir (primeiro build compila o binário release)
sudo docker compose -f docker-compose.prod.yml up -d --build
```

## Verificação

```bash
curl -fsS https://api.zylara.dev/healthz          # status healthy, environment=production
docker compose -f docker-compose.prod.yml ps      # 3 serviços healthy

# TLS pós-quântico (esperado: Protocol TLSv1.3 / Server Temp Key X25519MLKEM768)
openssl s_client -connect api.zylara.dev:443 -tls1_3 -groups X25519MLKEM768 \
  -servername api.zylara.dev </dev/null 2>/dev/null | grep -E 'Protocol|Server Temp Key'
```

## Backup

```bash
sudo install -m 755 deploy/production/backup.sh /usr/local/bin/zylara-backup
# cron (root): 17 3 * * * /usr/local/bin/zylara-backup >> /var/log/zylara-backup.log 2>&1
```

Restauração: `docker compose -f docker-compose.prod.yml exec -T db pg_restore -U zylara -d zylara --clean --if-exists < arquivo.dump`.

## Integrações (SMTP, Google, Stripe, upstreams)

Edite `/opt/zylara-api/.env` (`chmod 600`) e recrie a API com
`docker compose -f docker-compose.prod.yml up -d`.

- **Google OAuth**: passo a passo e links em [`GOOGLE-OAUTH.md`](GOOGLE-OAUTH.md).
- **SMTP (Gmail)**: `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`,
  `SMTP_SECURITY=starttls`, `SMTP_USERNAME=<conta>`,
  `SMTP_PASSWORD=<senha de app>` (https://myaccount.google.com/apppasswords),
  `EMAIL_FROM="ZylaraAI <conta@gmail.com>"`.
- **Stripe (teste)**: `STRIPE_SECRET_KEY=sk_test_...` e
  `STRIPE_WEBHOOK_SECRET=whsec_...` do endpoint
  `https://api.zylara.dev/webhooks/stripe`.
- **Upstreams**: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`,
  `DEEPSEEK_API_KEY`, `MOONSHOT_API_KEY` (upstreams sem chave são ignorados).

## Deploy automático (GitHub Actions)

O workflow `.github/workflows/deploy.yml` publica toda mudança na `main` em
`api.zylara.dev` (também pode ser disparado à mão com `workflow_dispatch`):

1. O runner (`ubuntu-latest`) conecta por SSH na VPS com a chave do secret
   `VPS_SSH_KEY` (host pinado por `VPS_KNOWN_HOSTS`; host e usuário em
   `VPS_HOST` e `VPS_USER`).
2. No `/root/.ssh/authorized_keys` a chave está como
   `restrict,command="/usr/local/bin/zylara-deploy"`: ela só dispara o deploy,
   nunca abre shell.
3. O script no VPS faz `git fetch origin main` + `git reset --hard origin/main`
   em `/opt/zylara-api` (checkout git; `.env`, `deploy/production/certs/` e
   logs ficam de fora pelo `.gitignore`), roda
   `docker compose -f docker-compose.prod.yml up -d --build --remove-orphans` e
   aguarda `https://api.zylara.dev/healthz` responder `"status":"ok"`
   (30 × 5 s; senão o job falha e a API antiga continua no ar).

Pré-requisitos (não são criados pelo workflow):

- Firewall da Nuvit com a regra **SSH (TCP 22) liberada para qualquer origem**
  (runners do GitHub Actions têm IP dinâmico) e 80/443 abertos. Como a 22 fica
  exposta, o `sshd` roda como só-chave:
  `/etc/ssh/sshd_config.d/00-zylara-hardening.conf` com
  `PasswordAuthentication no`, `KbdInteractiveAuthentication no` e
  `PermitRootLogin prohibit-password`.
- Secrets em `Hyska-Software/zylara-api`: `VPS_HOST`, `VPS_USER`,
  `VPS_SSH_KEY`, `VPS_KNOWN_HOSTS`.
- `/opt/zylara-api` é um checkout git da `main` com origin
  `https://github.com/Hyska-Software/zylara-api.git`.

Disparo manual: `gh workflow run deploy.yml --repo Hyska-Software/zylara-api`
ou o botão **Run workflow** na aba Actions.

## Deploy manual (sem o workflow)

```bash
ssh root@77.216.138.45 '/usr/local/bin/zylara-deploy'
```

As migrations em `migrations/` rodam automaticamente no boot da API.
