# AGENTS.md — ZylaraAI API (`zylara-api`)

Guia operacional para agentes de código que trabalham neste repositório. Leia este arquivo antes de editar. Ele descreve o contrato, as invariantes de segurança e o fluxo obrigatório de verificação; em caso de dúvida sobre comportamento HTTP, a fonte de verdade é [`docs/API.md`](docs/API.md), e para segurança/retenção, [`docs/SECURITY.md`](docs/SECURITY.md).

---

## 1. Visão geral

`zylara-api` é o backend Rust do provedor nativo ZylaraAI. Ele expõe:

- contas de usuário (Google OIDC + e-mail/senha), sessão web e OAuth 2.0 PKCE para o app desktop;
- API keys de inferência (`zyl_sk_…`), carteira de créditos em micro-créditos (1.000 créditos = US$ 0,93 de custo de provedor), quota mensal e ledger append-only;
- times Business (`teams`, `team_members`): pool do owner compartilhado com membros, cota mensal por membro e allowlist de modelos, gerenciados em `/v1/team*`;
- billing com Stripe Checkout (pacotes avulsos e assinaturas mensais e anuais, incluindo `business-149` e `business-annual-149`), webhooks assinados/idempotentes, refunds e disputes;
- catálogo de modelos e preços sincronizado das APIs oficiais dos provedores + `models.dev`;
- gateway de inferência nos protocolos nativos `openai-chat`, `openai-responses`, `anthropic` e `google`, com tee de uso, hold e liquidação;
- console administrativo privado (`/v1/admin/*`) com autenticação por duas chaves (K1 + TOTP), RBAC (`owner`/`operator`/`read_only`), auditoria, monitoramento/alertas e métricas de desempenho do host;
- healthcheck público (`/healthz`), logs estruturados sanitizados (`active_logs`) e cabeçalhos de segurança em todas as respostas.

**Stack:** Rust 1.89, edition 2021, Axum 0.8, SQLx 0.8, PostgreSQL 17, Tokio, reqwest/rustls (`aws_lc_rs` com TLS pós-quântico `X25519MLKEM768`), Askama (páginas HTML mínimas), lettre (SMTP). O binário da API **não termina TLS**; em produção quem termina é o Caddy.

**Repositórios irmãos:** o console administrativo e o console do usuário vivem no `LuminaSite` (Next.js), que consome `/v1/admin/*` e `/v1/account/*` via cookie + CSRF. Mudanças de contrato da API precisam ser coordenadas com o site; não edite o site a partir deste repositório sem intenção explícita.

---

## 2. Comandos essenciais

### Desenvolvimento local

```bash
cp .env.example .env
docker compose up --build          # api + postgres 17 + mailpit
# API:    http://localhost:8080/healthz
# Mailpit: http://localhost:8025
```

- O compose de desenvolvimento usa `APP_ENV=development`, publica tudo apenas em `127.0.0.1` e monta o código em `/app`; `cargo` roda dentro do container (`target` e registry em volumes).
- Use `localhost` (não `127.0.0.1`) nos dois lados (API e site) para o cookie de sessão ser same-site.
- O app desktop em debug usa `ZYLARA_API_BASE_URL=http://localhost:8080`; o LuminaSite em dev usa `ZYLARA_API_URL=http://localhost:8080`.
- **Nunca** use `APP_ENV=production` no compose de desenvolvimento.

### Build, testes e formatação

```bash
# Só testes unitários (não exigem banco; integration é pulada sem TEST_DATABASE_URL/DATABASE_URL)
cargo test --lib

# Suíte completa (unitários + integração, se houver banco configurado)
cargo test

# Integração com Postgres local:
docker compose up -d db mailpit
docker compose run --rm api cargo test --test integration
# ou fora do container:
$env:TEST_DATABASE_URL='postgres://zylara:zylara_dev@localhost:5432/zylara'
cargo test --test integration -- --test-threads=1

# Um teste específico:
cargo test --test integration nome_do_teste -- --test-threads=1 --nocapture

# Formatar apenas os arquivos Rust que você tocou:
rustfmt --edition 2021 src/arquivo.rs tests/integration.rs
```

> **Armadilhas de teste**
>
> - `tests/integration.rs` executa `TRUNCATE` em praticamente **todas** as tabelas antes de cada cenário. **Nunca** aponte `TEST_DATABASE_URL` nem `DATABASE_URL` para banco de produção, staging compartilhado ou qualquer dado que importe. Use sempre o Postgres local do compose.
> - Sem `TEST_DATABASE_URL` e sem `DATABASE_URL`, os testes de integração **retornam `ok` sem executar nada** e imprimem `ignored: TEST_DATABASE_URL/DATABASE_URL não definido`. Um `cargo test` verde sem banco **não** prova que a integração passou; confira o output.
> - Os testes compartilham o mesmo banco e usam `test_lock()`; rode com `--test-threads=1` para evitar interferência entre cenários.
> - O repositório tem arquivos legados fora do `rustfmt` (ex.: `src/auth/oauth.rs`, `src/usage/handlers.rs`). Evite `cargo fmt` global para não gerar diffs fora do escopo; formate só os arquivos alterados e confira `git diff`.
> - `cargo clippy` pode ser usado como apoio, mas não existe CI de lint/testes neste repositório; os checks locais são sua responsabilidade.

### Binários auxiliares

```bash
# Sync completo (catálogo + preços) e saída:
cargo run --bin sync-models
# one-shot pelo binário principal:
cargo run --bin zylara-api -- --sync-models-only

# Console administrativo (CLI no servidor):
cargo run --bin admin -- bootstrap --label "Owner"   # opcional: --role owner|operator|read_only
cargo run --bin admin -- list
cargo run --bin admin -- rotate <admin-id>
cargo run --bin admin -- revoke <admin-id>
cargo run --bin admin -- unlock <admin-id>
```

Em produção os binários `admin` e `sync-models` estão na imagem runtime:

```bash
docker compose -f docker-compose.prod.yml exec api admin bootstrap --label "Owner"
docker compose -f docker-compose.prod.yml exec api admin list
```

O bundle de bootstrap/rotação (K1 `zyl_adm_…` + K2 TOTP + URI `otpauth://`) é exibido **uma única vez** e nunca é recuperável.

### Backfill de criptografia (dados legados)

Após a migration `0004_security.sql` em uma base antiga: rode `backfill-encryption`, confirme `--verify` com zero pendências e só então aplique manualmente `migrations-manual/0006_drop_plaintext.sql` (com backup verificado). O código novo não lê colunas em texto plano.

---

## 3. Arquitetura e fluxo de uma requisição

### Boot (`src/main.rs`)

1. `logging::init()` inicializa o subscriber (console sanitizado + persistência assíncrona em `active_logs`).
2. `Config::from_env()` carrega e valida toda a configuração; em `APP_ENV=production` a validação é **fail-closed**.
3. `connect_db_with_max` (pool com `DB_POOL_MAX_CONNECTIONS`, padrão 32, timeout de aquisição de 10 s; `connect_db` mantém o default para CLIs/testes) e `run_migrations` (`sqlx::migrate!("./migrations")`).
4. `log_handle.attach_pool(pool)` liga a persistência de logs ao pool.
5. `SmtpMailer::from_config` (em dev aponta para Mailpit).
6. `--sync-models-only` executa o sync e encerra.
7. `AppState::new`, importação idempotente das chaves de provedores do ambiente (`upstream_keys::import_env_keys`), início do cleanup em todas as instâncias (`spawn_cleanup_loop`) e do coordenador de liderança (`background::spawn_background_coordinator`), que só executa sync, monitoramento e métricas do host enquanto detém o advisory lock Postgres.
8. `build_router(state)` + `axum::serve` com `ConnectInfo<SocketAddr>` e shutdown gracioso (SIGINT/SIGTERM), seguido de `log_handle.flush()`.

### Roteador e middlewares (`src/lib.rs`)

`build_router` compõe:

| Grupo | Rotas | Body limit | Autenticação |
| --- | --- | --- | --- |
| Web/HTML e OAuth | `/`, `/login`, `/signup`, `/logout`, `/verify-email`, `/forgot-password`, `/reset-password`, `/billing/success`, `/billing/cancel`, `/auth/google/*`, `/oauth/*`, `/healthz`, assets | 64 KB | Fluxos próprios (sessão/CSRF/cookies/OIDC/PKCE/rate limit) |
| Webhook | `POST /webhooks/stripe` | 2 MB | Assinatura `Stripe-Signature` (corpo bruto) |
| API de conta/billing | `/v1/account/*`, `/v1/auth/logout`, `/v1/billing/*` | 256 KB | Bearer OAuth (escopos) **ou** cookie de sessão web; mutações com cookie exigem `Origin` + `x-zylara-csrf: 1` |
| Inferência | `/v1/models`, `/v1/chat/completions`, `/v1/responses`, `/v1/messages`, `/v1beta/models/{model_action}` | 25 MB | API key via `Authorization: Bearer zyl_sk_…` ou `x-api-key` (nunca query string) |
| Admin | `/v1/admin/*` | 256 KB | **Somente** cookie host-only `__Host-zyl_admin`; `ip_guard` opcional (CIDRs) + CSRF/Origin em mutações |

**Ordem dos layers:** CORS → logging/request middleware → security headers. Todas as respostas herdam `security_headers` (CSP sem scripts, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS sob HTTPS, `Cache-Control: no-store` para HTML/`/v1/*`/`/oauth/*`/`/billing/*`/`/auth/*`/`/webhooks/*`/`/healthz`). O `request_middleware` gera `x-request-id`, mede latência e grava o access log sanitizado.

**Não contorne esses layers** em rotas novas: registre a rota no grupo correto para herdar body limit, CORS, headers, request id e logging. Rotas admin são montadas em `admin::routes()` e recebem `ip_guard`.

### `AppState` (`src/state.rs`)

Campos compartilhados: `pool: PgPool`, `http: reqwest::Client`, `config: Arc<Config>`, `mailer: Arc<dyn Mailer>`, `rate_limiter: Arc<RateLimiter>`, `password_semaphore`, `inference_semaphore`, `google_jwks`, `health: Arc<HealthState>`.

- Use sempre **`state.http`** para chamadas externas (Stripe, upstreams, models.dev, webhook de alertas, node_exporter). Ele já usa TLS pós-quântico (`aws_lc_rs`, `prefer-post-quantum`), timeout de conexão de 20 s, user agent e `redirect::Policy::none()` (bom para SSRF/webhook). Não crie `reqwest::Client` novo no meio de um handler.
- `AppState::with_http` existe para testes injetarem cliente mock; `state_for_tests()` é um helper legado.
- O semáforo de senha limita Argon2 a 4 operações simultâneas; o de inferência usa `INFERENCE_CONCURRENCY`.

---

## 4. Mapa de módulos

| Caminho | Responsabilidade |
| --- | --- |
| `src/main.rs` | bootstrap, loops em background, `--sync-models-only`, shutdown gracioso |
| `src/lib.rs` | `build_router`, grupos de rotas, CORS, CSP/security headers, body limits |
| `src/config.rs` | `Config::from_env`, parsing/validação fail-closed, `for_tests`; segredos nunca entram no `Debug` |
| `src/state.rs` | `AppState`, pool/migrations, limpeza periódica, cliente HTTP pós-quântico |
| `src/error.rs` | `ApiError`/`ApiResult`, envelopes de erro OpenAI/Anthropic/Google, `ApiErrorCode` para o access log |
| `src/auth/` | senha (Argon2id), sessão web, Google OIDC, OAuth PKCE (códigos, access/refresh tokens, revogação), API keys |
| `src/web/` | páginas HTML mínimas (Askama) + assets estáticos; CSP sem scripts e formulários com CSRF |
| `src/account/` | perfil, senha, troca de e-mail, códigos de verificação, sessões, exclusão/anonimização, quota, overview, API keys do usuário |
| `src/api_keys/` | autenticação e validação de API keys de inferência (hash, status, expiração, limite de gasto) |
| `src/usage/` | histórico, resumo (`groupBy`) e facets de uso do usuário |
| `src/models/` | `upstreams.rs` (APIs oficiais), `models_dev.rs` (preços/capacidades), `sync.rs` (jobs diários), `registry.rs` (catálogo efetivo, plano de request e cotação), `availability.rs` (kill switches admin) |
| `src/credits/` | `quota.rs` (limites, período mensal UTC, spendable), `holds.rs` (hold/settle/release/cleanup), `ledger.rs` (movimentos e ajustes admin idempotentes) |
| `src/billing/` | `stripe.rs` (REST/assinatura), `checkout.rs` (packs, checkout, portal), `webhooks.rs` (eventos, refund/dispute) |
| `src/inference/` | `router.rs` (entrada dos 4 protocolos), `proxy.rs` (pass-through, streaming, tee de uso, liquidação), `usage_parse.rs` (parsers SSE/JSON e estimativas), `upstream.rs` (URL, headers, limites de saída) |
| `src/background.rs` | Coordenador de liderança por advisory lock Postgres: somente o líder roda sync, monitoramento e métricas do host; cleanup é idempotente em todas as instâncias |
| `src/upstream_keys.rs` | Pool gerenciado de chaves dos provedores: importação idempotente das chaves de ambiente, criptografia em repouso, cache de 5 s, rodízio, cooldown e failover |
| `src/admin/` | console privado: `auth.rs`, `totp.rs`, `keys.rs`, `session.rs`, `roles.rs` (RBAC/locks de owners), `overview.rs`, `users.rs`, `credits.rs`, `api_keys.rs`, `models.rs`, `providers.rs` (chaves de provedores), `operators.rs` (owner-only), `audit.rs`, `monitoring.rs`, `performance.rs` |
| `src/audit.rs` | trilhas de auditoria admin append-only (`admin_audit_log`), metadados sanitizados |
| `src/monitoring.rs` | motor de alertas (8 regras), persistência, notificações opcionais, loop de 60 s |
| `src/host_metrics.rs` | parser do node_exporter (formato Prometheus), derivação de CPU%/taxas, coleta periódica, retenção |
| `src/health.rs` | cálculo do `/healthz` (DB, migrations, catálogo, sync, cleanup, inferência), cache de 2 s e rate limit |
| `src/logging/` | subscriber `tracing` sanitizado + store em `active_logs` + `request_middleware` |
| `src/crypto.rs` | AES-256-GCM por campo com AAD, keyring versionado, blind index HMAC-SHA-256 |
| `src/rate_limit.rs` | buckets persistentes em Postgres com chave HMAC (nunca IP em claro) |
| `src/client_ip.rs` | resolução segura do IP do cliente atrás de proxies confiáveis |
| `src/mailer.rs` | trait `Mailer` + `SmtpMailer` + `MemoryMailer` (testes) |
| `src/state.rs` / `src/bin/admin.rs` / `src/bin/backfill-encryption.rs` | CLI e manutenção |
| `migrations/` | schema Postgres (aplicado no boot); `migrations-manual/` exige operação manual |
| `config/upstreams.toml`, `config/credit_packs.json` | catálogo operacional de provedores e packs de crédito (embutidos no binário, sobrescrevíveis por env) |
| `docs/API.md`, `docs/SECURITY.md`, `docs/TLS-PQ.md` | contrato HTTP, segurança/retenção e TLS pós-quântico |
| `deploy/` | Caddyfile, runbook de produção, certificados Postgres, backup e OAuth Google |
| `tests/integration.rs` | fluxos ponta a ponta com Postgres real + servidor mock local (modelos, models.dev, SSE, Stripe, Google OIDC) |

---

## 5. Contrato HTTP e convenções

### Formato

- **JSON em `camelCase`** (via `#[serde(rename_all = "camelCase")]`); banco e config em `snake_case`.
- **Custo de provedor e preços** são inteiros em **micro-USD** (`1 USD = 1_000_000` micro-USD), incluindo `usage_records.cost_micro_usd`, relatórios de tráfego/desempenho e preços de catálogo (USD por milhão de tokens convertido para micro-USD por token). A **cota do usuário** é inteira em **micro-créditos** (`1 crédito = 1_000_000` micro-créditos; `creditValueMicroUsd = 930` micro-USD de custo de provedor por crédito, então `1.000 créditos = US$ 0,93`). Converta custo de provedor em micro-créditos apenas com `credits::pricing` (`credit_micros_from_provider_micros_round/ceil`), nunca com `f64`; arredondamento é meio-para-cima (`round`) e holds arredondam para cima. Saldos, holds, limites, limites de API key, compras, assinaturas e ledger usam micro-créditos. Em times Business, `credit_holds.billing_user_id`/`usage_records.billing_user_id` são o owner pagador e `user_id` é o ator; `resolve_billing_context` decide a carteira (pessoal, owner ou membro ativo) e `team` só fica ativo com assinatura vinculada `active`/`trialing` e plano com `maxMembers`.
- Datas em RFC3339/UTC (`DateTime<Utc>`); filtros de uso aceitam RFC3339, `YYYY-MM-DD` ou epoch em ms (`to` é exclusivo quando é data pura). Agrupamentos de uso são UTC.
- Erros usam `ApiError` com **código estável** em `snake_case` e mensagem em pt-BR. Cada protocolo de inferência tem seu envelope nativo (`ErrorStyle::{OpenAi, Anthropic, Google}`); não invente outro formato para rotas de inferência.
- `ApiError::internal(detail)` registra o detalhe com `tracing::error!` e devolve uma mensagem genérica ao cliente. **Nunca** devolva SQL, stack trace, mensagem de biblioteca ou segredo ao cliente.
- Códigos e mensagens existentes fazem parte do contrato (o LuminaSite e o app dependem deles). Mudanças incompatíveis exigem coordenação e atualização de `docs/API.md` + site/app.

### Autenticação por grupo

- **Conta/uso (`/v1/account/*`, incluindo `/v1/account/usage*`, e `/v1/auth/logout`):** Bearer OAuth do desktop com escopo adequado (`account:read`, `account:write`, `usage:read`, `keys:read`, `keys:write`) **ou** cookie de sessão web (`zyl_session`/`__Host-zyl_session`). Rotas de senha, e-mail, códigos de verificação, sessões e exclusão são **exclusivas de sessão web** e exigem `Origin` permitido + `x-zylara-csrf: 1`. Mutações com Bearer não usam CSRF.
- **Billing:** `/v1/billing/*` usa Bearer OAuth com `account:write`/`billing:read`; o webhook Stripe é a única fonte de confirmação de pagamento (o retorno `checkout=success` do navegador não credita nada). Planos anuais (`interval:"year"`) concedem a cota do mês 0 no `invoice.paid` e as 11 seguintes pelo job líder `billing::annual` via `subscriptions.next_credit_at`.
- **Inferência:** API keys `zyl_sk_<prefixo_hex>_<segredo_base64url>` em `Authorization: Bearer …` ou `x-api-key`. API keys em query string são ignoradas. A chave completa só aparece na criação; o banco guarda prefixo, SHA-256, últimos 4 e escopos. Status possíveis: ativa, desativada (`403 api_key_disabled`), expirada, revogada, limite de gasto excedido (`402 api_key_limit_exceeded`).
- **OAuth/OIDC:** PKCE S256 obrigatório, redirect só loopback (`127.0.0.1`/`localhost`, qualquer porta, sem query/fragmento); refresh tokens rotacionam e reutilização revoga a família inteira; logout/revogação são idempotentes.
- **Admin (`/v1/admin/*`):** isolado de qualquer autenticação de usuário. Aceita apenas o cookie host-only `__Host-zyl_admin` (dev `zyl_admin`), nunca `zyl_session`, Bearer OAuth ou API key. Leitura usa `require_admin_read`; mutações usam `require_admin_write` / `require_admin_write_with_token` + `admin_mutation_allowed` (rate limit de mutação) + `Origin`/CSRF (`admin_origin_allowed`, `admin_write_allowed`). Ações críticas (créditos, status/exclusão de usuário, alterações/revogação de API keys) também exigem `require_recent_reauth` (5 min). Rotas admin ficam atrás de `ip_guard` (`ADMIN_ALLOWED_CIDRS`); fora das redes, respondem `404` antes da autenticação.
- **Health:** `/healthz` é público, sem autenticação e sem parâmetros; não exponha detalhes internos nele.

### Regras de ouro ao adicionar rotas

1. Registre a rota no grupo correto (`api_routes`, `inference_routes`, `web_routes`, `admin::routes`) e respeite o body limit.
2. Valide entrada com `ApiError::bad_request("invalid_…", …)`; use códigos estáveis já existentes quando possível.
3. Autentique/escopo antes de tocar em dados; para admin, chame os helpers de sessão em vez de reimplementar cookies/CSRF.
4. Para mutações: CSRF/Origin primeiro, depois validação, depois transação (quando houver mais de uma escrita), depois auditoria na **mesma transação** (`audit::record_tx`) quando for ação administrativa.
5. Nunca devolva campos sensíveis (hash de senha, segredo de API key, tokens, TOTP, e-mails de terceiros, prompts). No admin, e-mails são mascarados/omitidos conforme o endpoint.
6. Atualize `docs/API.md` (e `docs/SECURITY.md` se mudar superfície de segurança/retenção) e adicione testes.

---

## 6. Invariantes de segurança e privacidade

Estas regras **não são negociáveis**; qualquer código novo deve preservá-las.

1. **Sem PII/segredos em logs, snapshots, alertas, erros ou auditoria.** Nunca registre prompts, respostas de modelos, corpos, headers de autorização, cookies, tokens, query strings sensíveis, e-mails, chaves ou senhas. `logging::sanitize` redige padrões conhecidos e descarta chaves sensíveis, mas isso é defesa em profundidade: não passe esses dados para `tracing`/`active_logs` em primeiro lugar.
2. **Dados em repouso:** e-mail, nome, `stripe_customer_id`, subject OAuth e e-mails de identidade são cifrados com AES-256-GCM (AAD por campo/linha, keyring versionado em `DATA_ENCRYPTION_KEYS`/`DATA_ENCRYPTION_ACTIVE_KEY_ID`). Buscas usam blind index HMAC (`BLIND_INDEX_KEY`), nunca igualdade em texto claro. Senhas usam Argon2id; tokens (sessão, OAuth, API keys, e-mails) são armazenados só como hash; TOTP admin é cifrado. Nunca grave uma coluna cifrada em claro nem logue chaves.
3. **Consistência financeira:** toda movimentação de créditos passa por transação com lock da carteira (`SELECT … FOR UPDATE`) e chave de idempotência (`usage:<requestId>`, `purchase:<purchaseId>`, `annual-grant:<subscriptionId>:<periodStart>:<month>`, `refund:<chargeId>:<amount>`, `dispute:<id>`, `admin-adjust:<idempotencyKey>`). `credit_ledger` é append-only; `wallets.balance_credits_micros` precisa reconciliar com o último `balance_after_credits_micros`. Nunca debite/credite sem ledger e nunca capture um hold sem registrar `usage_records` (`cost_micro_usd` do provedor + `cost_credits_micros` cobrado). Times Business pertencem ao owner (`teams.owner_user_id` único), têm no máximo um time por membro (`team_members.user_id` único) e só o owner gerencia `/v1/team*`; membros ativos não compram pacotes/planos (`team_member_cannot_purchase`) nem editam a própria cota (`member_quota_managed`), e a allowlist de modelos é revalidada em `/v1/models` e na inferência (`model_not_allowed`).
4. **Holds e liquidação:** `open_hold` reserva fundos respeitando `spendable = min(saldo - holds, limite mensal - gasto mensal - holds mensais)`; o hold tem TTL (`HOLD_TTL_SECS`, padrão 35 min) e é liberado em erro 4xx/5xx antes do stream. A liquidação recalcula o custo real pelo `price_snapshot`, captura o hold, debita a carteira e grava `usage_records` + ledger na mesma transação; repetir a liquidação não cobra duas vezes. Desconexão do cliente liquida com uso parcial/estimado (`usage_estimated`) e nunca deixa hold pendurado.
5. **Stripe:** valide assinatura sobre o corpo bruto (`Stripe-Signature`, tolerância de 300 s, comparação em tempo constante); sem segredo → 503; assinatura inválida → 400. Deduplicate por `event_id` em `stripe_events` com lease (`received`/`processing`/`processed`/`failed`) para ser crash-safe. Valide `metadata.purchase_id/user_id/pack_id`, moeda e `amount_subtotal`/`amount_total` antes de creditar. Refund/dispute só revertem até o valor original e podem deixar saldo negativo (bloqueia novas requisições). Webhook responde 200 para duplicata processada e 500 para falha temporária. Em planos anuais, `subscriptions.billing_interval`/`next_credit_at` controlam as cotas mensais; a renovação anual (`subscription_cycle`) quita cotas vencidas do período anterior antes de iniciar o novo.
6. **Autenticação de usuário:** cookies de sessão sob HTTPS usam nomes `__Host-` (`__Host-zyl_session`, `__Host-zyl_csrf`, `__Host-zyl_oidc`); fallback legado só em HTTP de desenvolvimento. Formulários web usam CSRF double-submit + validação de origem (`Origin` da API ou `Sec-Fetch-Site: same-origin|none`). `return_to` só aceita caminho relativo same-origin ou URL com origem exatamente igual a `PUBLIC_WEB_URL`.
7. **CORS:** apenas origens explícitas de `allowed_origins()` com `Access-Control-Allow-Credentials: true`; nunca `*` com credenciais. Headers permitidos incluem `authorization`, `x-api-key`, `x-zylara-csrf`, `x-zylara-admin-csrf`.
8. **IP real:** `X-Forwarded-For`/`X-Real-IP` só são confiados quando o peer TCP está em `TRUSTED_PROXY_CIDRS`; caso contrário use o IP do socket. Rate limit usa chave HMAC, nunca IP puro.
9. **Admin:** duas chaves independentes (K1 hash Argon2id + K2 TOTP cifrado); lockout após `ADMIN_LOGIN_MAX_ATTEMPTS` (5) por `ADMIN_LOGIN_WINDOW_SECS` (900 s); `totp_last_step` impede replay; sessão idle 15 min / absoluta 8 h (máx. 24 h); CSRF derivado do token da sessão; ações críticas exigem reautenticação recente. `admin_audit_log` é append-only e só recebe metadados sanitizados.
10. **Monitoramento e desempenho:** `/v1/admin/monitoring` e `/v1/admin/performance` são somente leitura e agregados — nunca devolvem e-mails, chaves, prompts, IPs, URLs, hostname ou labels do host. Webhook de alerta usa URL fornecida pelo operador (HTTPS em produção, sem credenciais, sem redirecionamentos, timeout de 10 s) e payload fixo. `monitoring_host_samples` guarda apenas agregados/contadores; não armazene labels do node_exporter. O `node-exporter` de produção fica só na rede interna, sem porta publicada, com `/proc`, `/sys` e `/` em modo somente leitura.
11. **SQL:** sempre use binds (`$1`, `$2`, …) e `sqlx::query`/`query_as`/`query_scalar`; nunca interpole entrada do usuário em SQL. Para `LIKE`/busca, escape curingas (`like_escaping` já existe). Operações multi-etapa usam transação.
12. **Configuração fail-closed:** em `APP_ENV=production`, `Config::validate` recusa URLs não-HTTPS ou com credenciais, `GOOGLE_REDIRECT_URL` fora de `${PUBLIC_API_URL}/auth/google/callback`, SMTP sem `starttls`/`tls`, `DATABASE_URL` sem exatamente um `sslmode=verify-full` ou com credenciais de dev, keyring de desenvolvimento, rate limits zerados, `PUBLIC_API_URL`/`PUBLIC_WEB_URL` não canônicos etc. Não relaxe essas validações para “fazer funcionar”.

---

## 7. Dados, migrations e retenção

### Regras de migrations

- O schema vive em `migrations/NNNN_nome.sql`, aplicado no boot via `sqlx::migrate!`. **Nunca edite uma migration já aplicada em produção** (o checksum quebra o deploy); crie a próxima numerada.
- Prefira mudanças aditivas e idempotentes (`CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`), com defaults seguros para tabelas existentes.
- Ao criar uma tabela nova, adicione-a à lista de `TRUNCATE` em `reset_database` (`tests/integration.rs`) e, se tiver retenção, à limpeza periódica (`spawn_cleanup_loop`/`cleanup_security_tables` ou loop específico) e à tabela de retenção em `docs/SECURITY.md`.
- Tabelas de retenção/limpeza atuais: `rate_limit_buckets`, `oauth_login_states`, `oauth_codes`, `email_tokens`, `browser_sessions`, `admin_sessions` (7 dias após expirar/revogar), `active_logs` (`ACTIVE_LOG_RETENTION_DAYS`), `monitoring_host_samples` (`HOST_METRICS_RETENTION_DAYS`).
- `migrations-manual/0006_drop_plaintext.sql` **não** roda automaticamente; é uma etapa operacional após backfill/verificação.

### Principais tabelas

| Domínio | Tabelas |
| --- | --- |
| Identidade/auth | `users`, `user_identities`, `email_tokens`, `browser_sessions`, `oauth_clients`, `oauth_codes`, `oauth_access_tokens`, `oauth_refresh_tokens`, `oauth_login_states`, `rate_limit_buckets`, `security_audit_log` |
| Créditos/billing | `wallets`, `credit_holds` (ator + `billing_user_id`), `credit_ledger`, `purchases` (pacote ou fatura de assinatura), `subscriptions`, `teams`, `team_members`, `stripe_events`, `account_limits` |
| Catálogo | `upstream_models`, `model_prices`, `model_sync_runs`, `upstream_api_keys` (segredos cifrados, fingerprint HMAC, status/cooldown) |
| Uso/inferência | `api_keys`, `usage_records` (tokens, cache, `cost_micro_usd`, `cost_credits_micros`, `latency_ms`, `ttft_ms`, `price_snapshot`, `usage_estimated`, `http_status`, `error_code`) |
| Operação/logs | `active_logs` |
| Admin | `admin_users` (inclui `role` `owner`/`operator`/`read_only`, default `owner`), `admin_sessions`, `admin_audit_log`, `upstream_admin_state` |
| Monitoramento | `monitoring_alert_state`, `monitoring_evaluation`, `monitoring_host_samples` |

### Práticas de dados

- `active_logs` persiste apenas alvos `zylara_api…`; logs de dependências ficam só no console. Campos: `occurred_at`, `level`, `target`, `message`, `request_id`, `method`, `path`, `route`, `status`, `latency_ms`, `user_id`, `api_key_id`, `ip_hash`, `user_agent_hash`, `error_code`, `upstream`, `model_id`, `metadata JSONB`. Probes de `/healthz` são `debug`. O middleware de request preenche o contexto; não duplique colunas com dados sensíveis.
- Consultas de séries do admin (monitoring/performance) usam janelas limitadas e preenchem buckets vazios; `24h`/`7d` usam hora/dia UTC; `performance` usa buckets de 60 s/15 min/1 h. Use os índices existentes (`usage_records_created_idx`, `purchases_paid_at_idx`, `credit_holds_status_expires_idx`, `monitoring_host_samples_collected_idx`, etc.) e evite varreduras sem janela.
- Retenção de dados financeiros/auditoria não é apagada pela limpeza automática; siga `docs/SECURITY.md`.

---

## 8. Inferência, catálogo e preços

### Gateway de inferência

- Protocolos e rotas: `openai-chat` (`/v1/chat/completions`), `openai-responses` (`/v1/responses`), `anthropic` (`/v1/messages`), `google` (`/v1beta/models/{model}:streamGenerateContent` / `:generateContent`; `model_action` é parseado por `parse_google_model_action`).
- O cliente envia o corpo no protocolo nativo. O gateway escolhe o upstream pelo modelo, valida o protocolo, faz preflight de créditos/hold, repassa o stream **sem alterar os eventos** e faz tee de uso. As únicas reescritas permitidas no corpo são as documentadas em `inference/upstream.rs` (modelo/limites de saída, `include_usage`, `alt=sse`, headers específicos do provedor).
- Parsers de uso: OpenAI Chat (`prompt_tokens`/`completion_tokens` + cached), Responses (`response.completed` → `usage`), Anthropic (`message_start` + `message_delta`), Google (`usageMetadata`, incluindo thoughts como output). Sem usage no upstream, estime com `fallback_usage` e marque `usage_estimated=true`.
- Erros 4xx/5xx do upstream antes do stream liberam o hold e não custam créditos; erros depois do stream seguem a regra de liquidação parcial. Preserve `Cache-Control: no-store` e os envelopes de erro por protocolo.
- Kill switches: `upstream_models.admin_enabled` e `upstream_admin_state` (provider) não são sobrescritos pelo sync; modelo desativado some de `/v1/models` (404 na inferência), provedor desativado aparece `disabled` e inferência retorna `503 model_unavailable` sem hold/cobrança. `upstreams.toml` com `enabled = false` não pode ser reativado pela API (`409 provider_disabled_in_config`).

### Catálogo e preços

- Dois jobs diários independentes no timezone `SYNC_TIMEZONE` (padrão `America/Sao_Paulo`): **catálogo às 19:00** (`CATALOG_SYNC_HOUR`) e **preços às 20:00** (`PRICE_SYNC_HOUR`). `SyncSchedule::next(now)` calcula a próxima execução; no boot, cada job só roda se o último slot agendado foi perdido (primeiro deploy/downtime). O catálogo roda antes dos preços.
- Catálogo: APIs oficiais dos upstreams (`config/upstreams.toml`), autenticadas pela chave do provedor, enriquecidas com `models.dev`; grava em `upstream_models` e desabilita modelos ausentes. Preços: `MODELS_DEV_URL` (padrão `https://models.dev/api.json`), com fallback para `cost`/`pricing` inline no `raw` do modelo; grava em `model_prices` com `source_url`/`fetched_at`. Todos os preços são USD por milhão de tokens.
- Modelos sem preço resolvido não aparecem em `GET /v1/models` (JOIN com `model_prices`) e preservam o último preço salvo. Falha em qualquer job registra `status='error'` em `model_sync_runs` e preserva o último snapshot bom. `PRICE_MAX_CHANGE_FACTOR` (padrão 5.0) protege contra variação abrupta de preço.
- `GET /v1/models` exige API key ativa, mas não consome créditos nem o limite de gasto; se o catálogo nunca foi sincronizado → `503 catalog_not_ready`. Modelo só aceita os protocolos listados em `protocols`.
- `models/registry.rs` concentra `plan_request`, `quote_usage`, tiers por contexto e arredondamento; não duplique lógica de preço em handlers.

---

## 9. Loops em background e healthcheck

| Loop | Onde | Frequência | Função |
| --- | --- | --- | --- |
| Limpeza | `state::spawn_cleanup_loop` | 1 h | roda em **todas** as instâncias (deletes idempotentes): linhas transitórias de auth/rate limit, `active_logs` além da retenção, `monitoring_host_samples` além da retenção e heartbeat local de cleanup em `HealthState` |
| Sync diário | `models::sync::spawn_sync_loop` | conforme agenda (19h/20h no TZ) | somente líder: catálogo (pool de chaves com failover) e preços; registra `model_sync_runs` |
| Monitoramento | `monitoring::spawn_monitoring_loop` | `MONITORING_EVAL_INTERVAL_SECS` (60 s) | somente líder: avalia as 8 regras fixas, persiste alertas, notifica canais opcionais |
| Métricas do host | `host_metrics::spawn_host_metrics_loop` | `HOST_METRICS_INTERVAL_SECS` (10 s) | somente líder: scrape de `HOST_METRICS_URL`, grava `monitoring_host_samples`; desativado se a env estiver vazia |

- O coordenador (`background::spawn_background_coordinator`) usa `pg_try_advisory_lock` em conexão dedicada (fora do pool), com heartbeat de 10 s e backoff de retentativa; ao perder a liderança aborta os handles e outro processo assume. `spawn_sync_loop`, `spawn_monitoring_loop` e `spawn_host_metrics_loop` retornam `JoinHandle<()>`.
- Os loops devem ser **resilientes**: registrar erro e continuar, nunca `unwrap()` em dados de rede/banco que derrube o worker. Em falha, logue sem URL/segredo/destinatário. O monitoramento usa `MissedTickBehavior::Delay`.
- O primeiro scrape do host não tem amostra anterior: `cpuPercent` e taxas ficam `null` até a segunda amostra; contadores que diminuem (reset) viram `null`, nunca picos falsos.
- **Regras de alerta fixas (8):** `stripe_events_unhealthy`, `sync_catalog_unhealthy`, `sync_prices_unhealthy`, `cleanup_unhealthy`, `inference_5xx_rate_high` (≥20 req e ≥5% 5xx em 15 min), `credit_holds_stale` (held expirado há >1 h), `wallet_ledger_mismatch`, `admin_login_failures_high` (≥5 em 15 min). Ciclo de vida `open`/`acknowledged`/`resolved`; alerta resolvido que volta reabre como `open`; notificação só para `open`, com cooldown (`MONITORING_ALERT_COOLDOWN_SECS`, ≥ intervalo de avaliação), e `last_notified_at` só avança se todos os canais configurados aceitarem. Sem canais, o alerta só aparece no painel. `POST /v1/admin/monitoring/evaluate` força avaliação; `POST …/alerts/{rule_key}/acknowledge` é idempotente em `acknowledged`, auditado (`admin.monitoring.alert_acknowledged`) e retorna 404 para inexistente/resolvido.
- **Health:** `GET /healthz` calcula `status`, `service`, `version`, `environment`, `timestamp`, `startedAt`, `uptimeSeconds`, `db` e `checks` (`database`, `migrations`, `catalog`, `sync`, `cleanup`, `inference`). HTTP 503 só para banco/migrations indisponíveis; catálogo/sync/cleanup degradados retornam 200 com `status:"degraded"`. Cache de 2 s, timeout de 2 s, rate limit `HEALTH_RPM` (padrão 120/min por IP, `0` desativa). O cálculo é reutilizado pelo snapshot admin (`health::compute_health` é `pub(crate)`); não duplique essa lógica.

---

## 10. Configuração e variáveis de ambiente

Toda configuração entra por `Config::from_env` (`src/config.rs`); adicione novos campos com parsing + validação + default em `Config::for_tests` + `.env.example`/`.env.production.example` + documentação (`README.md`/`docs/API.md`/`docs/SECURITY.md`) + testes de config. Segredos nunca devem aparecer em `Debug` (`Config` imprime `<redacted>`).

### Principais variáveis

| Grupo | Variáveis (default / regra) |
| --- | --- |
| Núcleo | `APP_ENV` (`production` ativa validação fail-closed), `API_BIND_ADDR` (`0.0.0.0:8080`), `DATABASE_URL`, `PUBLIC_API_URL` (`http://localhost:8080`), `PUBLIC_WEB_URL` (`https://zylara.dev`), `RUST_LOG` (`info`) |
| Proxy/IP | `TRUSTED_PROXY_CIDRS` (vazio), `ADMIN_ALLOWED_CIDRS` (vazio = qualquer IP) |
| Criptografia | `DATA_ENCRYPTION_KEYS`, `DATA_ENCRYPTION_ACTIVE_KEY_ID` (obrigatório em produção), `BLIND_INDEX_KEY` (ambos obrigatórios em produção; dev usa keyring de desenvolvimento com aviso) |
| SMTP/e-mail | `SMTP_HOST`, `SMTP_PORT` (`1025`), `SMTP_SECURITY` (`none` em dev; `starttls`/`tls` em produção), `EMAIL_FROM` (`ZylaraAI <no-reply@zylara.dev>`) |
| Google OIDC | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL` (default `${PUBLIC_API_URL}/auth/google/callback`), `GOOGLE_AUTH_URL`, `GOOGLE_TOKEN_URL`, `GOOGLE_JWKS_URL` (HTTPS em produção) |
| Stripe | `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_API_URL`, `STRIPE_SUCCESS_URL`, `STRIPE_CANCEL_URL`, `STRIPE_PORTAL_RETURN_URL`, `STRIPE_AUTOMATIC_TAX` (`true`) |
| Rate limits | `INFERENCE_RPM` (120), `LOGIN_RPM` (30), `OAUTH_RPM` (60), `MUTATION_RPM` (60), `HEALTH_RPM` (120; `0` desativa health) — valores zero (fora health) são recusados em produção |
| Limites/timeouts | `HOLD_TTL_SECS` (2100), `INFERENCE_CONCURRENCY` (64 no código; produção usa `128` explícito no compose), `DB_POOL_MAX_CONNECTIONS` (32; 5–80), `STREAMING_IDLE_TIMEOUT_SECS` (120), `STREAMING_TOTAL_TIMEOUT_SECS` (1800), `NON_STREAMING_TIMEOUT_SECS` (120) |
| Catálogo/preços | `UPSTREAMS_CONFIG_PATH` (embutido), `CREDIT_PACKS_PATH` (embutido), `MODELS_DEV_URL` (`https://models.dev/api.json`), `SYNC_TIMEZONE` (`America/Sao_Paulo`), `CATALOG_SYNC_HOUR` (19), `PRICE_SYNC_HOUR` (20), `PRICE_MAX_CHANGE_FACTOR` (5.0, > 1), chaves `OPENAI_API_KEY`/`ANTHROPIC_API_KEY`/`GOOGLE_API_KEY`/`DEEPSEEK_API_KEY`/`MOONSHOT_API_KEY` (definidas por `api_key_env` em `upstreams.toml`) |
| Logs | `ACTIVE_LOG_RETENTION_DAYS` (30; 1–3650) |
| Admin | `ADMIN_LOGIN_MAX_ATTEMPTS` (5), `ADMIN_LOGIN_WINDOW_SECS` (900), `ADMIN_LOCKOUT_SECS` (900), `ADMIN_SESSION_IDLE_SECS` (900), `ADMIN_SESSION_ABSOLUTE_SECS` (28800; ≤ 24 h), `ADMIN_REAUTH_SECS` (300), `ADMIN_ALLOWED_CIDRS` (vazio); validação: `reauth <= idle <= absolute <= 24 h` |
| Monitoramento | `MONITORING_EVAL_INTERVAL_SECS` (60; 15–3600), `MONITORING_ALERT_COOLDOWN_SECS` (1800; 60–86400 e ≥ intervalo), `MONITORING_ALERT_EMAILS` (CSV, até 10, validados), `MONITORING_ALERT_WEBHOOK_URL` (opcional; http/https sem credenciais; https em produção) |
| Métricas do host | `HOST_METRICS_URL` (vazio desativa; ex.: `http://172.30.0.5:9100/metrics` na rede interna; http/https sem credenciais), `HOST_METRICS_INTERVAL_SECS` (10; 10–3600), `HOST_METRICS_RETENTION_DAYS` (30; 1–365) |

### Regras de configuração

- `Config::for_tests` centraliza defaults de teste; se adicionar campo em `Config`, atualize-o e aos testes de validação.
- Em produção, `DATABASE_URL` precisa de exatamente um `sslmode=verify-full` e não pode usar `zylara_dev`; `PUBLIC_API_URL`/`PUBLIC_WEB_URL` precisam ser origens HTTPS canônicas (sem path/query/userinfo); webhooks/upstreams/models.dev/Google URLs precisam ser HTTPS sem credenciais.
- Novas validações devem ser fail-closed e testadas (ver `config::tests`), não apenas documentadas.

---

## 11. Logs, observabilidade e operação

- **Logs:** `tracing` com dois destinos — console sanitizado e `active_logs` em lote com fila limitada, retry curto e flush no shutdown. Use `tracing::{error,warn,info,debug}` com campos estruturados; **não** use `println!` no servidor (somente CLIs `admin`/`sync-models`/`backfill-encryption`). Nunca logue segredos/PII/corpo.
- `x-request-id` é gerado pelo servidor e devolvido em toda resposta; o access log registra método, path sem query, route, status, latência, ator (`user_id`/`api_key_id`), `error_code`, `upstream`, `model_id` e metadados de uso. IP/User-Agent só como hash.
- **Admin UI:** o painel `/admin/monitoring` usa `GET /v1/admin/monitoring?range=24h|7d`, `POST …/evaluate` e `POST …/alerts/{rule_key}/acknowledge`. O painel `/admin/performance` usa `GET /v1/admin/performance?range=1h|24h|7d` (buckets de 60 s/15 min/1 h; 60/96/168 pontos), que combina `monitoring_host_samples` + `active_logs` + `usage_records`. O painel `/admin/providers` usa `GET/POST/PATCH/DELETE /v1/admin/providers*` para o pool de chaves de provedores (segredos cifrados, nunca devolvidos após o cadastro; mutações owner-only exigem reautenticação e geram auditoria). O painel `/admin/operators` (owner-only) usa `/v1/admin/operators*` para criar/alterar papel/revogar sessões/revogar operadores; `AdminView.role` é relido do banco em toda requisição via `resolve_admin_session`; `require_admin_write` exige operator+ e `require_admin_write_owner` exige owner; `require_admin_write_with_token` (só CSRF) fica restrito ao autoatendimento de `auth`. Todos são `no-store` e `noindex` no site; o frontend vive no `LuminaSite`.
- **Métricas do host em produção:** `docker-compose.prod.yml` sobe `prom/node-exporter:v1.8.2` na rede interna `zylara` (`172.30.0.5:9100`, sem portas publicadas), com `/proc`, `/sys` e `/` somente leitura. A API é apontada para `HOST_METRICS_URL=http://172.30.0.5:9100/metrics`. O parser lê apenas métricas agregadas (CPU, load, memória, swap, filesystem raiz, disco, rede, boot time); não armazene hostname/IP/labels.
- **Runbook e backup:** `deploy/production/README.md` (stack, TLS do Postgres via `make-pg-certs.sh`, backup com `backup.sh`, OAuth Google, operação). Não coloque credenciais em docs, tickets ou logs.

---

## 12. Deploy e GitHub Actions

### Produção

- URL API: `https://api.zylara.dev`; site/admin: `https://www.zylara.dev`. Diretório na VPS: `/opt/zylara-api`.
- Stack (`docker-compose.prod.yml`, projeto `zylara-api-prod`): `caddy` (`172.30.0.2`, portas 80/443), `api` (`172.30.0.3`, somente `expose 8080`), `db` (`172.30.0.4`, Postgres 17 com TLS obrigatório e certificados próprios), `node-exporter` (`172.30.0.5`, somente rede interna). Rede `zylara` em `172.30.0.0/24`.
- `.env`, `deploy/production/certs/` e logs são ignorados pelo git e preservados pelo deploy; não versione esses arquivos. A imagem runtime roda como usuário não-root (`zylara`, UID 10001) e inclui `zylara-api`, `sync-models`, `admin`, `config/` e `migrations/`.

### Workflow oficial: `.github/workflows/deploy.yml` (“Deploy VPS”)

- Dispara em **push para `main`** e em `workflow_dispatch`.
- Usa SSH com `VPS_SSH_KEY`/`VPS_KNOWN_HOSTS`/`VPS_HOST`/`VPS_USER` (secrets do repositório) para acionar o forced command `/usr/local/bin/zylara-deploy` na VPS.
- O script faz `git fetch --prune origin main`, `git reset --hard origin/main`, `docker compose -f docker-compose.prod.yml up -d --build --remove-orphans`, e aguarda `https://api.zylara.dev/healthz` conter `"status":"ok"` (até 30 tentativas × 5 s).
- `concurrency: deploy-vps` com `cancel-in-progress: false` serializa execuções do Actions, mas **não há lock contra deploy SSH manual**. Nunca rode `ssh … /usr/local/bin/zylara-deploy` em paralelo com um workflow em andamento; escolha um método só. Prefira o Actions: após push, acompanhe com:

```bash
gh run list --repo Hyska-Software/zylara-api --limit 5
gh run watch <run-id> --repo Hyska-Software/zylara-api --exit-status
gh run view <run-id> --repo Hyska-Software/zylara-api --log
```

- **Consequência importante:** todo push para `main` vai para produção. Não faça push de código não verificado; rode os checks locais antes. Não altere o workflow nem suas regras sem pedido explícito do responsável.
- Verificação pós-deploy: `curl https://api.zylara.dev/healthz`, migrations aplicadas (`_sqlx_migrations`), containers `api`/`caddy`/`db`/`node-exporter` saudáveis, e para mudanças de schema/feature, confirmar via logs/consultas somente leitura. Evite rodar testes de integração contra qualquer banco remoto.

---

## 13. Playbooks por tipo de mudança

### Nova rota HTTP

1. Identifique o módulo e o grupo de roteamento correto; adicione o handler com extractors Axum (`State`, `HeaderMap`, `Query`, `Json`, `Path`) e retorno `ApiResult<Json<…>>` ou `Response`.
2. Aplique o guard de autenticação/escopo adequado (helpers existentes de sessão/OAuth/admin/API key). Para admin, use `require_admin_read`/`require_admin_write*` e `admin_mutation_allowed`.
3. Valide entrada e mapeie erros para códigos estáveis; para custo de provedor, use micro-USD inteiros; para cota, saldo e limites, micro-créditos inteiros; para datas, UTC RFC3339.
4. Se houver escrita: transação + idempotência quando aplicável + auditoria transacional para ações admin.
5. Atualize `docs/API.md`, adicione teste unitário (lógica pura) e ao menos um teste de integração para o fluxo e para os casos de autenticação/validação. Se afetar o LuminaSite, descreva a mudança de contrato para atualização coordenada no repo do site.

### Nova migration

1. Crie `migrations/NNNN_descricao.sql` com o próximo número; nunca edite as existentes. Use `IF NOT EXISTS` e defaults seguros.
2. Atualize `reset_database` em `tests/integration.rs` se criou tabela.
3. Adicione limpeza/retenção se a tabela for operacional/transitória; atualize a tabela de retenção em `docs/SECURITY.md`.
4. Rode testes de integração em banco local limpo (as migrations rodam no `setup_env`); teste upgrade em base existente quando houver `ALTER`/índice.
5. Lembre que o deploy aplica migrations automaticamente no boot; planeje rollback compatível (mudanças aditivas preservam o código anterior).

### Nova variável de ambiente

1. Adicione campo em `Config`, parsing em `from_env` (helpers `env_or`, `env_non_empty`, `env_i64`, `env_u64`, `env_u32`, `env_bool`), validação e default em `for_tests`.
2. Em produção, siga fail-closed (HTTPS, sem credenciais, limites); adicione testes em `config::tests`.
3. Documente em `.env.example`, `.env.production.example`, `README.md` (e `docs/API.md`/`SECURITY.md` conforme o caso); se for segredo, nunca inclua valor real.

### Mudança em créditos, preços, holds ou Stripe

- Leia `docs/API.md` seções 3–4 e `docs/SECURITY.md` antes.
- Preserve: aritmética inteira em micro-créditos para cota e micro-USD para custo de provedor, com arredondamento meio-para-cima (holds para cima); snapshot de preço no momento do uso; transação única para hold/liquidação/ledger/usage; idempotência por chave; locks de carteira/compra/assinatura/time; validação de assinatura e metadata do Stripe; limite de reversão ao valor original; créditos não expiram e cada fatura paga de assinatura concede a cota do plano; `invoice.paid` de plano Business ativa o time na mesma transação do crédito; membros ativos usam o pool do owner respeitando a cota individual e a allowlist de modelos, e membros nunca acessam extrato/portal do owner.
- Cubra com testes: concorrência/idempotência (ex.: `concurrent_refund_events_do_not_over_reverse_credits`, `stripe_checkout_webhook_idempotency_and_refund_flow`), hold insuficiente, quota mensal, refund/dispute, usage estimado, repetição de liquidação.

### Mudança no gateway de inferência

- Preserve o pass-through dos eventos SSE e os envelopes de erro nativos. Se alterar `inference/upstream.rs`, `usage_parse.rs`, `router.rs` ou `proxy.rs`, rode os testes de streaming/usage e adicione casos para: uso ausente (estimativa), desconexão do cliente, erro upstream antes/depois do stream, limites de saída/thinking, protocolo inválido e modelo/provedor desativado.
- Não inclua prompts/respostas em logs, `usage_records` (apenas tokens/custo/metadados) ou snapshots admin.

### Admin / monitoramento / desempenho

- `/v1/admin/*` tem autenticação isolada; qualquer rota nova precisa de `require_admin_read`/`write`, validação de `Origin`/CSRF nas mutações, `admin_mutation_allowed` e (se crítica) reautenticação + auditoria transacional.
- Snapshots e notificações são agregados: nunca inclua PII, e-mails, chaves, prompts, IPs, URLs ou labels. Alertas: apenas as 8 regras fixas por enquanto (não há editor de regras); canal de notificação é opcional e nunca pode derrubar o loop.
- Para mudanças de UI/console, o código está no `LuminaSite` (`src/components/admin/*`, `src/lib/admin/*`, catálogos `messages/{pt-BR,en,zh-CN}.json`); os três catálogos precisam manter paridade e o design usa somente tokens semânticos.

### Dependências

- Evite adicionar crates sem necessidade; se adicionar, justifique, rode `cargo build --locked`/testes e verifique que o `Dockerfile` continua compilando (rust:1.89, inclui `cmake`/`clang` para `aws-lc-rs`). Atualize `Cargo.lock` junto com `Cargo.toml`.

---

## 14. Estratégia de testes

- **Unitários (`#[cfg(test)]` no módulo):** lógica pura — parsers (`usage_parse`, `models_dev`, `upstreams`), pricing/quotas (`registry`, `quota`, `ledger`), geração/validação de chaves e TOTP, sanitização, config, health, regras de notificação, parser/derivação de `host_metrics`, helpers de admin.
- **Integração (`tests/integration.rs`):** fluxos completos com Axum `Router` + Postgres real + `MemoryMailer` + servidor mock local para APIs de modelos/models.dev, SSE OpenAI Responses, Stripe REST e Google OIDC. Usa `setup_env(false)`, `seed_admin`, `admin_login_success`, `bootstrap_user`, `send`, `get_request` etc. Não faça chamadas de rede externas reais nos testes.
- Antes de escrever testes de integração, use o `test_lock()` e garanta que o cenário limpe o estado via `reset_database` (ou execute os testes com `--test-threads=1`). Injete dados de forma determinística (UUIDs, timestamps relativos, `ON CONFLICT` quando necessário) e evite depender de ordem entre testes.
- Para fluxos com banco, teste também: isolamento de autenticação (usuário comum sem acesso ao admin, ausência de CSRF/Origin, escopos OAuth), range/entrada inválida, idempotência e ausência de PII no corpo bruto da resposta (`assert!(!body_text.contains(...))` quando aplicável).
- **Critério de saída:** `cargo test --lib` verde; integração verde com Postgres local e `--test-threads=1` (confirme que os testes rodaram de fato, não apenas o aviso de `ignored`). Em mudanças de documentação pura, não é necessário rodar a suíte.

---

## 15. Checklist de conclusão

- [ ] A mudança respeita `docs/API.md` e `docs/SECURITY.md`; contratos existentes não foram quebrados sem coordenação.
- [ ] Nenhum segredo/PII/prompt em logs, respostas, snapshots, auditoria ou testes.
- [ ] Mutações têm autenticação/escopo/CSRF/Origin/rate limit corretos; operações financeiras são transacionais e idempotentes.
- [ ] Novas colunas/tabelas/migrations: `reset_database` e retenção/limpeza atualizados; migration antiga não foi editada.
- [ ] Novas envs: `Config::from_env`, validação fail-closed, `for_tests`, `.env*.example`, README/docs e testes.
- [ ] Testes unitários adicionados para lógica nova; integração adicionada para fluxos HTTP/DB e executada de verdade com Postgres local (`--test-threads=1`).
- [ ] `cargo test --lib` e os testes de integração relevantes passaram; somente arquivos tocados foram formatados.
- [ ] `docs/API.md`/`README.md`/`docs/SECURITY.md` atualizados quando necessário; `git diff` limpo de artefatos/segredos/arquivos não relacionados.
- [ ] Nada foi commitado/pushado/deployado sem que isso tenha sido pedido; se o pedido incluir deploy, preferir o workflow **Deploy VPS** do GitHub Actions e acompanhar até `healthz ok`.
