# ZylaraAI API

Serviço Rust (Axum + SQLx/Postgres) que dá suporte ao provedor nativo **ZylaraAI** do app Zylara:

- contas (login com **Google OIDC** ou e-mail/senha), sessão web e **OAuth 2.0 PKCE** para o desktop;
- API keys de inferência (`zyl_sk_…`), carteira/cota de créditos em micro-créditos (1.000 créditos = US$ 0,93 de custo de provedor; `creditValueMicroUsd=930`), cota mensal e ledger append-only;
- compra de créditos em pacotes avulsos ou planos mensais e anuais via **Stripe Checkout** com webhooks assinados e idempotentes (refund/dispute ajustam o saldo);
- catálogo de modelos sincronizado a partir das **APIs oficiais** dos provedores (OpenAI, Anthropic, Google, DeepSeek e Moonshot);
- gateway de inferência que fala os protocolos nativos (`openai-chat`, `openai-responses`, `anthropic`, `google`) sem tradução, com tee de uso e liquidação por preço de tabela em dólar;
- **console administrativo privado** (`/v1/admin/*` e `/admin` no LuminaSite) com login por duas chaves (K1 + TOTP), sessão host-only, CSRF por sessão, lockout, reautenticação para ações críticas, auditoria append-only e gestão de usuários, créditos, API keys (metadados, status, expiração e limite de gasto; sem acesso ao segredo), modelos e provedores.

O console web (`/billing`, `/api-keys` e `/usage`) vive no LuminaSite e consome os mesmos endpoints JSON usando a sessão web do navegador (cookie `HttpOnly` + CORS com credenciais e header `x-zylara-csrf` nas mutações). O app desktop e a API compartilham o contrato descrito em [`docs/API.md`](docs/API.md).

## Desenvolvimento com Docker

Requisitos: Docker + Docker Compose. Opcional: Stripe CLI para testar webhooks.

```bash
cp .env.example .env          # preencha chaves que quiser testar; os defaults locais funcionam
docker compose up --build     # api + postgres 17 + mailpit
# API:     http://localhost:8080/healthz
# Mailpit: http://localhost:8025
```

As migrations em `migrations/` rodam automaticamente no boot. O compose monta o código em `/app` (`target` e registry em volumes), então `cargo` compila dentro do container sem exigir toolchain local.

O app desktop em modo debug e o LuminaSite (`npm run dev` em `http://localhost:3000`) podem apontar para a API local:

```powershell
# no LuminaSite: ZYLARA_API_URL=http://localhost:8080 no .env.local
$env:ZYLARA_API_BASE_URL = 'http://localhost:8080'
$env:ZYLARA_WEB_BASE_URL = 'http://localhost:3000'
pnpm app:dev
```

O compose já define `PUBLIC_WEB_URL=http://localhost:3000` para CORS, `return_to` do login e retorno do Stripe. Use `localhost` nos dois lados (não misture `127.0.0.1` e `localhost`) para o cookie de sessão ser same-site. Em builds release as variáveis de debug são ignoradas; valem `https://api.zylara.dev` e `https://zylara.dev`.

### Login com Google

1. No Google Cloud Console, crie um OAuth Client (Web) com redirect URI `${PUBLIC_API_URL}/auth/google/callback` (em dev, `http://localhost:8080/auth/google/callback`).
2. Defina `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` no `.env`.
3. A página `/login` mostra “Continuar com Google”. O callback valida `state`, `nonce`, PKCE e o ID token via JWKS (`iss`, `aud`, `exp`, `email_verified`) e cria/vincula a conta por e-mail verificado.

Sem Google configurado, o cadastro/login por e-mail e senha continua funcionando (o link de verificação aparece no Mailpit em dev).

### Modelos e preços

O catálogo **não é escrito à mão**. O sync usa o mesmo método do catálogo do app (`scripts/sync-catalog.mjs` + `scripts/build-catalog.mjs`) e roda em dois jobs diários independentes:

- **Catálogo — modelos (19:00)** — `GET {models_url}` de cada upstream (API oficial de modelos, autenticada com a chave do upstream), enriquecido com metadados do models.dev (`name`, `limit`, `reasoning`, `reasoning_options`, `attachment`, `modalities`; limites explícitos da API oficial prevalecem). Grava só em `upstream_models` (disponibilidade, capacidades, `enabled`); modelos ausentes da lista oficial são desabilitados. Entradas sem saída de texto no models.dev não são tratadas como chat.
- **Preços (20:00)** — catálogo público **models.dev** (`MODELS_DEV_URL`, padrão `https://models.dev/api.json`), a mesma fonte que o app usa para OpenAI, Anthropic, Google, DeepSeek e Moonshot. O bucket de cada upstream fica em `models_dev_provider` na `config/upstreams.toml` (`moonshot` → `moonshotai`). Grava só em `model_prices` (com `source_url` e `fetched_at`). Não precisa de API key dos upstreams.
- O `cost` do models.dev é lido como no app: `input`/`output`, `cache_read`, `cache_write`, `tiers` (`{ "tier": { "type": "context", "size": N } }`) e o formato legado `context_over_200k` (vira um tier de 200k quando não há `tiers`). Todos os valores são **USD por milhão de tokens**.
- Se a API oficial de modelos devolver `cost`/`pricing` inline, ele fica guardado no `raw` do modelo e o job de preços só o usa quando o models.dev não tem preço para aquele modelo (o `source_url` indica a fonte: URL do models.dev ou a `models_url`). Modelos sem preço em nenhuma das fontes continuam fora do `GET /v1/models` (o endpoint faz JOIN com `model_prices`) e preservam o último preço salvo.
- Cada job registra `model_sync_runs` com `kind = 'catalog'` ou `'prices'`. Uma falha no upstream ou no models.dev registra `status = 'error'` e **preserva o último snapshot bom**.
- Agenda (`SYNC_TIMEZONE`, nome IANA, padrão `America/Sao_Paulo`): **catálogo às 19:00** (`CATALOG_SYNC_HOUR`, padrão `19`) e **preços às 20:00** (`PRICE_SYNC_HOUR`, padrão `20`). No boot cada job roda na hora só se o último horário agendado foi perdido (primeiro deploy ou API fora do ar naquele horário), sempre com o catálogo antes dos preços; senão espera o próximo slot. Para rodar o sync completo (catálogo + preços) manualmente:

```bash
docker compose run --rm api cargo run --bin sync-models
# ou
cargo run --bin sync-models
```

Configure `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `DEEPSEEK_API_KEY` e `MOONSHOT_API_KEY` no `.env`. Upstreams sem chave são ignorados.

### Stripe (test mode)

1. Defina `STRIPE_SECRET_KEY` (chave de teste) no `.env`.
2. Encaminhe os webhooks em dev:

```bash
stripe listen --forward-to localhost:8080/webhooks/stripe
# copie o whsec_... para STRIPE_WEBHOOK_SECRET no .env e reinicie a API
```

3. Ofertas ficam em `config/credit_packs.json` (`creditValueMicroUsd`, `packs` com `amountCents`/`credits`, `plans` com `amountCents`/`credits`/`interval` (`month` ou `year`) e `maxMembers` opcional nos planos Business). Padrão: pacotes US$ 10 → 8.000 créditos, US$ 25 → 20.500, US$ 50 → 41.500, US$ 100 → 83.000; planos mensais `monthly-10/25/50/100` com a mesma cota mensal; planos anuais `annual-10/25/50/100` que pagam 12 meses com ~10% de desconto (US$ 108, 270, 540 e 1.080/ano) e mantêm a mesma cota mensal; **Business** `business-149` (US$ 149/mês) e `business-annual-149` (US$ 1.608/ano, equivalente a US$ 134/mês), ambos com 120.000 créditos/mês para até 10 pessoas. Pacotes usam Checkout `mode=payment`; planos usam `mode=subscription` com preço recorrente inline no intervalo do plano (`month` ou `year`). `automatic_tax` é configurável e o customer é do Stripe; para multi-país ative **Adaptive Pricing**, **Stripe Tax** e os métodos de pagamento desejados no Dashboard. O preço em dólar dos pacotes já embute as taxas do Stripe e a margem do serviço; o uso consome créditos a 1.000 créditos = US$ 0,93 de custo de provedor.
4. Eventos tratados: `checkout.session.completed` (pacote `payment`: credita só com `payment_status=paid`; assinatura `subscription`: só vincula e aguarda `invoice.paid`), `invoice.paid` (concede `subscription_grant`, idempotência por `stripe_invoice_hash` em `purchases` e ledger `purchase:<purchaseId>`; em plano Business também cria/atualiza o time do owner), `invoice.payment_failed`, `customer.subscription.updated|deleted`, `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, `charge.refunded`, `charge.dispute.created`, `charge.dispute.closed`. Todos são deduplicados por `event_id` em `stripe_events` e idempotentes por chave de ledger. **Planos anuais**: o `invoice.paid` anual concede a cota do mês 0 e agenda as 11 cotas seguintes em `subscriptions.next_credit_at`; o job líder `billing::annual` (a cada 60 s) concede cada cota mensal vencida enquanto a assinatura estiver `active`/`trialing`, com idempotência `annual-grant:<subscriptionId>:<periodStart>:<month>`, e a renovação anual quita o período anterior antes de iniciar o novo. Créditos de pacotes e planos não expiram. Times Business são gerenciados em `/v1/team*` e no console do LuminaSite (`/team`): o owner adiciona contas existentes e verificadas, define a cota mensal por membro e a allowlist de modelos; membros ativos usam o pool do owner enquanto a assinatura estiver ativa.

## Testes

```bash
cargo test                                   # unitários (sem banco)
# com Postgres do compose:
docker compose up -d db mailpit
docker compose run --rm api cargo test --test integration
# ou, fora do container:
$env:TEST_DATABASE_URL='postgres://zylara:zylara_dev@localhost:5432/zylara'; cargo test --test integration -- --test-threads=1
```

Os testes de integração usam um servidor mock local para as APIs oficiais de modelos, o catálogo models.dev (preço vencedor + fallback inline), o stream OpenAI Responses, Stripe REST e Google OIDC (token/JWKS).

## Variáveis de ambiente

Ver `.env.example`. Segredos nunca devem ser commitados. Em produção, sirva o binário `zylara-api` atrás de um proxy com TLS (Caddy/Traefik/Nginx), use um Postgres gerenciado ou com backup e injete `STRIPE_*`, chaves dos upstreams e credenciais SMTP pelo gerenciador de segredos do host.

### Segurança e criptografia em produção

- `APP_ENV=production` ativa validação fail-closed: `PUBLIC_API_URL`/`PUBLIC_WEB_URL` precisam ser origens canônicas `https` (sem path/query/userinfo), `GOOGLE_REDIRECT_URL` precisa ser `${PUBLIC_API_URL}/auth/google/callback`, URLs de Stripe/upstreams/models.dev precisam ser `https` sem credenciais embutidas; SMTP precisa ser `starttls`/`tls`; `DATABASE_URL` precisa de exatamente um `sslmode=verify-full` e não pode usar credenciais de desenvolvimento; keyring de desenvolvimento e rate limits zerados são recusados.
- `DATA_ENCRYPTION_KEYS`: keyring `key_id:base64url(32 bytes)` separado por vírgula (ex.: `v1:...`); `DATA_ENCRYPTION_ACTIVE_KEY_ID` é obrigatório em produção e escolhe a chave ativa; `BLIND_INDEX_KEY`: 32 bytes em base64url para os índices cegos HMAC. Sem essas variáveis o boot em produção falha. Use um gerenciador de segredos/KMS; nunca as coloque no banco.
- **Sessão/páginas:** sob HTTPS só valem cookies `__Host-zyl_session`/`__Host-zyl_csrf`/`__Host-zyl_oidc` (fallback legado só em dev HTTP); POSTs de formulário exigem `Origin` igual à API ou `Sec-Fetch-Site: same-origin|none`; logout exige `x-zylara-csrf: 1` e envia `Clear-Site-Data`. CSP sem scripts e com `form-action` restrito; respostas HTML com `no-store`, COOP/CORP e `X-Robots-Tag`.
- **Rate limits:** `LOGIN_RPM` (30/5 min), `INFERENCE_RPM` (120/min), `OAUTH_RPM` (60/min em `/oauth/token` e `/oauth/revoke`) e `MUTATION_RPM` (60/5 min por usuário em API keys, cota, checkout e portal); buckets usam HMAC keyed, nunca SHA-256 puro de IP.
- **TLS pós-quântico:** clientes HTTP em Rust usam rustls com provider `aws_lc_rs` e `prefer-post-quantum`, oferecendo `X25519MLKEM768` com fallback híbrido (ver [`docs/TLS-PQ.md`](docs/TLS-PQ.md)). O terminador TLS de borda precisa oferecer o grupo híbrido; o binário da API não termina TLS.
- `TRUSTED_PROXY_CIDRS`: CIDRs dos proxies reversos confiáveis (ex.: `10.0.0.0/8`). `X-Forwarded-For`/`X-Real-IP` só são aceitos quando o peer TCP está nessas redes; caso contrário o IP do socket é usado.
- `PRICE_MAX_CHANGE_FACTOR` (padrão `5.0`): variação máxima aceita no job de preços antes de preservar o último preço e registrar erro; útil contra um feed comprometido.
- `NON_STREAMING_TIMEOUT_SECS` (padrão `120`) e `INFERENCE_CONCURRENCY` (padrão `64`) limitam respostas não-stream e concorrência de inferência.
- **Migração de dados legados:** após aplicar a migration `0004_security.sql`, rode `cargo run --bin backfill-encryption`, confirme `--verify` com zero pendências e só então aplique manualmente `migrations-manual/0006_drop_plaintext.sql` (backup verificado antes). O código não lê mais colunas em texto plano.
- O compose de desenvolvimento publica Postgres/Mailpit/API apenas em `127.0.0.1`; não use `APP_ENV=production` dentro dele. O container de runtime roda como usuário não-root.
- Tokens sensíveis não aparecem em logs: o access log estruturado (console + `active_logs`) registra request id, método, path sem query string, status, latência, ator, `error_code`, upstream/modelo e metadados de uso; IP/User-Agent só como hash. Prompts, respostas, corpos, headers de autorização, cookies, query strings, e-mails e chaves são descartados/redigidos antes do console e do banco. Ainda assim, configure o proxy reverso para redigir `token`, `code`, `key` e `api_key` das URLs de acesso.
- Retenção, rotação de chaves, resposta a incidentes e checklist de cutover: ver [`docs/SECURITY.md`](docs/SECURITY.md).

### Console administrativo privado

O console fica em `/{locale}/admin` no LuminaSite e consome `/v1/admin/*` com cookie host-only + `x-zylara-admin-csrf`. Crie o primeiro operador dentro do container (a senha/chave não é armazenada em texto; o bundle aparece uma única vez):

```bash
docker compose run --rm api cargo run --bin admin -- bootstrap --label "Owner"
# produção (imagem runtime já contém o binário `admin`):
docker compose -f docker-compose.prod.yml exec api admin bootstrap --label "Owner"
# papéis: --role owner|operator|read_only (default owner); owner também gerencia em /admin/operators
# rotação/revogação/desbloqueio/listagem:
docker compose -f docker-compose.prod.yml exec api admin rotate <admin-id>
docker compose -f docker-compose.prod.yml exec api admin revoke <admin-id>
docker compose -f docker-compose.prod.yml exec api admin unlock <admin-id>
docker compose -f docker-compose.prod.yml exec api admin list
```

O bundle contém a chave de acesso `zyl_adm_…` (K1) e o segredo TOTP (K2) + URI `otpauth://`. K1 fica só como hash Argon2id; K2 é cifrado com AES-256-GCM no keyring. O login exige as duas chaves e `Origin` do site; após 5 falhas o operador é bloqueado por 15 min. A sessão expira em 15 min de inatividade / 8 h absolutas e ações críticas (créditos, status, exclusão e alterações/revogação de API keys) pedem reautenticação de 5 min. `ADMIN_ALLOWED_CIDRS` é opcional (recomendado em produção); sem ele qualquer IP alcança as rotas, mas ainda precisa das duas chaves. O console só funciona com `PUBLIC_WEB_URL` e `PUBLIC_API_URL` same-site (ex.: `www.zylara.dev` e `api.zylara.dev`). Detalhes em [`docs/API.md`](docs/API.md#5-console-administrativo-privado-v1admin) e [`docs/SECURITY.md`](docs/SECURITY.md).

Modelos e provedores têm kill switch próprio: `upstream_models.admin_enabled` e `upstream_admin_state` não são sobrescritos pelo sync diário; modelo desligado some de `/v1/models` (404 na inferência) e provedor desligado aparece como `disabled` (503 `model_unavailable`).

O console também tem **`/admin/monitoring`** (`GET /v1/admin/monitoring?range=24h|7d`): saúde e jobs (sync, fila Stripe, holds, cleanup), tráfego/erros de inferência com latência e top modelos/provedores, créditos/burn rate/runway/conciliação e alertas essenciais avaliados a cada 60 s. Alertas podem ser reconhecidos no painel (com auditoria) e notificados opcionalmente por `MONITORING_ALERT_EMAILS` e `MONITORING_ALERT_WEBHOOK_URL`; sem canais configurados ficam visíveis apenas no painel. Nenhum dado sensível é exposto.

A aba **`/admin/performance`** (`GET /v1/admin/performance?range=1h|24h|7d`) mostra gráficos de desempenho e uso da aplicação (requisições/falhas, latência p95, TTFT p95, tokens de entrada/saída/cache, tokens/s de saída, cache hit, custo e custo por 1k tokens, top modelos) e métricas do servidor/VPS (CPU, carga, memória, swap, disco raiz, rede e E/S de disco). Em produção o `docker-compose.prod.yml` sobe um `prom/node-exporter` somente na rede interna, sem portas publicadas, com `/proc`, `/sys` e `/` em modo somente leitura; a API coleta a cada `HOST_METRICS_INTERVAL_SECS` (padrão 10 s) via `HOST_METRICS_URL` e mantém as amostras por `HOST_METRICS_RETENTION_DAYS` (padrão 30 dias). Sem `HOST_METRICS_URL`, a aba exibe apenas as métricas da aplicação e um aviso de coletor não configurado. Nenhum label do host (hostname, IP, interface, device) é armazenado ou exposto.

A aba **`/admin/providers`** (`GET/POST/PATCH/DELETE /v1/admin/providers*`) gerencia o pool de chaves dos provedores: cadastro de várias chaves por provedor, desativação/reativação, revogação e acompanhamento de cooldown/erros. Chaves de ambiente são importadas uma vez e criptografadas no banco; as novas usam AES-256-GCM com AAD por linha e nunca são exibidas novamente (apenas prefixo/últimos 4). A inferência usa rodízio e failover apenas em `429/401/402/403` antes do stream, com cooldown persistido (`Retry-After` ou backoff exponencial), sem retry em erro de rede/5xx para evitar cobrança dupla. Produção usa `INFERENCE_CONCURRENCY=128` e `DB_POOL_MAX_CONNECTIONS=32`; `INFERENCE_RPM=120` continua por API key do cliente. Em múltiplas instâncias, um advisory lock do Postgres garante que só o líder execute sync, monitoramento e métricas do host. Detalhes em `docs/API.md` e `docs/SECURITY.md`.

A aba **`/admin/operators`** (owner-only) gerencia operadores e papéis: `owner` (acesso completo), `operator` (operações do dia a dia: usuários, API keys de clientes, disponibilidade de modelos/provedores e monitoramento) e `read_only` (somente consulta). O owner cria operadores com bundle K1/TOTP exibido uma única vez (`no-store`, sem log/auditoria), altera papéis, revoga sessões e revoga operadores; todas as mutações exigem reautenticação recente e ficam na auditoria. O último owner ativo é protegido e a auto-revogação é bloqueada; o papel é relido do banco a cada requisição. O CLI `admin bootstrap --role` e `admin revoke` (também protegido contra remover o último owner) continuam como break-glass.

### Logs e health

- **Logs**: `src/logging/` inicializa um subscriber `tracing` com dois destinos — console sanitizado e persistência assíncrona em `active_logs` (lote, fila limitada, retry curto e flush no shutdown gracioso). `RUST_LOG` (padrão `info`) filtra ambos; probes de `/healthz` ficam em `debug` para não poluir; `active_logs` persiste alvos da própria API (`zylara_api…`), enquanto logs de dependências ficam só no console. Campos: `level`, `target`, `message`, `request_id`, `method`, `path`, `route`, `status`, `latency_ms`, `user_id`, `api_key_id`, `ip_hash`, `user_agent_hash`, `error_code`, `upstream`, `model_id` e `metadata JSONB`. A inferência registra tokens/custo/latência/TTFT/`usage_estimated`/protocolo sem conteúdo. Retenção: `ACTIVE_LOG_RETENTION_DAYS` (padrão 30 dias), limpeza horária no loop de segurança. Toda resposta devolve `x-request-id` gerado pelo servidor.
- **Health**: `GET /healthz` (público) retorna `status`, `service`, `version`, `environment`, `timestamp`, `startedAt`, `uptimeSeconds`, `db` e `checks` (`database`, `migrations`, `catalog`, `sync`, `cleanup`, `inference`). HTTP 503 somente para banco/migrations indisponíveis; catálogo/sync/cleanup degradados retornam 200 com `status:"degraded"`. Sem segredos/erros/SQL no corpo; timeout de 2 s, cache de 2 s e rate limit `HEALTH_RPM` (padrão 120/min por IP; `0` desativa). Contrato completo em [`docs/API.md`](docs/API.md#6-health).

## Estrutura

```
src/
  main.rs / lib.rs          bootstrap, router, CORS, security headers, healthz
  logging/                  console sanitizado + active_logs, request id e access log
  health.rs                 healthcheck público (db, migrations, catálogo, sync, cleanup, inferência)
  config.rs, state.rs       configuração e AppState (pool, HTTP, mailer, rate limit, health)
  auth/                     senha, sessão web, Google OIDC, OAuth PKCE, API keys
  web/                      páginas mínimas (login/cadastro/consentimento/retorno)
  models/                   registry, motor de preços, sync oficial dos upstreams
  credits/                  carteira, quota, holds, ledger
  billing/                  Stripe REST, Checkout, webhooks
  inference/                proxy dos 4 protocolos, parsers de uso, settlement
  account/, usage/          endpoints de conta, cota, ledger, API keys e uso
migrations/                 schema Postgres (aplicado no boot; inclui 0006_active_logs)
config/                     upstreams.toml (operacional) e credit_packs.json
docs/API.md                 contrato HTTP
tests/integration.rs        fluxos ponta a ponta com Postgres real + mocks
```

Novas variáveis: `ACTIVE_LOG_RETENTION_DAYS` (1–3650, padrão `30`) e `HEALTH_RPM` (padrão `120`; `0` desativa o rate limit do health).
