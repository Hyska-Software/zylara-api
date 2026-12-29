# ZylaraAI API — contrato HTTP

Base de produção: `https://api.zylara.dev` (site/console: `https://zylara.dev`).
Em dev: `http://localhost:8080`. Todas as respostas são JSON (exceto páginas HTML mínimas e streams SSE).
Boas práticas: cada requisição recebe um `x-request-id` (UUID) gerado pelo servidor e devolvido em toda resposta; o header é exposto no CORS. O `X-Request-Id` enviado pelo cliente é registrado apenas como `clientRequestId` em log sanitizado e **nunca** é usado como id de cobrança/uso.

## 1. Autenticação

### 1.1 Conta web (browser)

- `GET /login`, `POST /login`, `GET/POST /signup`, `POST /logout`, `GET /verify-email?token=…` (renderiza confirmação), `POST /verify-email` (consome o token), `GET/POST /forgot-password`, `GET/POST /reset-password`.
- `return_to` aceita caminho relativo same-origin da API ou URL absoluta com origem exatamente igual a `PUBLIC_WEB_URL` (site console); qualquer outro destino cai em `/`. O Google OIDC usa a mesma regra.
- Formulários de login/cadastro/recuperação/reset/verify usam CSRF double-submit (`zyl_csrf`; `__Host-zyl_csrf` sob HTTPS) + validação estrita de origem: `Origin` igual à API ou `Sec-Fetch-Site: same-origin|none` (sem ambos = rejeitado); `POST /logout` exige `x-zylara-csrf: 1` e envia `Clear-Site-Data`. Reset/verify têm rate limit por IP e token; o reset valida o token antes do Argon2. A CSP não permite scripts (`script-src 'none'`), usa `form-action 'self' <origem do site> http://127.0.0.1:* http://localhost:* http://[::1]:*` e as páginas HTML saem com `Cache-Control: no-store`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` e `X-Robots-Tag: noindex, nofollow`.
- Cookie de sessão: `zyl_session` em dev e `__Host-zyl_session` sob HTTPS (`HttpOnly`, `SameSite=Lax`, `Secure`), hash SHA-256 no banco, 30 dias absolutos e 7 dias de inatividade. Em HTTPS apenas os nomes `__Host-` são aceitos (fallback legado só em HTTP de desenvolvimento), e o logout expira os nomes legados também.
- **Google OIDC**: `GET /auth/google/start?return_to=/caminho` → `303` para o Google e grava cookie `HttpOnly` de binding + transação em `oauth_login_states`; `GET /auth/google/callback` exige o cookie de binding, consome o estado atomicamente, troca o code, valida o ID token via JWKS (`iss`, `aud`, `exp`, `nonce`, `email_verified`, `kid` exato) e cria/vincula a conta por e-mail verificado. `return_to` aceita o mesmo conjunto do login: caminho relativo same-origin da API ou URL absoluta com origem igual a `PUBLIC_WEB_URL`. Conta local não verificada com o mesmo e-mail não é vinculada.
- **Dados em repouso:** e-mail, nome, `stripe_customer_id`, subject OAuth e e-mails de identidade são cifrados com AES-256-GCM (AAD por campo/linha, keyring versionado). Buscas usam blind index HMAC-SHA-256; senhas usam Argon2id e tokens são armazenados apenas como hash. O backfill é feito por `backfill-encryption` antes de `migrations-manual/0006_drop_plaintext.sql`.

### 1.2 OAuth 2.0 do desktop (Authorization Code + PKCE S256)

Cliente público `zylara-desktop`. Redirect permitido: `http://127.0.0.1:<qualquer porta>/auth/callback` (ou `localhost`; sem query/fragmento).

1. `GET /oauth/authorize?client_id=zylara-desktop&redirect_uri=…&response_type=code&scope=…&state=…&code_challenge=…&code_challenge_method=S256`
   - sem sessão web → redireciona para `/login?return_to=…`;
   - com sessão → página de consentimento (CSRF derivado do cookie de sessão) → `POST /oauth/authorize` → `303` para `redirect_uri?code=…&state=…`.
2. `POST /oauth/token` (`application/x-www-form-urlencoded` ou JSON; rate limit `OAUTH_RPM` por IP; erros internos genéricos):
   - `grant_type=authorization_code` + `code`, `redirect_uri`, `client_id`, `code_verifier` → `{access_token, token_type:"Bearer", expires_in:900, refresh_token, scope}`.
   - `grant_type=refresh_token` + `refresh_token`, `client_id` → novo par; o refresh antigo é revogado e marcado com `replaced_by`.
   - Reutilizar um refresh já rotacionado/revogado revoga a família inteira e os access tokens emitidos nela → `400 {"error":"invalid_grant"}`.
3. `POST /oauth/revoke` (RFC 7009, form ou JSON) com `token=…` (aliases legados: `refresh_token`, `access_token`, `code`) revoga o token e, quando é um refresh token, toda a família de refresh e os access tokens emitidos nela. Resposta idempotente `200 {"revoked":true}`.
4. Tokens são bearer; recomendável usar DPoP/device binding em versões futuras do cliente desktop.

Escopos: `account:read account:write usage:read billing:read keys:read keys:write offline_access`. `scope` vazio é rejeitado com `invalid_scope` (não há concessão implícita de todos os escopos).
Access tokens são opacos (`zyl_at_…`), armazenados só como hash, com 15 min de validade.

### 1.3 API keys de inferência

Formato `zyl_sk_<prefixo_hex>_<segredo_base64url>`. O banco guarda prefixo, hash SHA-256, últimos 4 caracteres e escopos (`["inference"]`). A chave completa só é exibida na criação e expira em 365 dias (`expiresAt` na listagem; keys expiradas deixam de autenticar). Envie em `Authorization: Bearer zyl_sk_…` ou `x-api-key`; **não** é aceita API key em query string (`?key=`/`?api_key=` são ignorados).

## 2. Conta e uso (Bearer OAuth ou sessão web do site)

Os endpoints abaixo aceitam **Bearer OAuth** (desktop) ou, no console do site, o cookie de sessão web `zyl_session`/`__Host-zyl_session` enviado com `credentials: 'include'` a partir de uma origem permitida (`PUBLIC_WEB_URL` ou `PUBLIC_API_URL`). O CORS responde `Access-Control-Allow-Credentials: true` apenas para essas origens. Mutações com cookie exigem também `Origin` permitido **e** o header `x-zylara-csrf: 1`; sem isso a API responde `403 invalid_csrf`. Requisições com Bearer não precisam desses headers.

| Método | Rota | Escopo | Descrição |
| --- | --- | --- | --- |
| GET | `/v1/account/me` | account:read | Perfil: `{id,email,name,emailVerified,createdAt,hasPassword,authMethods,pendingEmail}` |
| PATCH | `/v1/account/profile` | account:write | `{name}` (até 120 caracteres) → perfil atualizado |
| POST | `/v1/account/password` | sessão web | `{currentPassword,newPassword}` (conta com senha) ou `{code,newPassword}` (conta só Google) → perfil; troca invalida outras sessões web e tokens OAuth, mantendo a sessão atual |
| POST | `/v1/account/email-change` | sessão web | `{newEmail,currentPassword}` → envia código de 6 dígitos ao novo e-mail (15 min); contas só Google não alteram e-mail (`email_managed_by_provider`) |
| POST | `/v1/account/email-change/confirm` | sessão web | `{code}` → confirma o novo e-mail e limpa `pendingEmail` |
| POST | `/v1/account/verification-codes` | sessão web | `{purpose:"delete_account"\|"set_password"}` → envia código de 6 dígitos ao e-mail atual (10 min); só para contas sem senha (`verification_not_required` quando há senha) |
| DELETE | `/v1/account` | sessão web | `{password}` ou `{code}` (verificação adicional) → `{deleted:true}`, limpa cookies e aplica `Clear-Site-Data`; PII é apagada, identidades/sessões/tokens removidos, API keys revogadas e a linha anonimizada mantém apenas histórico financeiro/auditoria |
| GET | `/v1/account/sessions` | sessão web | Sessões web ativas: `{items:[{id,current,userAgent,createdAt,lastSeenAt,expiresAt}]}` |
| DELETE | `/v1/account/sessions/{id}` | sessão web | Revoga uma sessão da conta; se for a atual, limpa cookies → `{revoked:true,current}` |
| POST | `/v1/account/sessions/revoke-others` | sessão web | Revoga as outras sessões web → `{revoked:n}` |
| GET | `/v1/account/overview` | account:read | Conta + créditos + cota + `apiKeyConfigured` + `billingConfigured` |
| PATCH | `/v1/account/quota` | account:write | `{monthlyLimitMicroCredits: int\|null, lowBalanceThresholdMicroCredits: int\|null}` → overview |
| GET | `/v1/account/credits/ledger?beforeId=&limit=` | account:read | Movimentos: `{items:[{id,kind,amountMicroCredits,balanceAfterMicroCredits,referenceType,referenceId,metadata,createdAt}], nextCursor}` |
| GET | `/v1/account/usage?from=&to=&model=&provider=&status=&apiKeyId=&cursor=&limit=` | usage:read | Histórico paginado (metadados/tokens/custo em créditos + `apiKeyId`, `apiKeyName`, `apiKeyPrefix`, `apiKeyLastFour`) |
| GET | `/v1/account/usage/summary?from=&to=&model=&provider=&status=&apiKeyId=&groupBy=hour\|day\|model\|provider\|apiKey` | usage:read | `{totals:{requests,failedRequests,inputTokens,cacheReadTokens,cacheWriteTokens,outputTokens,costMicroCredits}, groups:[{key,…}], groupBy, from, to}` |
| GET | `/v1/account/usage/facets` | usage:read | Opções usadas pela conta: `{models:[{id,requests}], providers:[{id,requests,enabled}], apiKeys:[{id,name,keyPrefix,lastFour,revoked}]}` (`providers` inclui os upstreams configurados, mesmo sem uso, com `enabled` indicando se estão ativos) |
| GET | `/v1/team` | account:read | Time do plano Business: `{team, members, allowedModels}`; `members` e `allowedModels` só para o owner (membro recebe `[]`/`null`) |
| PATCH | `/v1/team` | account:write | Owner renomeia o time: `{name}` (1–80 caracteres) → `{team}` |
| POST | `/v1/team/members` | account:write | Owner adiciona conta existente ativa e verificada pelo e-mail: `{email, monthlyLimitMicroCredits?}` → `{member}` |
| PATCH | `/v1/team/members/{userId}` | account:write | Owner atualiza cota mensal em créditos (`null` remove) e/ou status `active`/`suspended` → `{member}` |
| DELETE | `/v1/team/members/{userId}` | account:write | Owner remove membro do time → `{removed:true}` |
| POST | `/v1/team/leave` | account:write | Membro sai do time → `{left:true}` |
| GET | `/v1/team/models` | account:read | Owner lista modelos do gateway com `enabled` conforme a allowlist do time: `{items:[{id,name,upstream,enabled}]}` |
| PUT | `/v1/team/models` | account:write | Owner define allowlist `{allowedModels: string[]\|null}` (`null` = todos; `[]` = nenhum) → `{items}` |
| GET | `/v1/account/api-keys` | keys:read | Lista chaves ativas mascaradas (inclui `expiresAt`) |
| POST | `/v1/account/api-keys` | keys:write | `{name}` → `201 {key:{…}, secret:"zyl_sk_…"}` (segredo uma única vez; validade 365 dias) |
| DELETE | `/v1/account/api-keys/{id}` | keys:write | Revoga a chave |
| POST | `/v1/auth/logout` | sessão web | Revoga a sessão do navegador e limpa cookies; exige `Origin` permitido + `x-zylara-csrf: 1`; idempotente → `{ok:true}` |

`overview`:
```json
{
  "account": {"id":"…","email":"…","name":"…","emailVerified":true,"createdAt":"…","hasPassword":true,"authMethods":["password"],"pendingEmail":null},
  "credits": {"balanceMicroCredits":8000000000,"heldMicroCredits":0,"availableMicroCredits":8000000000,"lowBalance":false,"lowBalanceThresholdMicroCredits":1000000000,"creditValueMicroUsd":930},
  "quota": {"monthlyLimitMicroCredits":null,"monthlySpentMicroCredits":200,"monthlyHeldMicroCredits":0,"monthlyRemainingMicroCredits":null,"periodStart":"…","periodEnd":"…"},
  "team": {"id":"…","name":"Meu time","role":"owner","planId":"business-149","maxMembers":10,"seatsUsed":2,"active":true,"subscriptionStatus":"active","currentPeriodEnd":"…","cancelAtPeriodEnd":false},
  "subscription": {"planId":"monthly-10","status":"active","currentPeriodEnd":"…","cancelAtPeriodEnd":false},
  "apiKeyConfigured": true,
  "billingConfigured": true
}
```
`credits` e `quota` são inteiros em **micro-créditos** (1 crédito = 1.000.000 micro-créditos; 1.000 créditos = US$ 0,93 de custo de provedor). `creditValueMicroUsd` é o valor de custo do provedor por crédito em micro-USD (`930` = US$ 0,00093 por crédito). Créditos de pacotes e planos mensais não expiram; `subscription` é `null` ou o plano aberto mais recente. `team` é `null` para contas sem time Business. Para membro ativo de um time Business, `credits` representa o pool do owner, `quota` representa a cota mensal individual do membro e `subscription` é `null`; o bloco `team` traz `memberStatus`, `monthlyLimitMicroCredits`, `monthlySpentMicroCredits`, `monthlyHeldMicroCredits` e `monthlyRemainingMicroCredits`. Owner e membros compartilham a carteira do owner; o uso registra `usage_records.user_id` (ator) e `usage_records.billing_user_id` (dono da carteira), e o extrato/Portal continuam exclusivos do owner. Time inativo ou membro suspenso usa a carteira pessoal do ator. Membro ativo recebe `403 member_quota_managed` em `PATCH /v1/account/quota` e `409 team_member_cannot_purchase` no checkout.
**Perfil e ações sensíveis:** `PATCH /v1/account/profile` aceita Bearer OAuth ou cookie web. As rotas de senha, e-mail, códigos de verificação, sessões e exclusão são exclusivas da sessão web e exigem `Origin` permitido + `x-zylara-csrf: 1` (tokens Bearer do desktop não alteram senha, e-mail nem excluem a conta). A verificação adicional usa a senha atual quando a conta tem senha; contas criadas só com Google recebem um código numérico de 6 dígitos por e-mail, armazenado apenas como hash em `email_tokens` (prefixos `action-delete-account`, `action-set-password` e `email-change`), com validade de 10 min para ações e 15 min para troca de e-mail, uso único, invalidação do código anterior e rate limit por usuário. A exclusão é lógica: `users.status` vira `deleted`, PII cifrada/plaintext é limpa, `user_identities`, `email_tokens`, `browser_sessions`, códigos e tokens OAuth são removidos, API keys são revogadas e compras/ledger/auditoria permanecem ligados ao UUID anonimizado. A troca de e-mail de conta com senha envia o código ao novo endereço e atualiza `email_hash`/`email_enc`/`email_verified_at` somente após a confirmação; contas só Google mantêm o e-mail gerenciado pelo provedor. O avatar é sempre derivado de nome/e-mail no cliente; ainda não existe upload de imagem.
Valores de crédito são sempre inteiros em `micro-créditos` (1 crédito = 1.000.000 micro-créditos; 1.000 créditos = US$ 0,93 de custo de provedor a `creditValueMicroUsd=930`). O custo real do provedor continua registrado em `usage_records.cost_micro_usd` (micro-USD) para relatórios internos; a cobrança da cota fica em `usage_records.cost_credits_micros` e no extrato. Datas de filtro aceitam RFC3339, `YYYY-MM-DD` ou epoch em ms; `to` é exclusivo quando é data pura. `apiKeyId` é um UUID de API key da própria conta (inválido → `400 invalid_filter`). `groupBy=day` agrupa por dia UTC e `groupBy=hour` por hora UTC (`YYYY-MM-DDTHH:00:00Z`); `groupBy=apiKey` devolve o UUID da chave como `key` (string vazia quando o registro não tem chave). `facets` lista apenas opções presentes no uso da conta, incluindo API keys revogadas que tiveram uso. Cursor de uso é opaco (base64url).

## 3. Billing (Bearer OAuth, `account:write`)

- `GET /v1/billing/catalog` (e o alias legado `/v1/billing/packs`; escopo `billing:read`) → `{currency:"usd", creditValueMicroUsd:930, packs:[{id,name,description,amountCents,credits}], plans:[{id,name,description,amountCents,credits,interval:"month",maxMembers?}]}`. Pacotes padrão: `credits-10` (US$ 10 → 8.000 créditos), `credits-25` (20.500), `credits-50` (41.500), `credits-100` (83.000); planos mensais equivalentes `monthly-10/25/50/100`. O plano `business-149` (US$ 149/mês → 120.000 créditos/mês, `maxMembers:10`) é o plano de time: a assinatura ativa cria/reativa o time do owner e os créditos entram no pool compartilhado.
- `POST /v1/billing/checkout-sessions` `{packId}` ou `{planId}` (exatamente um) → pacote: `{mode:"payment", purchaseId, sessionId, url, packId, amountCents, credits, currency}`; plano: `{mode:"subscription", sessionId, url, planId, amountCents, credits, currency}`. Cria/reutiliza o customer Stripe; pacote cria uma `purchase` pendente (`kind='pack'`) e Checkout `mode=payment` (metadata `user_id`/`pack_id`/`purchase_id`, `client_reference_id`, `automatic_tax` configurável); plano cria uma `subscriptions` pendente e Checkout `mode=subscription` com preço recorrente mensal inline (metadata `user_id`/`plan_id`/`subscription_id` na sessão e em `subscription_data`). Assinatura aberta existente → `409 subscription_exists`. Abra `url` no navegador do sistema. Exige e-mail verificado.
- `POST /v1/billing/portal-sessions` → `{url}` do Billing Portal (requer customer existente; idempotência única por sessão; URL precisa ser `https`).
- Por padrão o Stripe retorna para `${PUBLIC_WEB_URL}/billing?checkout=success&session_id=…` e `${PUBLIC_WEB_URL}/billing?checkout=cancel` (o console do LuminaSite). As páginas mínimas `GET /billing/success?session_id=…` e `GET /billing/cancel` continuam disponíveis na API e podem ser usadas via `STRIPE_SUCCESS_URL`/`STRIPE_CANCEL_URL`.
- O retorno `checkout=success` não confirma o crédito por si só: o painel do site deve atualizar o overview após o webhook `checkout.session.completed` (pacote) ou `invoice.paid` (plano mensal) creditar a carteira. Créditos de ambos os casos entram no mesmo saldo e não expiram.

### Webhook Stripe

`POST /webhooks/stripe` — corpo bruto + header `Stripe-Signature: t=…,v1=…`; HMAC-SHA256 sobre `"{t}.{payload}"`, tolerância de 300 s, comparação em tempo constante. Sem segredo configurado → `503`; assinatura inválida → `400`. O evento é reivindicado com lease em `stripe_events` (`received`/`processing`/`processed`/`failed`): duplicatas processadas retornam 200, enquanto eventos não processados ou com lease expirado são reprocessados (crash-safe). Compra, saldo, ledger e status são atualizados na mesma transação com `SELECT … FOR UPDATE`; reembolsos/disputas concorrentes são serializados e limitados ao valor original.

- `checkout.session.completed` (`mode=payment`): exige `metadata.purchase_id/user_id/pack_id` iguais à compra, `currency` igual e `amount_subtotal` (fallback `amount_total`) igual a `purchases.amount_cents` (o subtotal preserva o imposto automático); divergência vira `rejected:<motivo>` sem creditar. Se `payment_status == "paid"`, credita `purchases.credits_micros` no ledger (`kind='purchase'`, `idempotency_key = purchase:<purchaseId>`) e marca a compra como paga; caso contrário guarda o `payment_intent` e aguarda.
- `checkout.session.completed` (`mode=subscription`): valida `metadata.user_id/plan_id/subscription_id` e vincula a linha `subscriptions` (`pending` → `active`) ao Stripe subscription; **não credita** — o crédito vem de `invoice.paid`.
- `invoice.paid`: para invoice de assinatura ZylaraAI, cria `purchases.kind='subscription'` (`billing_reason` `subscription_create` ou `subscription_cycle`), credita `credits_micros` no ledger (`kind='subscription_grant'`, `idempotency_key = purchase:<purchaseId>`) e atualiza `current_period_start/end`. A fatura é deduplicada por `stripe_invoice_hash` (índice único parcial em `purchases`), então repetição do mesmo invoice é idempotente. Para planos com `maxMembers`, a mesma transação cria/atualiza o `teams` do owner (`owner_user_id`, `plan_id`, `max_members`, `subscription_id`, `status='active'`); o acesso dos membros só fica ativo enquanto a assinatura vinculada estiver `active` ou `trialing`.
- `customer.subscription.updated` / `customer.subscription.deleted`: atualizam `status`, `current_period_start/end` e `cancel_at_period_end`; `invoice.payment_failed` atualiza o status da assinatura.
- `checkout.session.async_payment_succeeded`: credita; `checkout.session.async_payment_failed`: marca `failed`.
- `charge.refunded`: calcula o delta de `amount_refunded`, reverte créditos proporcionalmente sobre `purchases.credits_micros` (arredondamento meio-para-cima) com chave `refund:<chargeId>:<amount_refunded>`; saldo pode ficar negativo e bloqueia novas requisições.
- `charge.dispute.created`: consulta o charge no Stripe se necessário, debita proporcionalmente (`dispute:<disputeId>`), marca `disputed`; `charge.dispute.closed` com `status=won` re-credita (`dispute_won:<disputeId>`), `lost` mantém o débito.
- `stripe_events` deduplica por `event_id`; o webhook responde `200` para duplicatas e `500` para falhas temporárias (Stripe reenvia).

## 4. Modelos e inferência

### `GET /v1/models` (API key)

Retorna apenas modelos habilitados com preço sincronizado:
```json
{
  "object": "list",
  "data": [{
    "id": "claude-opus-5-5", "name": "Claude Opus 5.5", "family": "claude",
    "protocols": ["anthropic"], "reasoning": true, "reasoningOptions": [{"type":"effort","values":["low","high"]}],
    "attachment": true, "modalities": {"input":["text","image","pdf"],"output":["text"]},
    "contextWindow": 200000, "maxOutput": 64000,
    "cost": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25},
    "description": null, "tags": [], "status": "stable", "upstreamProvider": "anthropic"
  }]
}
```
Cada modelo só aceita os protocolos listados em `protocols`. O id público é o id retornado pela API; o gateway mapeia para `upstream_model` internamente. Se o catálogo nunca foi sincronizado → `503 {"error":{"code":"catalog_not_ready",…}}`.

Provedores upstream podem ser desativados em `config/upstreams.toml` (`enabled = false`; por padrão `moonshot` está desativado). Os modelos já sincronizados desses provedores continuam em `GET /v1/models`, porém com `status: "disabled"` (os clientes devem exibi-los como desativados e impedir a seleção). O sync de catálogo e de preços ignora provedores desativados. No upstream `openai` só entram modelos GPT 5.5 ou mais recentes; no `google`, só Gemini 4 ou mais recentes (aliases datados e modelos de imagem/áudio ficam de fora).

A lista de modelos (disponibilidade) vem da API oficial de modelos de cada upstream; preços e capacidades vêm do catálogo público **models.dev** — o mesmo usado pelo app para os provedores — com fallback para `cost`/`pricing` inline da resposta oficial. Um modelo só aparece quando tem preço resolvido.

### Rotas de inferência (API key, streaming SSE e não-streaming)

| Protocolo | Rota | Observações |
| --- | --- | --- |
| `openai-chat` | `POST /v1/chat/completions` | Em streaming o gateway injeta `stream_options.include_usage=true`; corpo é repassado com `model` e limite de saída ajustados |
| `openai-responses` | `POST /v1/responses` | `max_output_tokens` limitado ao saldo; usage em `response.completed` |
| `anthropic` | `POST /v1/messages` | `max_tokens` limitado (respeitando `thinking.budget_tokens`); upstream recebe `x-api-key` + `anthropic-version` |
| `google` | `POST /v1beta/models/{model}:streamGenerateContent` e `:generateContent` | `model` vem do path; upstream recebe `x-goog-api-key`; streaming força `?alt=sse` |

O cliente envia o corpo no protocolo nativo; o gateway escolhe o upstream pelo modelo, valida o protocolo, reserva créditos e repassa o stream **sem alterar os eventos**. O uso é extraído por um tee:

- OpenAI Chat: `usage.prompt_tokens` (inclui `prompt_tokens_details.cached_tokens`/`prompt_cache_hit_tokens`), `completion_tokens`.
- Responses: `response.usage.input_tokens` / `output_tokens` / `input_tokens_details.cached_tokens`.
- Anthropic: `message_start.message.usage` (input, cache_creation, cache_read) + `message_delta.usage.output_tokens` (cumulativo).
- Google: `usageMetadata` (prompt, cached, candidates + thoughts).

Se o upstream terminar sem usage, o gateway estima (input estimado + bytes do stream / 4) e marca `usage_estimated=true`. Desconexão do cliente cancela o upstream e liquida com o uso parcial/estimado; o hold nunca fica pendurado.

### Preflight, hold e liquidação

1. `estimativa de input` conservadora (texto/3; imagem/PDF = 1.600 tokens fixos).
2. `spendable = min(balance - holds, monthly_limit - monthly_spent - monthly_holds, member_limit - member_spent - member_holds)` em micro-créditos; para membro ativo de time Business, `billing_user_id` é o owner e o limite individual vem de `team_members.monthly_limit_credits_micros`.
3. `plan_request` calcula o limite de saída máximo que o saldo cobre, respeitando o mínimo (orçamento de thinking + 1 no Anthropic; `thinkingBudget` no Google). Se o mínimo não couber → `402` (`insufficient_credits`, `quota_exceeded` ou `member_quota_exceeded`). O modelo precisa estar na allowlist do time ativo; caso contrário → `403 model_not_allowed` (também filtrado em `/v1/models`).
4. Transação com lock da carteira do `billing_user_id` cria o hold (`credit_holds`, TTL `HOLD_TTL_SECS`, padrão 35 min) em micro-créditos arredondados para cima, registrando ator (`user_id`) e pagador (`billing_user_id`).
5. Na liquidação, o custo real é calculado pelo `price_snapshot` (tiers por contexto aplicados quando `input + cache_read + cache_write > size`) em micro-USD de custo do provedor, convertido para micro-créditos a `creditValueMicroUsd` (930 micro-USD por crédito), o hold é capturado, a carteira do owner é debitada e `usage_records` (`cost_micro_usd` real + `cost_credits_micros` cobrado, `user_id` ator, `billing_user_id` pagador) + `credit_ledger` (`idempotency_key = usage:<requestId>`) são gravados na mesma transação. Repetir a liquidação não cobra duas vezes.
6. O saldo pode ficar levemente negativo se o custo real exceder o hold (p.ex. estimativa de input menor que o real), e novas requisições ficam bloqueadas até recarregar.

### Erros

Cada rota usa o envelope do seu protocolo, sempre com um código estável:

- OpenAI: `{"error":{"message":"…","type":"<code>","code":"<code>","param":null,"details"?:…}}`
- Anthropic: `{"type":"error","error":{"type":"<code>","code":"<code>","message":"…","details"?:…}}`
- Google: `{"error":{"code":<http>,"message":"…","status":"<code>","details"?:…}}`

Códigos: `invalid_api_key` (401), `insufficient_credits` (402, `details.requiredMicroCredits/availableMicroCredits`), `quota_exceeded` (402, `details.resetAt`), `member_quota_exceeded` (402, `details.resetAt`), `model_not_allowed` (403, modelo fora da allowlist do time), `invalid_request`/`bad_request` (400), `protocol_not_supported` (400), `model_not_found` (404), `model_unavailable` (404/503; também 503 quando o provedor upstream do modelo está desativado, sem abrir hold nem cobrar), `catalog_not_ready` (503), `rate_limited` (429), `request_too_large` (413), `upstream_unavailable` (502/504). Erros 4xx/5xx do upstream antes do stream liberam o hold e não custam créditos.

Limites: corpo de inferência até 25 MB; formulários web/OAuth até 64 KB; JSON de conta/billing até 256 KB; webhook Stripe até 2 MB; rate limit compartilhado em Postgres por API key (`INFERENCE_RPM`, padrão 120/min; `/v1/models` tem limite mais folgado), limite de concorrência (`INFERENCE_CONCURRENCY`, padrão 64), timeout total de resposta não-stream (`NON_STREAMING_TIMEOUT_SECS`, padrão 120 s), limite de 32 MB para respostas não-stream, `model` limitado a 200 caracteres e respostas de inferência com `Cache-Control: no-store`. Logs (console e `active_logs`) são estruturados e sanitizados: registram request id, método, path sem query string, status, latência, ator (`userId`/`apiKeyId`), `errorCode`, upstream/modelo e metadados de uso; IP e User-Agent só como hash. Nunca registram prompts, respostas, corpos, cookies, headers de autorização, query strings sensíveis, e-mails nem chaves; mensagens são redigidas/truncadas. `active_logs` tem retenção configurável (`ACTIVE_LOG_RETENTION_DAYS`, padrão 30 dias) e limpeza horária. Respostas sensíveis usam `Cache-Control: no-store`; páginas HTML enviam CSP, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer` e HSTS sob HTTPS.

## 5. Console administrativo privado (`/v1/admin/*`)

Autenticação em duas chaves geradas pelo servidor, separada de todo login de usuário. **Nunca** aceita `zyl_session`, Bearer OAuth ou API key; só o cookie host-only `__Host-zyl_admin` (dev `zyl_admin`). O console web fica em `/{locale}/admin` no LuminaSite e deve ser same-site da API (`PUBLIC_WEB_URL` ↔ `PUBLIC_API_URL`).

- **Enrollment/CLI**: `admin bootstrap --label <label> [--role owner|operator|read_only]` (default `owner`), `admin list` (mostra o papel), `admin rotate <id>` (preserva o papel), `admin revoke <id>` (recusa revogar o último owner ativo), `admin unlock <id>`. O bundle (K1 `zyl_adm_<prefixo>_<segredo>`, K2 TOTP e URI `otpauth://`) é exibido uma única vez — pelo CLI ou, para operadores criados pelo painel, apenas na resposta `201` de `POST /v1/admin/operators` (`Cache-Control: no-store`, `Pragma: no-cache`, nunca logado/auditado). K1 é guardada como hash Argon2id; K2 é cifrada com AES-256-GCM (AAD `admin_totp:{admin_id}`); `totp_last_step` bloqueia replay.
- **Login**: `POST /v1/admin/auth/login` `{accessKey, totpCode}` exige `Origin` igual a `PUBLIC_WEB_URL` e as duas chaves; erros retornam `401 invalid_admin_credentials` (mesmo para prefixo inexistente, com Argon2 dummy). Rate limit por IP e prefixo (5/15 min) e lockout persistido de 15 min; excesso retorna `429 rate_limited`. O cookie usa `HttpOnly; SameSite=Strict; Path=/` (+ `Secure` sob HTTPS), idle de 15 min e absoluto de 8 h.
- **Sessão/CSRF**: `GET /v1/admin/auth/session` devolve `admin` (com `role`), `csrfToken`, `idleExpiresAt`, `absoluteExpiresAt`, `reauthAt/reauthValidUntil`, `serverTime` e limites. Toda mutação exige `Origin` do site + `x-zylara-admin-csrf` (SHA-256 de contexto sobre o token da sessão). `POST /v1/admin/auth/reauth` revalida K1+TOTP novo e renova `reauth_at` por 5 min para ações críticas. `POST /v1/admin/auth/logout` revoga a sessão e envia `Clear-Site-Data`; `GET /v1/admin/auth/sessions` e `DELETE /v1/admin/auth/sessions/{id}` gerenciam sessões do operador.
- **Papéis (RBAC)**: `admin_users.role` ∈ `owner`, `operator`, `read_only`; `AdminView.role` aparece em login/session/reauth e o papel é relido do banco em toda requisição (mudança vale imediatamente, inclusive em sessões existentes). Matriz: **read_only** só faz GETs admin e autoatendimento (`POST auth/reauth`, `POST auth/logout`, `DELETE auth/sessions/{id}` da própria sessão); **operator** pode adicionalmente `PATCH /users/{id}/status`, `POST /users/{id}/revoke-sessions`, `POST /users/{id}/revoke-api-keys`, `PATCH /api-keys/{id}`, `POST /api-keys/{id}/revoke`, `PATCH /models/availability`, `PATCH /providers/availability`, `POST /monitoring/evaluate` e `POST /monitoring/alerts/{rule_key}/acknowledge`; **owner** pode tudo, incluindo `DELETE /users/{id}`, `POST /users/{id}/credits/adjust`, `PATCH /users/{id}/quota`, mutações de chaves de provedores e gestão de operadores. Rota/negada sem papel suficiente → `403 admin_role_forbidden`; nenhuma rota mutante de negócio é permitida a `read_only`.
- **Operadores (owner-only)**: `GET /v1/admin/operators` lista `{items: [{id, label, role, status: "active"|"revoked", createdAt, updatedAt, lastLoginAt, lockedUntil, activeSessions, current}]}` sem segredos; `POST /v1/admin/operators` `{label, role}` → `201 {operator, credentials: {accessKey, totpSecret, otpauthUri}}` (bundle único, `Cache-Control: no-store`/`Pragma: no-cache`; limite dedicado de 5 criações/15 min por owner além do `MUTATION_RPM`); `PATCH /v1/admin/operators/{id}` `{label?, role?}` (mudança de papel de outro operador revoga as sessões do alvo; auto-rebaixamento permitido somente se houver outro owner ativo e mantém a sessão atual com o novo papel lido do banco); `POST /v1/admin/operators/{id}/revoke` `{reason?}` (revoga operador + sessões; bloqueia auto-revogação e último owner); `POST /v1/admin/operators/{id}/revoke-sessions` (bloqueia auto-revogação de sessões). Todas as mutações exigem cookie admin + Origin/CSRF + `reauth_at` recente + rate limit, usam advisory lock transacional `ADMIN_OWNERS_LOCK_KEY` com revalidação do ator owner no banco, e auditam `admin.operator.created|updated|role_changed|revoked|sessions_revoked` (`target_type="admin_user"`, sem K1/TOTP/URI). Erros: `operator_not_found` (404), `operator_revoked` (409), `last_owner_required` (409), `cannot_modify_self` (409), `invalid_role`/`invalid_operator_label` (400).
- **Rede opcional**: `ADMIN_ALLOWED_CIDRS` (vazio libera qualquer IP). Fora das redes, `/v1/admin/*` responde `404 not_found` antes da autenticação; requer `TRUSTED_PROXY_CIDRS` correto atrás de proxy.
- **Visão geral**: `GET /v1/admin/overview` → totais de usuários, créditos, chaves, modelos efetivos, sessões, últimos cadastros e auditoria.
- **Usuários**: `GET /v1/admin/users?query=&status=&verified=&page=&perPage=` (busca exata por e-mail ou UUID; e-mail mascarado na lista), `GET /v1/admin/users/{id}` (perfil, carteira, cota, uso 30d, chaves e sessões; audita `admin.user.viewed`), `PATCH /v1/admin/users/{id}/status` `{status:"active"|"suspended", reason}` (suspender revoga sessões/tokens OAuth), `POST /v1/admin/users/{id}/revoke-sessions`, `POST /v1/admin/users/{id}/revoke-api-keys`, `DELETE /v1/admin/users/{id}` `{reason, confirmEmail}` (exige reautenticação recente e reutiliza a anonimização do autoatendimento).
- **Créditos**: `GET /v1/admin/users/{id}/ledger?beforeId=&limit=`, `POST /v1/admin/users/{id}/credits/adjust` `{amountMicroCredits, reason, idempotencyKey}` (reautenticação recente; `idempotencyKey` 16–64 `[A-Za-z0-9_-]`; ledger `kind="admin_adjustment"` com `admin-adjust:<idempotencyKey>`; repetição idempotente devolve `applied:false`; débito não pode deixar `saldo - holds` negativo → `409 insufficient_available_credits`; mesma chave com outro alvo → `409 idempotency_conflict`), `PATCH /v1/admin/users/{id}/quota` `{monthlyLimitMicroCredits?, lowBalanceThresholdMicroCredits?}`.
- **API keys (sem acesso ao segredo)**: `GET /v1/admin/api-keys?query=&status=&userId=&page=&perPage=` lista metadados de todas as chaves (busca por nome/prefixo/últimos 4, UUID da chave/usuário ou e-mail exato; status `active`, `disabled`, `expired`, `revoked`; sem `key_hash` ou segredo), `GET /v1/admin/api-keys/{id}` devolve detalhe + uso do período + 30 dias e audita `admin.api_key.viewed`, `PATCH /v1/admin/api-keys/{id}` `{name?, enabled?, expiresAt?, usageLimitMicroCredits?, usageLimitPeriod?, reason}` (renomeia, desativa/reativa, altera/remove expiração e define limite de gasto por período `daily`, `monthly` ou `total`; `null` remove expiração/limite; exige reautenticação recente; chave revogada → `409 api_key_revoked`), `POST /v1/admin/api-keys/{id}/revoke` `{reason}` (revogação permanente e irreversível; exige reautenticação recente). Nenhum endpoint aceita ou devolve o segredo completo; só prefixo e últimos 4 caracteres. Chave desativada falha na autenticação com `403 api_key_disabled`; cota de gasto atingida bloqueia inferência com `402 api_key_limit_exceeded` antes de qualquer hold (veja detalhes `limitMicroCredits`, `spentMicroCredits`, `period`, `resetAt`); `/v1/models` continua exigindo a chave ativa mas não consome o limite. Ações de auditoria: `admin.api_key.viewed`, `admin.api_key.updated`, `admin.api_key.disabled`, `admin.api_key.enabled`, `admin.api_key.revoked`.
- **Monitoramento e alertas**: `GET /v1/admin/monitoring?range=24h|7d` devolve `{generatedAt, range, rangeStart, bucket, health, jobs, traffic, credits, alerts}` sem PII/segredos. `health` reutiliza o mesmo cálculo do `/healthz`; `jobs` traz sync (catálogo/preços com `nextRunAt`), fila `stripe_events` (pendentes, processando, presos >10 min, falhas em 24 h, mais antigo), `credit_holds` (ativos, expirando, expirados) e cleanup; `traffic` agrega access logs de `active_logs` nas rotas de inferência (requisições, erros 4xx/5xx, códigos de erro, latência p50/p95/p99, série por hora/dia) + `usage_records` (custo, tokens, TTFT p95, top modelos/provedores); `credits` traz saldos, gasto em 1 h/24 h/7 d/30 d, burn rate médio de 7 d, runway estimado, compras pagas no período, série e conciliação carteira × extrato (`wallets.balance_credits_micros` vs último `credit_ledger.balance_after_credits_micros`), tudo em micro-créditos. `POST /v1/admin/monitoring/evaluate` força uma avaliação e devolve `{ok, alertsOpen, notificationsSent}`; `POST /v1/admin/monitoring/alerts/{rule_key}/acknowledge` reconhece um alerta aberto (idempotente em `acknowledged`; inexistente/resolvido → `404 alert_not_found`; audita `admin.monitoring.alert_acknowledged`). Ambos exigem cookie admin + Origin/CSRF e rate limit de mutação. O motor em background (`MONITORING_EVAL_INTERVAL_SECS`, padrão 60 s) avalia 8 regras fixas: `stripe_events_unhealthy`, `sync_catalog_unhealthy`, `sync_prices_unhealthy`, `cleanup_unhealthy`, `inference_5xx_rate_high` (≥20 req e ≥5% 5xx em 15 min), `credit_holds_stale` (held expirado há >1 h), `wallet_ledger_mismatch` e `admin_login_failures_high` (≥5 em 15 min). Alertas persistem em `monitoring_alert_state` (`open`/`acknowledged`/`resolved`); notificações opcionais por `MONITORING_ALERT_EMAILS` (SMTP, até 10 destinatários) e `MONITORING_ALERT_WEBHOOK_URL` (JSON, HTTPS em produção) respeitam `MONITORING_ALERT_COOLDOWN_SECS` (padrão 1800 s), não repetem após reconhecimento e nunca incluem e-mails/chaves/prompts/URLs.
- **Desempenho e servidor**: `GET /v1/admin/performance?range=1h|24h|7d` (padrão `1h`; buckets de 60 s, 15 min e 1 h; 60/96/168 pontos) devolve `{generatedAt, range, rangeStart, bucketSecs, bucketCount, host, app}` sem PII/segredos. `host` traz `configured`, `latest` (CPU %, load 1/5/15, memória, swap, disco raiz, taxas de disco/rede, uptime, idade e flag `stale`) e a série agregada por bucket; as amostras são coletadas pelo worker interno a partir de `HOST_METRICS_URL` (node_exporter na rede interna, sem porta pública) e persistidas em `monitoring_host_samples` com contadores brutos para sobreviver a reinícios da API. `app` traz resumo, série por bucket e top 10 modelos: requisições/falhas/5xx e latências p95/avg de `active_logs` nas rotas de inferência; tokens (entrada, saída, cache read/write), custo, custo por 1k tokens, cache hit e tokens/s de saída concluídos de `usage_records`. Sem `HOST_METRICS_URL`, `host.configured=false` e `app` continua disponível; intervalo/amostragem do host são validados (`invalid_filter` para período inválido).
- **Pool de chaves de provedores**: `GET /v1/admin/providers` devolve `{generatedAt, limits, providers}` sem PII/segredos; `limits` traz `inferenceConcurrency`, `inferenceRpmPerKey`, `dbPoolMaxConnections` e `maxKeysPerUpstream` (20). Cada provedor lista chaves não revogadas `{id, upstream, label, source: "admin"|"env", keyPrefix, lastFour, status: "active"|"disabled", createdAt, createdByLabel, lastUsedAt, lastSuccessAt, lastErrorAt, lastErrorCode, consecutiveFailures, cooldownUntil, coolingDown}` e contagens `{active, ready, coolingDown, disabled}`; o segredo nunca é devolvido. `POST /v1/admin/providers/{upstream}/keys` `{label, secret}` (201; segredo 8–512 chars ASCII imprimível sem espaços; até 20 chaves não revogadas; duplicata → `409 provider_key_duplicate`; limite → `409 provider_key_limit_reached`; inválido → `400 invalid_provider_key`) criptografa em AES-256-GCM (AAD por linha) e guarda só prefixo/últimos 4 + fingerprint HMAC; `PATCH …/{id}` `{label?, enabled?}` renomeia/desativa/reativa (reativar limpa falhas/cooldown); `DELETE …/{id}` revoga (idempotente em revogada; apaga `secret_enc`, mantém fingerprint para bloquear reimportação/duplicidade). Todas as mutações exigem cookie admin + Origin/CSRF + reautenticação recente + rate limit de mutação e auditam `admin.provider_key.created|updated|disabled|enabled|revoked` sem segredo. Chaves de ambiente (`OPENAI_API_KEY` etc.) são importadas idempotentemente como `source="env"` e podem ser desativadas/revogadas como as demais. O pool faz rodízio por provedor; na inferência há até 4 tentativas com chaves distintas apenas para `429/401/402/403` antes do stream (`429` respeita `Retry-After` ou backoff 30 s→600 s; `401/402/403` → cooldown 300 s), sem retry em erro de rede/timeout/5xx/4xx de cliente para evitar cobrança dupla; se todas as chaves estiverem em cooldown → `429 rate_limited` com `details.retryAfterSecs`; sem chave → `503 model_unavailable`. O sync de catálogo também usa o pool e tenta a próxima chave em falha de fetch.
- **Modelos/provedores**: `GET /v1/admin/models` (flags `catalogEnabled`, `adminEnabled`, `priced`, `effectiveEnabled` e último sync), `PATCH /v1/admin/models/availability` `{publicId, enabled, reason?}` (grava `upstream_models.admin_enabled`, preservado pelo sync diário), `PATCH /v1/admin/providers/availability` `{upstream, enabled, reason?}` (upsert em `upstream_admin_state`). Modelo desativado some de `GET /v1/models` e retorna `404 model_not_found`; provedor desativado aparece com `status:"disabled"` e a inferência retorna `503 model_unavailable`. Provedor desligado em `upstreams.toml` não pode ser reativado pela API (`409 provider_disabled_in_config`).
- **Auditoria**: `GET /v1/admin/audit?page=&perPage=&action=&adminId=` lê `admin_audit_log` (append-only); ações críticas gravam a auditoria na mesma transação da mutação. Metadados são sanitizados e nunca incluem chaves, TOTP, e-mails ou prompts.
- **Erros estáveis**: `invalid_admin_credentials`, `admin_session_invalid`, `admin_reauth_required`, `admin_origin_forbidden`, `invalid_admin_csrf`, `rate_limited`, `invalid_reason`, `invalid_confirmation`, `invalid_adjustment`, `invalid_idempotency_key`, `invalid_filter`, `invalid_quota`, `invalid_name`, `invalid_expiry`, `invalid_usage_limit`, `invalid_update`, `api_key_not_found`, `api_key_revoked`, `alert_not_found`, `user_not_found`, `user_deleted`, `insufficient_available_credits`, `idempotency_conflict`, `model_not_found`, `provider_not_configured`, `provider_disabled_in_config`, `provider_key_not_found`, `provider_key_duplicate`, `provider_key_limit_reached`, `invalid_provider_key`, `admin_role_forbidden`, `operator_not_found`, `operator_revoked`, `last_owner_required`, `cannot_modify_self`, `invalid_role`, `invalid_operator_label`, `session_not_found`. Respostas são `Cache-Control: no-store`. Erros de inferência da chave: `invalid_api_key`, `api_key_disabled`, `api_key_limit_exceeded`.

Variáveis: `ADMIN_LOGIN_MAX_ATTEMPTS` (5), `ADMIN_LOGIN_WINDOW_SECS` (900), `ADMIN_LOCKOUT_SECS` (900), `ADMIN_SESSION_IDLE_SECS` (900), `ADMIN_SESSION_ABSOLUTE_SECS` (28800), `ADMIN_REAUTH_SECS` (300), `ADMIN_ALLOWED_CIDRS` (vazio). Validação: `reauth <= idle <= absolute <= 24 h` e todos os números positivos. Monitoramento: `MONITORING_EVAL_INTERVAL_SECS` (60; 15–3600), `MONITORING_ALERT_COOLDOWN_SECS` (1800; 60–86400 e ≥ intervalo), `MONITORING_ALERT_EMAILS` (CSV, até 10), `MONITORING_ALERT_WEBHOOK_URL` (opcional; https em produção, sem credenciais na URL). Métricas do host: `HOST_METRICS_URL` (opcional; ex.: `http://node-exporter:9100/metrics` na rede interna, http/https sem credenciais), `HOST_METRICS_INTERVAL_SECS` (10; 10–3600), `HOST_METRICS_RETENTION_DAYS` (30; 1–365). Capacidade: `INFERENCE_CONCURRENCY` (padrão 64; produção usa 128 no compose), `DB_POOL_MAX_CONNECTIONS` (padrão 32; 5–80), `INFERENCE_RPM` (120 por API key de cliente, inalterado). Em múltiplas instâncias, o coordenador usa advisory lock do Postgres para que apenas o líder execute sync, monitoramento e métricas do host; o cleanup roda em todas (idempotente).

## 6. Health

`GET /healthz` — público, sem autenticação, somente leitura, sem parâmetros de entrada e sem efeitos colaterais. Retorna JSON (camelCase) com uma allowlist de dados de saúde:

```json
{
  "status": "ok",
  "service": "zylara-api",
  "version": "0.1.0",
  "environment": "production",
  "timestamp": "2026-01-01T12:00:00Z",
  "startedAt": "2026-01-01T10:00:00Z",
  "uptimeSeconds": 7200,
  "db": "ok",
  "checks": {
    "database": {"status": "ok", "latencyMs": 1, "pool": {"size": 10, "idle": 9, "max": 10}},
    "migrations": {"status": "ok"},
    "catalog": {"status": "ok", "modelsEnabled": 42, "modelsPriced": 42},
    "sync": {
      "status": "ok",
      "catalog": {"status": "ok", "lastRunStatus": "ok", "lastFinishedAt": "…", "lastSuccessAt": "…"},
      "prices": {"status": "ok", "lastRunStatus": "ok", "lastFinishedAt": "…", "lastSuccessAt": "…"}
    },
    "cleanup": {"status": "ok", "lastRunAt": "…"},
    "inference": {"status": "ok", "availableSlots": 64, "concurrencyLimit": 64}
  }
}
```

- `status` geral: `ok` ou `degraded`. HTTP `200` para `ok`/`degraded`; **HTTP `503` somente** quando `checks.database.status != "ok"` ou `checks.migrations.status != "ok"` (nesse caso `status:"degraded"` e `db:"unavailable"`).
- Checks: `database` (`ok|unavailable` + latência e pool), `migrations` (`ok|pending|unavailable`), `catalog` (`ok|not_ready|unavailable` + contagens), `sync.catalog`/`sync.prices` (`ok|failed|stale|never|unavailable`; `stale` após 36 h sem sucesso), `cleanup` (`ok|pending|degraded`; `degraded` se falhou ou está sem execução há mais de 2 h), `inference` (`ok` + slots disponíveis/limite).
- `status` geral fica `degraded` para banco/migrations fora de `ok`, catálogo `not_ready`/`unavailable`, sync `degraded`/`unavailable` ou cleanup `degraded`; `never`/`pending` são neutros (primeiro boot/sem upstreams).
- Segurança do endpoint público: ignora query string, corpo e cookies; sem autenticação; apenas checks internos read-only (sem chamadas a Stripe/Google/SMTP/upstreams); timeout total de 2 s; cache interno de 2 s; rate limit por IP (hash) `HEALTH_RPM` (padrão 120/min; `0` desativa; excedeu → `429` + `Retry-After`); `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow` e os headers de segurança globais. Nunca devolve mensagens de erro, SQL, DSN, variáveis de ambiente, segredos, URLs internas, flags de configuração ou dados de usuários — detalhes ficam somente nos logs/`active_logs`.
- Compatibilidade: mantém `status` e `db`; `status` pode ser `degraded` também por catálogo/sync/cleanup (consumidores devem usar o HTTP status + `checks`).
