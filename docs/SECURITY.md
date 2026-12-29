# Segurança operacional do zylara-api

Este documento complementa `docs/API.md` e `README.md` com o modelo de retenção,
rotação de chaves, resposta a incidentes e checklist de produção.

## 1. Dados armazenados e criptografia

- **Cifrados com AES-256-GCM**: `users.email_enc`, `users.name_enc`,
  `users.stripe_customer_id_enc`, `user_identities.email_enc`,
  `oauth_login_states.code_verifier_enc`.
- **Blind index HMAC-SHA-256** (não reversível): `users.email_hash`,
  `user_identities.subject_hash`, `users.stripe_customer_hash`,
  `purchases.stripe_checkout_session_hash`,
  `purchases.stripe_payment_intent_hash`.
- **Somente hash**: senhas (Argon2id), tokens de sessão/OAuth/e-mail (SHA-256),
  API keys (SHA-256 + prefixo + últimos 4).
- **Nunca persistidos**: prompts, respostas de inferência, streams, cabeçalhos
  de autorização, chaves de API em texto plano, dados de cartão (Stripe Checkout
  hospedado).
- **Logs operacionais (`active_logs`)**: o console e o Postgres recebem eventos
  estruturados sanitizados (request id, método, path sem query, status, latência,
  ator, `error_code`, upstream/modelo e metadados de uso). Nunca são persistidos
  prompts, respostas, corpos, cookies, headers de autorização, query strings,
  e-mails, tokens ou API keys; IP e User-Agent só como hash e segredos
  conhecidos são redigidos/truncados antes de console e banco.
- **Metadados**: uso guarda modelo, tokens, custo, latência e status; ledger
  guarda valores, referências e metadados operacionais sem IDs Stripe em claro.
- **Sessão do console do site**: o cookie `HttpOnly`/`SameSite=Lax` só é aceito
  nos endpoints de conta com CORS credenciado para as origens exatas de
  `PUBLIC_WEB_URL`/`PUBLIC_API_URL`; toda mutação com cookie exige `Origin`
  permitido **e** `x-zylara-csrf: 1`. Tokens Bearer do desktop não mudam.
- **Sessão/páginas web**: sob HTTPS apenas `__Host-zyl_session`,
  `__Host-zyl_csrf` e `__Host-zyl_oidc` são aceitos (fallback legado só em HTTP
  de desenvolvimento); POSTs de formulário exigem `Origin` igual à API ou
  `Sec-Fetch-Site: same-origin|none`; logout exige `x-zylara-csrf: 1`, expira
  também os nomes legados e envia `Clear-Site-Data`. CSP sem scripts
  (`default-src 'none'; script-src 'none'; ...`) e com `form-action 'self'
  <origem do site> http://127.0.0.1:* http://localhost:* http://[::1]:*`; HTML
  com `Cache-Control: no-store`, COOP/CORP `same-origin`, `X-Robots-Tag:
  noindex, nofollow` e `X-Permitted-Cross-Domain-Policies: none`. Limites de
  corpo: formulários/OAuth 64 KB, JSON de conta/billing 256 KB, webhook Stripe
  2 MB e inferência 25 MB.
- **Anti-abuso**: rate limits em Postgres com bucket derivado por HMAC keyed
  (`rate-limit-v2`), nunca SHA-256 puro de IP; `LOGIN_RPM` em login/signup/
  forgot/verify/reset/Google, `OAUTH_RPM` em `/oauth/token` e `/oauth/revoke`,
  `MUTATION_RPM` por usuário em API keys, cota, checkout e portal, e
  `INFERENCE_RPM` por API key. Reset valida o token antes do Argon2; recuperação
  de senha envia SMTP fora do caminho da resposta. Respostas 429 trazem
  `Retry-After`.
- **Billing**: webhooks Stripe validam metadados, moeda e `amount_subtotal`
  (fallback `amount_total`) contra a compra antes de creditar; divergências são
  registradas como `rejected:*` e auditadas. Sessões do Billing Portal usam
  idempotência única por requisição.
- **Times Business**: o pool é a carteira do owner; `credit_holds.billing_user_id`
  e `usage_records.billing_user_id` identificam o pagador, enquanto `user_id`
  permanece o ator. Só o owner gerencia membros, cotas mensais, nome e allowlist
  de modelos (`/v1/team*`, `account:write` + Origin/CSRF para cookie web); o
  membro só vê o próprio uso e pode sair do time. Membros só são adicionados
  por e-mail exato de conta ativa e verificada (sem enumeração: inexistente,
  suspensa, excluída ou não verificada devolve o mesmo `404 member_not_found`);
  o roster com e-mails é devolvido apenas ao owner; auditoria registra IDs e
  limites, nunca e-mail em claro. O time fica ativo apenas com assinatura
  vinculada `active`/`trialing` e plano com `maxMembers`; assentos são
  contados sob lock da linha do time (`team_members.user_id` único impede dois
  times por conta). O modelo escolhido é revalidado na allowlist em `/v1/models`
  e em toda inferência antes do hold (`403 model_not_allowed`), e a cota mensal
  do membro é aplicada dentro da transação de `open_hold`
  (`402 member_quota_exceeded`). Membro ativo não compra pacotes/planos
  (`409 team_member_cannot_purchase`) nem altera a própria cota
  (`403 member_quota_managed`).
- **Pós-quântico**: ver [`TLS-PQ.md`](TLS-PQ.md). AES-256-GCM, HMAC-SHA-256,
  Argon2id e tokens aleatórios de 256 bits continuam adequados no cenário
  pós-quântico; o ganho está no TLS 1.3 híbrido `X25519MLKEM768` dos clientes
  Rust e no terminador de borda.

O keyring aceita múltiplas chaves (`DATA_ENCRYPTION_KEYS`) e uma chave ativa
(`DATA_ENCRYPTION_ACTIVE_KEY_ID`). Valores antigos continuam legíveis pelas
chaves anteriores; rotação = adicionar nova chave, trocar a ativa, re-encryptar
os campos (ou aguardar reescrita) e remover a chave antiga só depois de
confirmar que não há ciphertexts usando-a (prefixo `v1:<key_id>:`).

### Console administrativo privado

- **Dois segredos independentes, gerados no servidor**: K1 (`zyl_adm_…`, 256 bits) só existe como hash Argon2id + prefixo de busca; K2 (TOTP SHA-1, 6 dígitos, 30 s, janela ±1) só existe como AES-256-GCM com AAD `admin_totp:{admin_id}`. O bundle inicial é exibido uma única vez pelo CLI `admin bootstrap`/`admin rotate` ou, para operadores criados pelo painel, apenas na resposta `201` de `POST /v1/admin/operators` (owner-only, `Cache-Control: no-store`/`Pragma: no-cache`, nunca em log/auditoria, mantido apenas em estado React em memória até ser fechado); não há recuperação online, e-mail ou reset.
- **Sem reutilização de credencial de usuário**: `/v1/admin/*` ignora `zyl_session`, Bearer OAuth e API keys; aceita apenas o cookie host-only `__Host-zyl_admin` (dev `zyl_admin`) com `HttpOnly; Secure; SameSite=Strict; Path=/`, idle de 15 min e absoluto de 8 h. O token é opaco (`zyl_adm_s_…`) e só o SHA-256 fica em `admin_sessions`. Login sem sessão e toda mutação exigem `Origin` igual a `PUBLIC_WEB_URL`; mutações exigem `x-zylara-admin-csrf` derivado do token da sessão.
- **Anti-força-bruta e replay**: 5 tentativas por IP e por prefixo em 15 min, bloqueio persistido em `admin_users.locked_until`; prefixo inexistente executa Argon2 dummy; `totp_last_step` só avança e rejeita código repetido; `admin_mutations` reaproveita `MUTATION_RPM`. Ajustes de crédito, exclusão, chaves de provedores e gestão de operadores exigem `reauth_at` recente (5 min) com novas duas chaves (cota é owner-only); a rotação de K1/K2 continua no CLI (`admin rotate`).
- **Papéis e gestão de operadores (RBAC)**: `admin_users.role` (`owner`, `operator`, `read_only`, default `owner` para linhas legadas) é lido do banco em toda requisição e aplicado por guards centralizados: `read_only` não tem nenhuma rota mutante de negócio (só GETs e autoatendimento CSRF-only de `reauth`/logout/sessão própria); `operator` não gerencia operadores, chaves de provedores, créditos, cotas nem exclusão de usuários; `owner` tem acesso completo. A gestão em `/admin/operators` é owner-only, exige reautenticação recente + Origin/CSRF + `MUTATION_RPM`, e a criação de operador tem limite dedicado (5/15 min por owner) com geração de bundle Argon2id fora do runtime async sob `password_semaphore`. Mutações usam transação com advisory lock `ADMIN_OWNERS_LOCK_KEY`, revalidação do ator como owner ativo no banco (proteção TOCTOU), bloqueio da linha alvo e guard do último owner ativo (também no CLI `admin revoke`); auto-revogação é bloqueada, auto-rebaixamento só é permitido com outro owner ativo, e mudança de papel de outro operador revoga as sessões do alvo. Auditoria transacional `admin.operator.created|updated|role_changed|revoked|sessions_revoked` não contém K1/TOTP/URI; tentativas negadas ficam no access log.
- **Gestão administrativa de API keys**: `/v1/admin/api-keys*` opera apenas metadados (prefixo, últimos 4, nome, expiração, status, limite de gasto e uso agregado). O segredo nunca é aceito em requisições, nunca é selecionado nas consultas administrativas e não existe em texto claro no banco (só SHA-256 + prefixo), então o operador não consegue exibir nem recuperar a chave. Desativação (`admin_disabled_at`) e expiração são checadas em `require_api_key` antes de qualquer cobrança; o limite de gasto (`usage_limit_credits_micros`/`usage_limit_period`: `daily`, `monthly` ou `total`, em UTC, em micro-créditos) é verificado em toda inferência antes do hold/upstream e retorna `402 api_key_limit_exceeded`. Revogação é permanente; alterações e revogações exigem reautenticação recente e geram auditoria transacional sem material de chave.
- **Monitoramento e alertas**: `/v1/admin/monitoring` só expõe agregados (contadores, latências, custos, status de jobs/alertas, IDs de modelos/provedores) e nunca e-mails, chaves, prompts, IPs ou URLs. Alertas e snapshots são `no-store`; o webhook opcional usa URL fornecida pelo operador (HTTPS em produção, sem credenciais embutidas, sem redirecionamentos, timeout de 10 s) e payload JSON fixo sem PII; e-mails usam o SMTP configurado e destinatários só da configuração do servidor. Falhas de envio são logadas sem URL/destinatário e tentadas novamente no próximo ciclo; reconhecimento de alerta exige CSRF/Origin, é idempotente e auditado (`admin.monitoring.alert_acknowledged`). `/v1/admin/performance` só devolve agregados do host/VPS e uso da aplicação: hostname, IPs, interfaces, devices e quaisquer labels do node_exporter não são armazenados nem expostos, e as consultas nunca retornam e-mails, chaves, prompts ou URLs. O `node-exporter` de produção fica apenas na rede interna `zylara`, sem portas publicadas, com `/proc`, `/sys` e `/` montados somente leitura; `HOST_METRICS_URL` é configuração do servidor (sem credenciais), nunca um parâmetro do cliente.
- **Pool de chaves de provedores**: `/v1/admin/providers*` gerencia credenciais dos provedores. O segredo só é aceito no `POST` de criação, cifrado em AES-256-GCM com AAD `upstream_api_keys:{id}:secret` usando o keyring da aplicação; a listagem e qualquer resposta trazem apenas prefixo (6 chars) e últimos 4, além de um fingerprint HMAC-SHA-256 (namespace `upstream-api-key`) usado para impedir duplicatas e reimportação após revogação. Chaves fornecidas por ambiente são importadas de forma idempotente como `source='env'` e passam a ser gerenciáveis (desativar/revogar não é sobrescrito por reinícios). Criar, renomear, desativar/reativar e revogar exigem cookie admin + Origin/CSRF + reautenticação recente + rate limit de mutação; cada ação gera auditoria transacional (`admin.provider_key.*`) com apenas `upstream`, `label`, `source`/`enabled`, sem segredo, prefixo ou últimos 4. Revogação apaga `secret_enc` (NULL) e mantém fingerprint/metadados para bloquear reuso do mesmo segredo. O pool em memória fica apenas no processo da API, é recarregado a cada 5 s ou imediatamente após mutações/falhas, e nunca loga segredos; falhas de decriptação são logadas só com `key_id`/upstream. Rodízio/failover só ocorre em rejeições explícitas do upstream antes do stream para evitar cobrança dupla; cooldowns são persistidos em `cooldown_until`.
- **Privacidade e rastreabilidade**: `ADMIN_ALLOWED_CIDRS` opcional esconde as rotas com `404` fora da rede; respostas `/v1/admin/*` são `no-store`; `/admin` no site tem `noindex`, `Disallow` e CSP com nonce; e-mails aparecem mascarados na lista; `admin_audit_log` é append-only, grava ações críticas na mesma transação e nunca recebe chaves, TOTP, e-mails ou prompts. O logout admin envia `Clear-Site-Data` no origin da API (também encerra `zyl_session` naquele navegador).
- **Rotação/incidente**: `admin rotate <id>` gera novo K1+K2 e revoga todas as sessões do admin; `admin revoke <id>` revoga o operador (recusa revogar o último owner ativo); `admin unlock <id>` limpa lockout. Operadores com papel `read_only`/`operator` podem ser criados, alterados ou revogados pelo owner em `/admin/operators`. Em incidente, revogue todos os admins, limpe `admin_sessions` via CLI/expiração e, se necessário, restrinja `ADMIN_ALLOWED_CIDRS`. Nunca coloque K1/K2 em tickets, logs ou no repositório.

## 2. Retenção

| Dado | Vida útil | Limpeza |
| --- | --- | --- |
| `browser_sessions` | 30 dias absolutos, 7 dias de inatividade | `cleanup_security_tables` (1×/h) após expiração + 7 dias |
| `admin_sessions` | 15 min de inatividade, 8 h absolutos | `cleanup_security_tables` remove expiradas/revogadas após 7 dias |
| `admin_audit_log` | retenção de auditoria (recomendado ≥ 1 ano) | política do operador; nunca guarda segredos/TOTP |
| `oauth_login_states` | 10 minutos | diária, após expiração + 1 dia |
| `oauth_codes` | 5 minutos | diária, após expiração + 1 dia |
| `email_tokens` | verificação 24 h; reset 1 h | após expiração + 7 dias |
| `rate_limit_buckets` | janela corrente | a cada hora |
| `oauth_access_tokens` | 15 minutos | expiração lógica; linha permanece para auditoria |
| `oauth_refresh_tokens` | 30 dias deslizantes por rotação | revogação lógica; família revogada em reuso/revoke/reset |
| `api_keys` | 365 dias por padrão; validade configurável pelo usuário (presets, data personalizada ou `NULL` = sem expiração) | revogação lógica; `expires_at` impede uso; chaves expiradas não podem ser reativadas |
| `usage_records`, `credit_ledger` | obrigação financeira/contratual | não apagar automaticamente; anonimizar apenas se exigido legalmente |
| `security_audit_log` | 1 ano (recomendado) | política do operador; IP/User-Agent apenas como hash |
| `active_logs` | `ACTIVE_LOG_RETENTION_DAYS` (padrão 30 dias) | `cleanup_active_logs` horário por `occurred_at`; sem corpos/segredos, IP/UA como hash |
| `stripe_events` | 180 dias (recomendado) | após processado; nunca apagar eventos `processing`/`failed` sem investigação |
| `monitoring_alert_state`, `monitoring_evaluation` | estado operacional (1 linha por regra + heartbeat) | sobrescrito pelo ciclo de monitoramento; sem PII/segredos |
| `monitoring_host_samples` | `HOST_METRICS_RETENTION_DAYS` (padrão 30 dias) | `cleanup_security_tables` horário por `collected_at`; apenas agregados/contadores do host, sem labels, IPs ou hostname |
| `upstream_api_keys` | enquanto o provedor existir (chaves revogadas ficam sem segredo) | revogação lógica limpa `secret_enc` e mantém fingerprint/metadados para bloquear reuso/reimportação; segredos ativos cifrados com o keyring da aplicação; nunca expor segredo em logs/auditoria |

Não há endpoint de exclusão/exportação de conta nesta versão; solicitações LGPD
devem ser tratadas pelo operador com backup e trilha de auditoria.

## 3. Produção: checklist de cutover

1. Backup verificado do Postgres (e teste de restauração).
2. `APP_ENV=production`; URLs públicas/Google/Stripe/upstreams/models.dev em
   HTTPS; `DATABASE_URL` com `sslmode=verify-full`; SMTP `starttls`/`tls`;
   `PUBLIC_WEB_URL` igual à origem canônica do LuminaSite (sem `www` divergente).
3. `DATA_ENCRYPTION_KEYS`, `DATA_ENCRYPTION_ACTIVE_KEY_ID` (obrigatório em
   produção) e `BLIND_INDEX_KEY` injetados por KMS/secret manager (nunca no
   banco ou no Git); keyring de desenvolvimento é recusado no boot.
   Configure também `LOGIN_RPM`, `INFERENCE_RPM`, `OAUTH_RPM` e `MUTATION_RPM`
   maiores que zero.
4. `TRUSTED_PROXY_CIDRS` apenas com os proxies reversos reais; proxy configurado
   para redigir query strings (`token`, `code`, `key`, `api_key`).
5. Deploy: migrations `0004_security.sql` e `0005_api_key_expiry.sql` rodam no
   boot. Executar `cargo run --bin backfill-encryption`, depois
   `cargo run --bin backfill-encryption -- --verify` e confirmar zero pendências.
6. Aplicar manualmente `migrations-manual/0006_drop_plaintext.sql` e confirmar
   que login, webhook, checkout, ledger e inferência continuam funcionando.
7. Configurar alertas para: picos de `401`/`429`, falhas de webhook,
   `status='failed'` em `stripe_events`, preços anômalos no sync, erros de
   decriptação e crescimento de `security_audit_log`.
8. Remover chaves de desenvolvimento e credenciais padrão do ambiente.
9. `GET /healthz` é público por design: monitore status HTTP/`checks`, mantenha
   `HEALTH_RPM` (padrão 120/min por IP) e não coloque segredos em respostas;
   detalhes de falha ficam nos logs e em `active_logs` (retenção padrão 30 dias).
10. Terminador TLS de borda com TLS 1.3 e grupo híbrido `X25519MLKEM768`
    habilitado (ver [`TLS-PQ.md`](TLS-PQ.md)); valide com `openssl s_client
    -tls1_3 -groups X25519MLKEM768` antes de abrir o tráfego.
11. `PUBLIC_WEB_URL`/`PUBLIC_API_URL` devem ser origens canônicas (sem path,
    query, fragmento ou userinfo) e `GOOGLE_REDIRECT_URL` exatamente
    `${PUBLIC_API_URL}/auth/google/callback`.

## 4. Rotação de segredos

- **Chaves de campo**: adicionar novo `key_id` ao keyring, definir
  `DATA_ENCRYPTION_ACTIVE_KEY_ID`, re-encryptar os campos sob demanda, verificar
  ausência de `v1:<old_key_id>:` e remover a chave antiga.
- **BLIND_INDEX_KEY**: trocar exige recalcular os índices cegos e migrar as
  buscas em janela de manutenção; não rotacionar sem plano de reindexação.
- **Stripe/Google/upstream/SMTP**: rotacionar no provedor e no secret manager,
  reiniciar a API e revogar credenciais antigas.
- **Tokens de sessão/OAuth/API keys**: revogar via reset de senha, família OAuth
  ou exclusão de API key; após incidente, revogar todas as chaves e sessões do
  usuário.
- **Credenciais administrativas**: `admin rotate <id>` emite novo K1+TOTP e
  revoga as sessões do operador; `admin revoke <id>` desativa o operador. Se o
  banco vazar, as sessões são só hash e o TOTP está cifrado pelo keyring; ainda
  assim rotacione K1/K2 e o keyring conforme o caso.

## 5. Resposta a incidentes

1. Isolar a instância comprometida e preservar logs/auditoria.
2. Rotacionar segredos de infraestrutura e chaves de criptografia se houver
   suspeita de acesso ao banco/backup.
3. Revogar sessões/refresh families/API keys afetados; forçar reset de senha.
4. Avaliar exposição de dados (campos cifrados vs. metadados) e notificar
   conforme LGPD/contratos.
5. Corrigir a causa, adicionar teste de regressão e revisar o checklist acima.

## 6. Itens fora do escopo desta versão

- DPoP/device binding para tokens do cliente desktop (bearer continua sendo o
  padrão; documentado como evolução recomendada).
- MFA/passkeys e gerenciamento de sessões/consentimentos pelo usuário final.
- Endpoints de exportação/exclusão de conta.
