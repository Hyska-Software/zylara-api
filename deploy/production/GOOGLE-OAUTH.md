# Login com Google — configuração do OAuth (`api.zylara.dev`)

Passo a passo para habilitar o botão **Continuar com Google** em
`https://api.zylara.dev/login` (login OIDC usando o Client ID/Secret do Google).

## Links

| O que é | URL |
| --- | --- |
| Google Cloud Console | https://console.cloud.google.com/ |
| Criar projeto | https://console.cloud.google.com/projectcreate |
| Tela de consentimento OAuth | https://console.cloud.google.com/apis/credentials/consent |
| Credenciais (Client ID/Secret) | https://console.cloud.google.com/apis/credentials |
| Conta Google (senha de app p/ SMTP) | https://myaccount.google.com/apppasswords |
| Página de login da API | https://api.zylara.dev/login |

## 1. Branding (Google Auth Platform → Branding)

Valores para preencher a tela de **Branding** (a tela de consentimento):

| Campo | Valor |
| --- | --- |
| Nome do app / App name | `ZylaraAI` |
| E-mail de suporte do usuário | `hyskasoftware@gmail.com` |
| Logo do app | `deploy/production/google-oauth-logo-120.png` (PNG quadrado 120x120 px, 6,7 KB — limite: 1 MB, JPG/PNG/BMP). Há também `google-oauth-logo-256.png` (256x256, 15,4 KB) para outros usos. |
| Página inicial do aplicativo | `https://www.zylara.dev` |
| Link da Política de Privacidade | `https://www.zylara.dev/privacy` |
| Link dos Termos de Serviço | `https://www.zylara.dev/terms` |
| Domínios autorizados | `zylara.dev` (cobre `www.zylara.dev` e `api.zylara.dev`) |
| Dados de contato do desenvolvedor | `hyskasoftware@gmail.com` |
| Público-alvo / User type | Externo (External) |

Observação: o domínio canônico do site é `www.zylara.dev` (`zylara.dev` responde
308 para `www.zylara.dev`); as páginas `/privacy` e `/terms` respondem 200.

## 1.1. Tela de consentimento OAuth (Público-alvo e escopos)

Em **Google Auth Platform → Branding / Público-alvo** (ou "Tela de consentimento OAuth"):

- **Tipo de usuário / Audience**: Externo (External)
- **Nome do app**: `ZylaraAI`
- **E-mail de suporte**: `hyskasoftware@gmail.com`
- **Dados de contato do desenvolvedor**: `hyskasoftware@gmail.com`
- **Escopos**: `openid`, `email`, `profile` (são os únicos usados pela API)
- **Usuários de teste**: enquanto o app estiver em **Testing**, adicione as contas
  Google que vão entrar (ex.: `hyskasoftware@gmail.com`); ou clique em
  **Publicar app** para liberar qualquer conta Google.

## 2. Client ID OAuth (Web)

1. Abra **Credenciais** → **Criar credenciais** → **ID do cliente OAuth**.
2. **Tipo de aplicativo**: Aplicativo da Web.
3. **Nome**: `ZylaraAI API`.
4. **Origens JavaScript autorizadas** (opcional): `https://api.zylara.dev`.
5. **URIs de redirecionamento autorizados** — precisa ser exatamente:
   `https://api.zylara.dev/auth/google/callback`
   (sem barra final, sem `localhost`, sem porta).
6. Clique em **Criar** e copie:
   - **Client ID** (termina em `.apps.googleusercontent.com`)
   - **Client Secret** (começa com `GOCSPX-`)

## 3. Variáveis no servidor

Edite `/opt/zylara-api/.env` (root, `chmod 600`):

```env
GOOGLE_CLIENT_ID=cole-o-client-id-aqui
GOOGLE_CLIENT_SECRET=cole-o-client-secret-aqui
# Opcional: o padrão da API já é https://api.zylara.dev/auth/google/callback
# GOOGLE_REDIRECT_URL=https://api.zylara.dev/auth/google/callback
```

Aplique (recria o container `api` lendo o `.env`; não mexe no banco):

```bash
cd /opt/zylara-api
docker compose -f docker-compose.prod.yml up -d
```

## 4. Verificação

- Abra `https://api.zylara.dev/login` → o botão **Continuar com Google** só aparece
  quando `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` estão preenchidos.
- Faça login com uma conta de teste (se o app estiver em Testing) e conclua o
  consentimento; a API valida `state`, `nonce`, PKCE e o ID token via JWKS
  (`iss`, `aud`, `exp`, `email_verified`) e cria/vincula a conta pelo e-mail
  verificado.
- Logs: `docker compose -f docker-compose.prod.yml logs api --tail 50`.
- `GET https://api.zylara.dev/healthz` não muda (Google é opcional).

## Erros comuns

| Erro | Causa / correção |
| --- | --- |
| `redirect_uri_mismatch` | A URI cadastrada não é exatamente `https://api.zylara.dev/auth/google/callback`. |
| `access_denied` | App em Testing e a conta não está em Test users, ou o usuário cancelou. |
| `invalid_client` | Client ID/Secret errados ou com espaço no `.env`; corrija e recrie o container `api`. |
| Botão não aparece | `GOOGLE_CLIENT_ID`/`GOOGLE_CLIENT_SECRET` ausentes no container; confira o `.env` e `docker compose ... up -d`. |
| `email_verified=false` | A conta Google precisa ter o e-mail verificado; a API recusa. |
