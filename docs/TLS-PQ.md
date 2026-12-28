# TLS pós-quântico híbrido (X25519MLKEM768)

## Modelo de ameaça e camadas

- **Transporte (browser/desktop → API):** o TLS 1.3 híbrido combina X25519 e
  ML-KEM-768 (`X25519MLKEM768`). Um adversário que grave tráfego hoje e tenha
  computação quântica no futuro não consegue derivar a chave de sessão só com
  ECDH; peers antigos continuam negociando X25519/P-256 (fallback híbrido).
- **Dados em repouso:** AES-256-GCM (chaves de 256 bits), HMAC-SHA-256
  (blind index), Argon2id e tokens aleatórios de 256 bits já oferecem cerca de
  128 bits de segurança sob o algoritmo de Grover. Não há troca de chaves
  assimétrica nesses campos; **não** adicione ML-KEM caseiro na aplicação.
- **Fora do controle do código:** assinaturas OIDC do Google (RS256) e webhooks
  Stripe (HMAC-SHA-256) seguem os contratos dos provedores; TLS de SMTP e
  Postgres depende das bibliotecas/terminadores atuais e fica como item de
  acompanhamento.

## Clientes Rust

`zylara-api` (`src/state.rs::pq_tls_config`) e `ChatTauri`
(`src-tauri/src/zylara/client.rs::zylara_tls_config`) usam `rustls` com o
provider `aws_lc_rs` e a feature `prefer-post-quantum`, raízes webpki e
`X25519MLKEM768` como grupo preferencial. Testes unitários verificam que
`DEFAULT_KX_GROUPS` contém o grupo híbrido.

- `zylara-api`: `reqwest` usa `rustls-tls-webpki-roots-no-provider`; o mesmo
  builder atende Google, Stripe, upstreams, models.dev e webhooks. O Dockerfile
  de build instala `cmake` e `clang` para compilar `aws-lc-rs`.
- `ChatTauri`: cliente dedicado `zylara_http_client()` com TLS híbrido, sem
  redirects e usado em login, refresh, API e billing. O build nativo no Windows
  exige `LIBCLANG_PATH` e CMake (ver `scripts/native-build-env.mjs`).

## Terminador de borda

O binário `zylara-api` escuta HTTP em `127.0.0.1:8080`/rede interna e **não**
termina TLS. O proxy reverso precisa:

1. Terminar TLS 1.3 (e 1.2 apenas se necessário para clientes antigos) com
   certificado válido e HSTS já enviado pela API quando `PUBLIC_API_URL` é HTTPS.
2. Habilitar o grupo híbrido `X25519MLKEM768`:
   - **Caddy 2.10+** (Go 1.24+) já negocia `X25519MLKEM768` por padrão. Exemplo
     em `deploy/Caddyfile.example`.
   - **Nginx + OpenSSL 3.5+** e builds atuais: configure
     `ssl_conf_command Groups X25519MLKEM768:X25519:P-256:P-384` e
     `ssl_protocols TLSv1.2 TLSv1.3`.
   - **Cloudflare/edge gerenciado:** verifique se o produto oferece o grupo
     híbrido para a zona; o terminador do provedor precisa estar atualizado.
3. Encaminhar `X-Forwarded-For`/`X-Forwarded-Proto` somente de proxies
   confiáveis e listar esses CIDRs em `TRUSTED_PROXY_CIDRS`.
4. Redigir query strings sensíveis (`token`, `code`, `key`, `api_key`) nos logs
   de acesso do proxy.

## Verificação pós-deploy

```bash
openssl s_client -connect api.zylara.dev:443 -tls1_3 -groups X25519MLKEM768 \
  -servername api.zylara.dev </dev/null 2>/dev/null | grep -E 'Protocol|Server Temp Key'
# Esperado: Protocol: TLSv1.3 / Server Temp Key: X25519MLKEM768
```

Repita para `zylara.dev`. Navegadores atuais (Chrome/Edge/Firefox) negociam o
grupo híbrido automaticamente quando o terminador o oferece; o fallback para
X25519/P-256 mantém compatibilidade com clientes antigos.

## Limitações e roadmap

- O TLS de SMTP (`lettre`) e o TLS do Postgres (`sqlx`/rustls) ainda dependem
  dos providers atuais; acompanhar suporte a híbrido e migrar quando estável.
- OAuth desktop continua com bearer opaco + PKCE; DPoP/device binding fica para
  um ciclo futuro.
- Revisar anualmente versões de `rustls`, `aws-lc-rs` e terminador; não fixar
  algoritmos proprietários.
