#!/usr/bin/env bash
# Gera CA própria + certificado do Postgres (SAN DNS:db) usados pelo
# docker-compose.prod.yml. O container da API recebe só a CA (ca.crt); o
# Postgres recebe server.crt/server.key/ca.crt. Rodar como root na VPS.
set -euo pipefail

DIR="${1:-$(cd "$(dirname "$0")" && pwd)/certs}"
mkdir -p "$DIR"
cd "$DIR"

if [ -f ca.crt ] && [ -f server.crt ] && [ -f server.key ]; then
	echo "certificados já existem em $DIR"
	exit 0
fi

umask 077

openssl genrsa -out ca.key 4096
openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 \
	-subj "/CN=zylara-api production db CA" -out ca.crt

openssl genrsa -out server.key 2048
openssl req -new -key server.key -subj "/CN=db" -out server.csr

cat > server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:db
EOF

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
	-out server.crt -days 825 -sha256 -extfile server.ext
rm -f server.csr server.ext

# O Postgres do container roda como uid/gid 70 (postgres na imagem Alpine).
chown 70:70 server.key
chmod 600 server.key ca.key
chmod 644 server.crt ca.crt

echo "ok: certificados em $DIR"
