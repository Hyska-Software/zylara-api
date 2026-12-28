#!/usr/bin/env bash
# Backup diário do Postgres de produção (formato custom do pg_dump, retenção 14 dias).
# Cron sugerido (root): 17 3 * * * /opt/zylara-api/deploy/production/backup.sh >> /var/log/zylara-backup.log 2>&1
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/zylara-api}"
DEST="${BACKUP_DIR:-/var/backups/zylara}"
FILE="$DEST/zylara-$(date +%F-%H%M%S).dump"

mkdir -p "$DEST"
umask 077
docker compose -f "$APP_DIR/docker-compose.prod.yml" exec -T db \
	pg_dump -U zylara -d zylara -Fc > "$FILE"
chmod 600 "$FILE"
find "$DEST" -name 'zylara-*.dump' -mtime +14 -delete
echo "backup: $FILE"
