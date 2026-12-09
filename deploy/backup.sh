#!/usr/bin/env bash
# Резервна копія БД: стиснений дамп у deploy/backups/, копії старші за KEEP_DAYS днів видаляються.
# Запуск: ./deploy/backup.sh (з будь-якої папки). Розклад через cron — у deploy/README.md
set -euo pipefail

cd "$(dirname "$0")"
KEEP_DAYS="${KEEP_DAYS:-14}"
mkdir -p backups
file="backups/wood-$(date +%Y-%m-%d_%H-%M).dump"

# Дамп пишеться в .tmp і перейменовується лише після успіху,
# щоб обірваний дамп ніколи не виглядав як справжня копія
trap 'rm -f "$file.tmp"' EXIT
# -Fc: стиснений формат pg_dump, відновлюється через pg_restore
docker compose exec -T db pg_dump -U wood -Fc wood > "$file.tmp"
mv "$file.tmp" "$file"

find backups -name 'wood-*.dump' -mtime "+$KEEP_DAYS" -delete
echo "Backup: $file"
