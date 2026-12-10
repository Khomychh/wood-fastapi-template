#!/usr/bin/env bash
# Резервна копія БД і завантажених файлів у deploy/backups/, копії старші за KEEP_DAYS днів видаляються.
# Запуск: ./deploy/backup.sh (з будь-якої папки). Розклад через cron — у deploy/README.md
set -euo pipefail

cd "$(dirname "$0")"
KEEP_DAYS="${KEEP_DAYS:-14}"
mkdir -p backups
stamp="$(date +%Y-%m-%d_%H-%M)"
db_file="backups/wood-$stamp.dump"
files_file="backups/wood-$stamp-storage.tar"

# Копії пишуться в .tmp і перейменовуються лише після успіху,
# щоб обірвана копія ніколи не виглядала як справжня
trap 'rm -f "$db_file.tmp" "$files_file.tmp"' EXIT
# -Fc: стиснений формат pg_dump, відновлюється через pg_restore
docker compose exec -T db pg_dump -U wood -Fc wood > "$db_file.tmp"
mv "$db_file.tmp" "$db_file"

# Файли після БД: в архіві можуть бути зайві новіші файли, але не бракуватиме тих,
# на які посилається дамп. Без стиснення: картинки вже стиснені
docker compose exec -T api tar -cf - -C /app storage > "$files_file.tmp"
mv "$files_file.tmp" "$files_file"

find backups \( -name 'wood-*.dump' -o -name 'wood-*-storage.tar' \) -mtime "+$KEEP_DAYS" -delete
echo "Backup: $db_file $files_file"
