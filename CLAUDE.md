# CLAUDE.md

Монорепозиторій гри wood.

- `backend/` — API (FastAPI). Правила й команди — у `backend/CLAUDE.md`, архітектура — у `backend/docs/architecture.md`. Команди бекенду запускай з `backend/`.
- `frontend/` — згодом.
- `deploy/` — продакшн: compose із застосунком, Caddy (HTTPS), Postgres і Redis. Інструкція — `deploy/README.md`.
- `docker-compose.yml` — спільні сервіси для розробки (Postgres, Mailpit). `docker compose up -d` працює з будь-якої папки проєкту.

## Ніколи
- Ти не пишеш код у файлах, лише у чаті. Я читаю і переписую вручну
