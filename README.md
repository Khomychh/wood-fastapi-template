# Wood

Шаблон бекенду: FastAPI, вхід з MFA і Google, ролі й права, адмінка з журналом дій,
завантаження файлів, деплой у Docker з Caddy і бекапами.

- `backend/` — API, див. `backend/README.md`
- `deploy/` — продакшн на VPS, див. `deploy/README.md`

## Новий проєкт із шаблону

1. На GitHub: **Use this template** → новий репозиторій, клонуй його.
2. Перейменуй `wood` на назву проєкту (у PyCharm):
   - **Refactor → Rename** на папці `backend/src/wood` — оновить імпорти;
   - **Replace in Files** (`Ctrl+Shift+R`), увімкни **Match case**, область — весь проєкт:
     `wood` → `назва`, `Wood` → `Назва`, `WOOD` → `НАЗВА`;
   - **Find in Files** `wood` без Match case — не має лишитися нічого;
   - `uv lock` у `backend/` — оновить назву в `uv.lock`.
3. Запусти, як описано в `backend/README.md`: `.env` з `.env.example`, `docker compose up -d`,
   міграції, тести.

Сервіси для розробки займають порти 5432, 6379, 1025 і 8025, тож два проєкти з шаблону
одночасно не запустиш: зупини інший (`docker compose down`) або зміни порти.
