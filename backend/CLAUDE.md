# CLAUDE.md

Бекенд проєкту wood (папка `backend/` монорепозиторію): FastAPI + async SQLAlchemy 2 (asyncpg), Postgres 17, `uv`.
Основа з шаблону: вхід, ролі, адмінка, файли. Логіка самого проєкту — окремими доменами.
Деталі архітектури — у `docs/architecture.md`, читай його перед змінами в auth/OAuth.

## Команди
Усі команди — з `backend/`, крім `docker compose` (працює з будь-якої папки).
- БД і пошта: `docker compose up -d` (Postgres + Mailpit; листи — http://localhost:8025)
- Запуск: `uv run fastapi dev src/wood/main.py`
- Тести: `uv run pytest`; швидкі, без БД: `uv run pytest -m "not db"`
- Лінтер: `uv run ruff check . && uv run ruff format .`
- Типи: `uv run ty check` (лише `src`, тести не перевіряються)
- Міграція: `uv run alembic revision --autogenerate -m "..."` → `uv run alembic upgrade head`

## Правила
- Код поділено за доменами: `core/`, `users/`, `auth/`, згодом — домени проєкту. У домені лише потрібні модулі з набору: `models`, `schemas`, `service`, `router`, `admin`, `dependencies`, `exceptions`.
- Залежності: `auth` → `users` → `core`, ніколи навпаки. `audit` залежить лише від `users` і `core`, писати в нього може будь-який домен. Роутер і розділ адмінки (`admin.py`) можуть брати залежності й сервіси з іншого домену.
- Точки входу — `main.py`, `admin/`, `cli.py`: лише збирають домени й налаштовують застосунок, логіки в них немає. Від них не залежить ніхто. Новий розділ адмінки — `<домен>/admin.py` + `add_view` в `admin/app.py`; він перевіряє своє право (`users/permissions.py`) в `is_accessible`.
- `UserModel` не має зворотних зв'язків на моделі інших доменів. Вони посилаються на користувача через `user_id` і, за потреби, `relationship()` на своєму боці.
- Сервіси кидають доменні винятки, HTTPException — тільки в `router.py` і `dependencies.py`.
- Дії персоналу, які змінюють чужі дані, пишуться в журнал (`add_audit_entry`) у тій самій транзакції, до `commit`. Пише сервіс, не адмінка.
- Нову модель обов'язково додай у реєстр `src/wood/models.py`, інакше її не побачать Alembic і тести.
- `profile` має `lazy="raise"` — завантажуй через `selectinload`.
- Логи: `logger = logging.getLogger(__name__)`, поля — через `extra=`. Користувача позначай лише `user_id`. Паролі, токени, секрети й email не логуй ніколи.
- Тести повторюють структуру src: `tests/<домен>/test_<модуль>.py`, endpoint'и — `tests/<домен>/api/test_<endpoint>.py`. Спільне — у `tests/helpers.py`, фікстури — у `conftest.py`. Тест-файли не імпортують один одного.
- Коментарі й docstring — українською. Мої коментарі не видаляй.

## Ніколи
- Не змінюй застосовані міграції.
- Не чіпай фіктивний хеш паролів і логіку прив'язки OAuth без мого підтвердження — це захист.

## Після змін
Запусти тести, ruff і ty. Не кажи «готово», поки щось падає.
