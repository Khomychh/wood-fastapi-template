# Архітектура wood

## Налаштування
`cp .env.example .env` (DATABASE_URL, SECRET_KEY, GOOGLE_CLIENT_ID; `SMTP_*` — лише для справжньої пошти), `uv sync`, `docker compose up -d`.
Postgres у контейнері: localhost:5432, wood/wood/wood.
Mailpit у контейнері ловить усі листи: SMTP localhost:1025, вебінтерфейс http://localhost:8025. Налаштування `SMTP_*` за замовчуванням вказують на нього.

## Структура `src/wood/`
- `main.py` — створює застосунок і підключає роутери.
- `models.py` — реєстр усіх ORM-моделей для Alembic і `create_all` у тестах. У коді моделі імпортують з їхнього домену.
- `core/` — спільна інфраструктура, нічого не знає про домени:
  - `config.py` — `Settings`;
  - `db.py` — engine, `Base` (naming convention, `eager_defaults`), `get_session`;
  - `mixins.py` — `TimestampMixin`;
  - `email.py` — Protocol `EmailSender` (`send(to, subject, body)`), `SmtpEmailSender` (aiosmtplib), `get_email_sender`;
  - `dependencies.py` — `SessionDep`.
- `users/` — хто користувач:
  - `models.py` — `UserModel`, `UserGroupModel`, `UserProfileModel`, `UserGroupEnum`, `GenderEnum`;
  - `schemas.py` — `UserRead`, `normalize_email`;
  - `router.py` — `GET /users/me`, `POST /users/me/password`.
- `auth/` — як користувач доводить, хто він:
  - `models.py` — `OAuthAccountModel`, `RefreshTokenModel`;
  - `schemas.py` — `TokenPair`, `RefreshRequest`, `OAuthLoginRequest`, `UserCreate`, `PasswordChangeRequest`;
  - `passwords.py` — pwdlib/argon2 з rehash, перевірка складності пароля, фіктивний хеш;
  - `tokens.py` — access/refresh JWT (HS256) з claim `type`; `decode_token(token, expected_type)` повертає `TokenClaims(user_id, jti, expires_at)`;
  - `oauth/` — Protocol `OAuthProvider`, `OAuthUserInfo`; `google.py` перевіряє ID-токени через `PyJWKClient`;
  - `service.py` — `register_user`, `authenticate`, `change_password`, `get_or_create_oauth_user`, `issue_tokens`, `rotate_refresh_token`, `logout_session`, `logout_all_sessions`;
  - `exceptions.py` — доменні винятки;
  - `dependencies.py` — `CurrentUser` (Bearer access-токен → активний `UserModel`, інакше 401/403), `CURRENT_USER_RESPONSES`, `OAuthProviderDep`;
  - `router.py` — `/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/oauth/{provider}`, `/auth/logout`, `/auth/logout-all`.
- Коди помилок endpoint'ів описані в `responses=` прямо в декораторі (для OpenAPI). Спільний словник — `CURRENT_USER_RESPONSES`.
- Сервіси приймають `AsyncSession` і самі роблять commit.

## Залежності між доменами
- `auth` → `users` → `core`. Моделі, схеми й сервіси `users` не імпортують `auth`.
- Виняток — роутери: `users/router.py` бере `CurrentUser` і `change_password` з `auth`.
- Інші домени посилаються на користувача через `user_id` (FK) і, за потреби, `relationship()` на своєму боці. `UserModel` зворотних зв'язків не має.

## Тести
- Структура повторює src: `tests/auth/test_tokens.py`, `tests/auth/test_service.py`, `tests/auth/api/test_login.py`, `tests/users/api/test_me.py` тощо.
- `tests/helpers.py`: `EMAIL`, `PASSWORD`, `make_user`, `count`, `get_refresh_tokens`, `encode_token`, `bearer`, `assert_unauthorized`, `login` (вхід через API, мусить вдатися, повертає токени), `refresh` (повертає response).
- У хелпер виносимо лише те, що потрібно кільком файлам. Локальні хелпери не називаємо так само, як спільні (`login_response`, `login_status`).
- Потрібна окрема БД `<основна>_test`. Один раз: `docker exec wood_db createdb -U wood wood_test`.
- Alembic у тестах не запускається: фікстура `engine` (раз на запуск) робить `drop_all`/`create_all` і заповнює `user_groups`.
- `session_factory` (на кожен тест) після тесту робить `TRUNCATE` усіх таблиць, крім `user_groups`.
- `session` — сесія, якою тест сам готує й перевіряє дані. `client` — `httpx.AsyncClient` + `ASGITransport`; підміняє `get_session`, кожен запит отримує свою сесію.
- `registered` і `auth_headers` — зареєстрований користувач, який уже ввійшов.
- Тести, яким потрібна БД, автоматично отримують маркер `db` (хук у `conftest.py`). Без БД: `uv run pytest -m "not db"`.
- `asyncio_mode = "auto"`. Один тест: `uv run pytest tests/auth/api/test_login.py::test_login_success`.
- CI: `.github/workflows/ci.yml` на кожен push у будь-яку гілку запускає `uv sync --locked`, ruff, міграції з нуля + `alembic check` (ловить зміну моделі без міграції) і pytest із сервісом Postgres 17. Змінні середовища задані в самому workflow (тестові, не секрети), `.env` у CI немає.

## Неочевидне
- Зв'язок `group` має `lazy="joined"`.
- `hashed_password` може бути NULL (OAuth-користувачі). Вхід за паролем таким відхиляється, але фіктивний хеш однаково перевіряється — захист від перебору email за часом відповіді.
- Прив'язка OAuth (`auth/service.get_or_create_oauth_user`): спершу пошук за `(provider, sub)`, потім за підтвердженим email. Якщо прив'язується до наявного непідтвердженого користувача, його пароль обнуляється і відкликаються всі його сесії.
- Кожен виданий refresh-токен має рядок у `refresh_tokens` (`jti`, `expires_at`, `revoked_at`, `session_started_at`). Access-токени в БД не зберігаються й живуть до `exp` (15 хв) навіть після logout.
- `/auth/refresh` ротує токен: старий відкликається, видається новий. Повторне використання вже відкликаного токена відкликає всі сесії користувача (reuse detection). Сесія не живе довше за `REFRESH_SESSION_MAX_DAYS` від входу.
- `/auth/logout` завжди відповідає 204 (RFC 7009) і не запускає reuse detection, бо клієнт міг повторити запит. `/auth/logout-all` вимагає access-токен.
- Зміна пароля за замовчуванням (`logout_other_devices=True`) відкликає всі сесії й повертає нову `TokenPair`, тож поточний пристрій лишається залогіненим.
- `_revoke_all_refresh_tokens` не комітить: commit робить той, хто викликає (часто через `issue_tokens`, щоб усе було однією транзакцією).
- `_create_token` обрізає мікросекунди, бо JWT зберігає час у секундах; завдяки цьому `decode_token(token) == claims`.
- `get_oauth_providers()` кешується через `lru_cache`; Google додається лише з `GOOGLE_CLIENT_ID`. У тестах — `app.dependency_overrides` або очищення кешу.
- Групи `user`/`moderator`/`admin` заповнює перша міграція (`op.bulk_insert`), у тестах — фікстура. Нові користувачі отримують `user`.
- Файли міграцій: `YYYY_MM_DD_HHMM-<rev>_<slug>`. Ruff не перевіряє `migrations/versions`.
- `SMTP_START_TLS` — явний `bool`, а не автоматичний режим aiosmtplib (`None`): в автоматичному режимі TLS вмикається лише тоді, коли сервер його пропонує, і пароль SMTP може піти відкритим текстом.
- Тести `SmtpEmailSender` підміняють `aiosmtplib.send` через `monkeypatch`, тож у `core/email.py` виклик має йти саме як `aiosmtplib.send(...)`, а не через `from aiosmtplib import send`.
