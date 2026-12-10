"""Спільні константи й функції для тестів. Фікстури — у conftest.py."""

import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
from httpx import Response
from sqlalchemy import func, select

from wood.audit.models import AuditLogModel
from wood.auth.mfa import encrypt_secret, generate_secret
from wood.auth.models import MfaModel, RefreshTokenModel
from wood.auth.passwords import hash_password
from wood.auth.tokens import ALGORITHM, TokenType
from wood.core.config import settings
from wood.users.models import DEFAULT_GROUP, UserGroupModel, UserModel
from wood.users.service import change_group_by_admin

EMAIL = "login@example.com"
PASSWORD = "quiet maple river"

# Групи тестової БД. admin має всі права, як після міграції
GROUPS = [
    {"name": "user", "permissions": []},
    {"name": "moderator", "permissions": []},
    {
        "name": "admin",
        "permissions": ["admin.access", "users.view", "users.edit", "audit.view"],
    },
    # Персонал, який лише дивиться
    {"name": "viewer", "permissions": ["admin.access", "users.view"]},
    # Право є, але входу в адмінку немає: як у гравця чи студента з правом в API
    {"name": "no_admin", "permissions": ["users.view"]},
]


async def make_user(
    session,
    *,
    email: str = EMAIL,
    hashed_password: str | None = None,
    is_verified: bool = False,
    is_active: bool = True,
) -> UserModel:
    """Створює користувача напряму в БД, без API"""
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == DEFAULT_GROUP)
    )
    user = UserModel(
        email=email,
        hashed_password=hashed_password,
        is_verified=is_verified,
        is_active=is_active,
        group=group,
    )
    session.add(user)
    await session.commit()
    return user


async def count(session, model) -> int:
    return await session.scalar(select(func.count()).select_from(model))


async def get_refresh_tokens(session) -> list[RefreshTokenModel]:
    stmt = select(RefreshTokenModel).order_by(RefreshTokenModel.id)
    return list(await session.scalars(stmt))


def encode_token(user_id: int, secret: str | None = None, **overrides) -> str:
    """Валідний access-токен, у якому можна підмінити секрет або будь-яке поле"""
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "type": TokenType.ACCESS.value,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "jti": "x",
    } | overrides
    return jwt.encode(
        payload, secret or settings.SECRET_KEY.get_secret_value(), algorithm=ALGORITHM
    )


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def assert_unauthorized(r, code: str | None = None) -> None:
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"
    if code is not None:
        assert r.json()["code"] == code


def assert_error(r, status_code: int, code: str) -> None:
    """Статус і код помилки: за кодом фронтенд показує текст, тож це контракт API"""
    assert r.status_code == status_code
    assert r.json()["code"] == code


# Нативний застосунок: токени в тілі, а не в cookie
NATIVE = {"X-Client": "native"}


def refresh_cookie(r: Response) -> str:
    """Refresh-токен з cookie відповіді входу чи refresh"""
    return r.cookies["refresh_token"]


async def login(client, email: str = EMAIL, password: str = PASSWORD) -> dict[str, str]:
    """Тіло відповіді й cookie разом: access_token і refresh_token, або mfa_token"""
    r = await client.post("/auth/login", data={"username": email, "password": password})
    assert r.status_code == 200
    return {**r.json(), **r.cookies}


async def refresh(client, token: str) -> Response:
    return await client.post(
        "/auth/refresh", headers={"Cookie": f"refresh_token={token}"}
    )


@dataclass
class SentEmail:
    to: str
    subject: str
    body: str


class FakeEmailSender:
    def __init__(self) -> None:
        self.sent: list[SentEmail] = []

    async def send(self, to: str, subject: str, body: str) -> None:
        self.sent.append(SentEmail(to, subject, body))


def token_from_email(email: SentEmail) -> str:
    """Дістає токен з посилання ?token=... у листі"""
    match = re.search(r"token=([\w-]+)", email.body)
    assert match is not None
    return match.group(1)


async def until_rate_limited(
    send: Callable[[int], Awaitable[Response]], max_requests: int = 100
) -> Response:
    """Шле запити, поки не отримає 429. Повертає цю відповідь"""
    for i in range(max_requests):
        r = await send(i)
        if r.status_code == 429:
            assert int(r.headers["Retry-After"]) > 0
            assert r.json()["code"] == "rate_limited"
            return r
    raise AssertionError(f"No 429 after {max_requests} requests")


def totp_code(secret: str, steps_ahead: int = 0) -> str:
    """Код, який зараз показав би застосунок. steps_ahead=1 — код наступних 30 секунд"""
    return pyotp.TOTP(secret).at(time.time() + 30 * steps_ahead)


async def make_admin(
    session, *, superuser: bool = True, group: str = DEFAULT_GROUP
) -> UserModel:
    user = await make_user(session, hashed_password=hash_password(PASSWORD))
    user.is_superuser = superuser
    user.group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == group)
    )
    await session.commit()
    return user


async def enable_mfa(session, user: UserModel) -> str:
    secret = generate_secret()
    session.add(
        MfaModel(
            user_id=user.id,
            secret_encrypted=encrypt_secret(secret),
            enabled_at=datetime.now(UTC),
        )
    )
    await session.commit()
    return secret


async def admin_login(client, code: str = "", password: str = PASSWORD) -> Response:
    """Форма входу в адмінку з CSRF-токеном, як у браузері"""
    page = await client.get("/admin/login")
    assert 'name="code"' in page.text  # поле коду з нашого шаблону
    csrf = re.search(r'name="csrftoken" value="([^"]+)"', page.text)
    assert csrf is not None
    return await client.post(
        "/admin/login",
        data={
            "username": EMAIL,
            "password": password,
            "code": code,
            "csrftoken": csrf.group(1),
        },
    )


async def make_owner(session) -> UserModel:
    owner = await make_user(session, email="owner@example.com")
    owner.is_superuser = True
    await session.commit()
    return owner


async def make_group_admin(session) -> UserModel:
    admin = await make_user(session, email="admin@example.com")
    await change_group_by_admin(session, await make_owner(session), admin, "admin")
    return admin


async def get_audit(session_factory) -> list[AuditLogModel]:
    """Записи з окремої сесії: видно лише закомічене, як і в справжньому запиті"""
    async with session_factory() as session:
        stmt = select(AuditLogModel).order_by(AuditLogModel.id)
        return list(await session.scalars(stmt))
