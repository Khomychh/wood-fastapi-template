from datetime import UTC, datetime

import pytest
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import select

from tests.helpers import (
    EMAIL,
    NATIVE,
    PASSWORD,
    assert_error,
    refresh_cookie,
    until_rate_limited,
)
from wood.auth.passwords import verify_password
from wood.auth.tokens import TokenType, decode_token
from wood.core.config import settings
from wood.users.models import UserModel

URL = "/auth/login"


async def login_response(client, username=EMAIL, password=PASSWORD):
    return await client.post(URL, data={"username": username, "password": password})


async def get_user(session):
    return await session.scalar(select(UserModel).where(UserModel.email == EMAIL))


async def test_login_success(client, registered):
    r = await login_response(client)
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer"
    access_claims = decode_token(body["access_token"], TokenType.ACCESS)
    refresh_claims = decode_token(refresh_cookie(r), TokenType.REFRESH)
    assert access_claims.user_id == refresh_claims.user_id == registered["id"]


async def test_login_email_case_and_whitespace_insensitive(client, registered):
    r = await login_response(client, username=" Login@exaMPle.Com ")
    assert r.status_code == 200


@pytest.mark.parametrize(
    ("username", "password"),
    [
        pytest.param(EMAIL, "Wr0ng!pass", id="wrong-password"),
        pytest.param("nobody@example.com", PASSWORD, id="wrong-email"),
    ],
)
async def test_login_invalid_credentials(client, registered, username, password):
    r = await login_response(client, username=username, password=password)
    assert_error(r, 401, "invalid_credentials")
    assert r.headers["WWW-Authenticate"] == "Bearer"


@pytest.fixture
async def inactive(session, registered):
    user = await get_user(session)
    user.is_active = False
    await session.commit()


async def test_login_inactive_user(client, inactive):
    r = await login_response(client)
    assert_error(r, 403, "user_inactive")


async def test_login_inactive_user_with_wrong_password(client, inactive):
    r = await login_response(client, password="Wr0ng!pass")
    assert r.status_code == 401


async def test_login_updates_last_login_at(client, session, registered):
    user = await get_user(session)
    assert user.last_login_at is None

    before = datetime.now(UTC)
    r = await login_response(client)
    assert r.status_code == 200

    await session.refresh(user)
    user = await get_user(session)
    assert before <= user.last_login_at <= datetime.now(UTC)


async def test_login_with_mfa_asks_for_code(client, enabled_mfa):
    r = await login_response(client)
    assert r.status_code == 200
    assert set(r.json()) == {"mfa_token"}


async def test_login_rehashes_outdated_password(client, session, registered):
    old_hash = PasswordHash((Argon2Hasher(time_cost=1, memory_cost=8192),)).hash(
        PASSWORD
    )
    user = await get_user(session)
    user.hashed_password = old_hash
    await session.commit()

    assert (await login_response(client)).status_code == 200

    await session.refresh(user)
    assert user.hashed_password != old_hash
    assert verify_password(PASSWORD, user.hashed_password)


@pytest.fixture
async def oauth_only(session, registered):
    """Користувач, який зареєструвався через OAuth і пароля немає"""
    user = await get_user(session)
    user.hashed_password = None
    await session.commit()


async def test_login_oauth_only_user(client, oauth_only):
    """Відповідь та сама, що й для неіснуючого email: не видаємо, що акаунт є"""
    r = await login_response(client)
    unknown = await login_response(client, username="nobody@example.com")
    assert r.status_code == unknown.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"
    assert r.json() == unknown.json()


async def test_login_oauth_only_inactive_user(client, session, oauth_only):
    user = await get_user(session)
    user.is_active = False
    await session.commit()

    r = await login_response(client)
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"


async def test_login_oauth_only_user_runs_dummy_hash(client, oauth_only, monkeypatch):
    calls = []
    monkeypatch.setattr(
        "wood.auth.service.verify_dummy_password",
        lambda password: calls.append(password),
    )

    await login_response(client)
    assert calls == [PASSWORD]


async def test_login_rate_limited_by_ip(client):
    await until_rate_limited(
        lambda i: login_response(client, username=f"user{i}@example.com")
    )


async def test_login_rate_limited_by_email(client):
    # Регістр різний, а лічильник один: інакше ліміт обходиться зміною регістру
    await until_rate_limited(
        lambda i: login_response(client, username=EMAIL.upper() if i % 2 else EMAIL)
    )

    # Інший email з тієї ж IP ще проходить, тож заблоковано саме email
    r = await login_response(client, username="other@example.com")
    assert r.status_code == 401


# Не буду робити тести від timing attack, бо вони не стабільні, і залежать від машини


async def test_refresh_token_only_in_protected_cookie(client, registered):
    r = await login_response(client)

    assert "refresh_token" not in r.json()
    cookie = r.headers["set-cookie"].lower()
    assert cookie.startswith("refresh_token=")
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie
    assert "path=/api/auth" in cookie
    # Без max-age cookie зникне після закриття браузера, і доведеться входити знову
    assert f"max-age={settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60}" in cookie


async def test_native_client_gets_both_tokens_in_body(client, registered):
    r = await client.post(
        URL, data={"username": EMAIL, "password": PASSWORD}, headers=NATIVE
    )
    assert r.status_code == 200

    body = r.json()
    assert (
        decode_token(body["refresh_token"], TokenType.REFRESH).user_id
        == registered["id"]
    )
    assert "set-cookie" not in r.headers
