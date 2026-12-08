import re
from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update

from tests.helpers import EMAIL, PASSWORD, make_user, totp_code
from wood.admin.app import create_admin
from wood.auth.mfa import encrypt_secret, generate_secret
from wood.auth.models import MfaModel
from wood.auth.passwords import hash_password
from wood.core.config import settings
from wood.users.models import UserGroupEnum, UserGroupModel, UserModel


@pytest.fixture
async def admin_client(session_factory):
    app = FastAPI()
    create_admin(session_factory).mount_to(app)
    # https: cookie сесії адмінки має прапорець Secure
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="https://test") as client:
        yield client


async def make_admin(
    session, *, superuser: bool = True, group: UserGroupEnum = UserGroupEnum.USER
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


async def admin_login(client, code: str = "", password: str = PASSWORD):
    """Форма входу з CSRF-токеном, як у браузері"""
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


async def is_logged_in(client) -> bool:
    r = await client.get("/admin/")
    return r.status_code == 200


@pytest.mark.parametrize(
    ("superuser", "group"),
    [
        pytest.param(True, UserGroupEnum.USER, id="superuser"),
        pytest.param(False, UserGroupEnum.ADMIN, id="admin-group"),
    ],
)
async def test_admin_with_mfa_logs_in(session, admin_client, superuser, group):
    user = await make_admin(session, superuser=superuser, group=group)
    secret = await enable_mfa(session, user)

    r = await admin_login(admin_client, totp_code(secret))

    assert r.status_code == 303
    assert await is_logged_in(admin_client)


async def test_code_with_space_accepted(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    code = totp_code(secret)

    r = await admin_login(admin_client, f"{code[:3]} {code[3:]}")

    assert r.status_code == 303


async def test_session_cookie_is_protected(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)

    r = await admin_login(admin_client, totp_code(secret))

    cookie = next(
        c.lower()
        for c in r.headers.get_list("set-cookie")
        if c.startswith("wood_admin_session=")
    )
    assert "secure" in cookie
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/admin" in cookie


async def test_not_logged_in_redirects_to_login(admin_client):
    r = await admin_client.get("/admin/")

    assert r.status_code == 303
    assert "/admin/login" in r.headers["location"]


async def test_wrong_code_rejected(session, admin_client):
    user = await make_admin(session)
    await enable_mfa(session, user)

    r = await admin_login(admin_client, "000000")

    assert r.status_code == 400
    assert not await is_logged_in(admin_client)


async def test_moderator_rejected(session, admin_client):
    user = await make_admin(session, superuser=False, group=UserGroupEnum.MODERATOR)
    secret = await enable_mfa(session, user)

    r = await admin_login(admin_client, totp_code(secret))

    assert r.status_code == 400
    assert not await is_logged_in(admin_client)


async def test_admin_without_mfa_rejected(session, admin_client, monkeypatch):
    monkeypatch.setattr(settings, "STAFF_REQUIRE_MFA", True)
    await make_admin(session)

    r = await admin_login(admin_client)

    assert r.status_code == 400
    assert not await is_logged_in(admin_client)


async def test_login_rate_limited(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    for _ in range(20):
        await admin_login(admin_client, password="wrong password!!")

    r = await admin_login(admin_client, totp_code(secret))

    assert r.status_code == 400
    assert not await is_logged_in(admin_client)


async def test_session_ends_when_user_deactivated(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    await admin_login(admin_client, totp_code(secret))

    await session.execute(
        update(UserModel).where(UserModel.id == user.id).values(is_active=False)
    )
    await session.commit()

    assert not await is_logged_in(admin_client)


async def test_session_ends_when_mfa_removed(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    await admin_login(admin_client, totp_code(secret))

    await session.execute(delete(MfaModel).where(MfaModel.user_id == user.id))
    await session.commit()

    assert not await is_logged_in(admin_client)


async def test_session_has_max_age(session, admin_client, monkeypatch):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    await admin_login(admin_client, totp_code(secret))

    monkeypatch.setattr(settings, "ADMIN_SESSION_MAX_HOURS", 0)

    assert not await is_logged_in(admin_client)


async def test_logout(session, admin_client):
    user = await make_admin(session)
    secret = await enable_mfa(session, user)
    await admin_login(admin_client, totp_code(secret))
    page = await admin_client.get("/admin/")
    csrf = re.search(r'name="csrftoken" value="([^"]+)"', page.text)
    assert csrf is not None

    r = await admin_client.post("/admin/logout", data={"csrftoken": csrf.group(1)})

    assert r.status_code == 303
    assert not await is_logged_in(admin_client)
