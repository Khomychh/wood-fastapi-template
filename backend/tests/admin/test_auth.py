import re

import pytest
from sqlalchemy import delete, update

from tests.helpers import admin_login, enable_mfa, make_admin, totp_code
from wood.auth.models import MfaModel
from wood.core.config import settings
from wood.users.models import UserModel


async def is_logged_in(client) -> bool:
    r = await client.get("/admin/")
    return r.status_code == 200


@pytest.mark.parametrize(
    ("superuser", "group"),
    [
        pytest.param(True, "user", id="superuser"),
        pytest.param(False, "admin", id="admin-group"),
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


@pytest.mark.parametrize("group", ["moderator", "no_admin"])
async def test_group_without_admin_access_rejected(session, admin_client, group):
    """no_admin має право users.view, але без admin.access в адмінку не входить"""
    user = await make_admin(session, superuser=False, group=group)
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
