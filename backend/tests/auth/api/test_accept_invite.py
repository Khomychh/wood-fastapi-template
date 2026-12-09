from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

from tests.helpers import assert_error, bearer, login, make_admin
from wood.auth.models import EmailTokenModel
from wood.auth.service import invite_user_by_admin
from wood.core.config import settings
from wood.users.models import UserGroupEnum, UserModel

URL = "/auth/accept-invite"
INVITED = "invited@example.com"
NEW_PASSWORD = "bright cedar lantern"


@pytest.fixture
async def invite_token(session) -> str:
    owner = await make_admin(session)
    _, token = await invite_user_by_admin(session, owner, INVITED, UserGroupEnum.USER)
    return token


async def accept(client, token: str, password: str = NEW_PASSWORD):
    return await client.post(URL, json={"token": token, "password": password})


async def test_accept_invite_success(client, invite_token):
    r = await accept(client, invite_token)
    assert r.status_code == 204

    tokens = await login(client, email=INVITED, password=NEW_PASSWORD)
    me = await client.get("/users/me", headers=bearer(tokens["access_token"]))
    assert me.json()["is_verified"] is True


async def test_accept_invite_token_is_single_use(client, invite_token):
    assert (await accept(client, invite_token)).status_code == 204

    r = await accept(client, invite_token, "another long password")
    assert_error(r, 400, "invalid_email_token")


async def test_accept_invite_invalid_token(client):
    r = await accept(client, "not-a-real-token")
    assert_error(r, 400, "invalid_email_token")


async def test_accept_invite_expired_token(client, session, invite_token):
    await session.execute(
        update(EmailTokenModel).values(expires_at=datetime.now(UTC) - timedelta(1))
    )
    await session.commit()

    r = await accept(client, invite_token)
    assert_error(r, 400, "invalid_email_token")


async def test_accept_invite_weak_password(client, invite_token):
    r = await accept(client, invite_token, "short")
    assert_error(r, 422, "validation_error")


@pytest.mark.parametrize(
    "values",
    [
        pytest.param({"is_verified": True}, id="accepted-via-oauth"),
        pytest.param({"is_active": False}, id="deactivated"),
    ],
)
async def test_accept_invite_not_pending(client, session, invite_token, values):
    await session.execute(
        update(UserModel).where(UserModel.email == INVITED).values(**values)
    )
    await session.commit()

    r = await accept(client, invite_token)
    assert_error(r, 400, "invalid_email_token")


async def test_accept_invite_works_with_registration_closed(
    client, invite_token, monkeypatch
):
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)

    r = await accept(client, invite_token)
    assert r.status_code == 204
