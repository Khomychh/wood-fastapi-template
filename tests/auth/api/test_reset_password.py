from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update

from tests.helpers import (
    EMAIL,
    PASSWORD,
    assert_error,
    bearer,
    login,
    refresh,
    token_from_email,
)
from wood.auth.models import EmailTokenModel

URL = "/auth/reset-password"
NEW_PASSWORD = "bright cedar lantern"


async def request_reset(client, email_sender) -> str:
    r = await client.post("/auth/forgot-password", json={"email": EMAIL})
    assert r.status_code == 202
    return token_from_email(email_sender.sent[-1])


@pytest.fixture
async def reset_token(client, registered, email_sender) -> str:
    return await request_reset(client, email_sender)


async def test_reset_password_success(client, reset_token):
    r = await client.post(
        URL, json={"token": reset_token, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 204

    await login(client, password=NEW_PASSWORD)
    r = await client.post("/auth/login", data={"username": EMAIL, "password": PASSWORD})
    assert r.status_code == 401


async def test_reset_password_revokes_sessions(client, reset_token):
    old = await login(client)

    await client.post(URL, json={"token": reset_token, "new_password": NEW_PASSWORD})

    r = await refresh(client, old["refresh_token"])
    assert r.status_code == 401


async def test_reset_password_verifies_email(client, reset_token):
    await client.post(URL, json={"token": reset_token, "new_password": NEW_PASSWORD})

    tokens = await login(client, password=NEW_PASSWORD)
    me = await client.get("/users/me", headers=bearer(tokens["access_token"]))
    assert me.json()["is_verified"] is True


async def test_reset_password_keeps_mfa(client, enabled_mfa, reset_token):
    await client.post(URL, json={"token": reset_token, "new_password": NEW_PASSWORD})

    assert "mfa_token" in await login(client, password=NEW_PASSWORD)


async def test_reset_password_token_is_single_use(client, reset_token):
    body = {"token": reset_token, "new_password": NEW_PASSWORD}
    assert (await client.post(URL, json=body)).status_code == 204
    assert (await client.post(URL, json=body)).status_code == 400


async def test_reset_password_invalidates_older_links(client, registered, email_sender):
    first = await request_reset(client, email_sender)
    second = await request_reset(client, email_sender)

    r = await client.post(URL, json={"token": second, "new_password": NEW_PASSWORD})
    assert r.status_code == 204

    r = await client.post(
        URL, json={"token": first, "new_password": "another long password"}
    )
    assert_error(r, 400, "invalid_email_token")


async def test_reset_password_expired_token(client, session, reset_token):
    await session.execute(
        update(EmailTokenModel).values(
            expires_at=datetime.now(UTC) - timedelta(seconds=1)
        )
    )
    await session.commit()

    r = await client.post(
        URL, json={"token": reset_token, "new_password": NEW_PASSWORD}
    )
    assert r.status_code == 400


async def test_reset_password_rejects_verification_token(
    client, registered, email_sender
):
    token = token_from_email(email_sender.sent[0])

    r = await client.post(URL, json={"token": token, "new_password": NEW_PASSWORD})
    assert r.status_code == 400


async def test_reset_password_weak_password(client, reset_token):
    r = await client.post(URL, json={"token": reset_token, "new_password": "weak"})
    assert r.status_code == 422
