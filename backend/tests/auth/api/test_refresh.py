from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, update

from tests.helpers import assert_error, assert_unauthorized, bearer, login, refresh
from wood.auth.models import RefreshTokenModel
from wood.auth.tokens import (
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from wood.users.models import UserModel

URL = "/auth/refresh"


@pytest.fixture
async def tokens(client, registered) -> dict[str, str]:
    return await login(client)


async def test_refresh_success(client, registered, tokens):
    r = await refresh(client, tokens["refresh_token"])
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer"
    access_claims = decode_token(body["access_token"], TokenType.ACCESS)
    refresh_claims = decode_token(body["refresh_token"], TokenType.REFRESH)
    assert access_claims.user_id == refresh_claims.user_id == registered["id"]


async def test_old_refresh_token_rejected_after_rotation(client, tokens):
    r = await refresh(client, tokens["refresh_token"])
    assert r.status_code == 200

    assert_unauthorized(await refresh(client, tokens["refresh_token"]))


async def test_reused_refresh_token_revokes_new_one(client, tokens):
    """Хтось використав старий токен — вважаємо, що його вкрали.
    Новий токен, виданий при ротації, теж перестає працювати."""
    new = (await refresh(client, tokens["refresh_token"])).json()

    assert_unauthorized(await refresh(client, tokens["refresh_token"]))
    assert_unauthorized(await refresh(client, new["refresh_token"]))


async def test_new_access_token_works(client, registered, tokens):
    new = (await refresh(client, tokens["refresh_token"])).json()

    r = await client.get("/users/me", headers=bearer(new["access_token"]))
    assert r.status_code == 200
    assert r.json()["id"] == registered["id"]


async def test_new_refresh_token_can_be_used_again(client, tokens):
    first = (await refresh(client, tokens["refresh_token"])).json()
    assert first["refresh_token"] != tokens["refresh_token"]

    r = await refresh(client, first["refresh_token"])
    assert r.status_code == 200


@pytest.mark.parametrize(
    "make_token",
    [
        # Решту зламаних токенів (прострочений, чужий секрет тощо) перевіряє test_tokens.py
        pytest.param(lambda uid: "garbage", id="garbage"),
        pytest.param(create_access_token, id="access-instead-of-refresh"),
        pytest.param(
            lambda uid: create_refresh_token(uid + 1000)[0], id="unknown-user"
        ),
        pytest.param(lambda uid: create_refresh_token(uid)[0], id="not-in-db"),
    ],
)
async def test_refresh_invalid_token(client, registered, make_token):
    r = await refresh(client, make_token(registered["id"]))
    assert_unauthorized(r, "invalid_refresh_token")


async def test_refresh_deleted_user(client, session, registered, tokens):
    await session.execute(delete(UserModel).where(UserModel.id == registered["id"]))
    await session.commit()

    assert_unauthorized(await refresh(client, tokens["refresh_token"]))


async def test_refresh_inactive_user(client, session, registered, tokens):
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(is_active=False)
    )
    await session.commit()

    r = await refresh(client, tokens["refresh_token"])
    assert_error(r, 403, "user_inactive")


async def test_refresh_empty_body(client):
    r = await client.post(URL, json={})
    assert r.status_code == 422


async def test_refresh_token_in_query_rejected(client, tokens):
    r = await client.post(URL, params={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 422


async def test_refresh_keeps_login_time(client, session, tokens):
    """Вкрадений refresh-токен дає свіжі токени, але не свіжий вхід"""
    logged_in = datetime.now(UTC) - timedelta(hours=1)
    await session.execute(
        update(RefreshTokenModel).values(session_started_at=logged_in)
    )
    await session.commit()

    r = await refresh(client, tokens["refresh_token"])
    claims = decode_token(r.json()["access_token"], TokenType.ACCESS)
    assert claims.auth_time == logged_in.replace(microsecond=0)
