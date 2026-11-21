from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, update

from tests.helpers import (
    EMAIL,
    PASSWORD,
    assert_unauthorized,
    bearer,
    encode_token,
    get_refresh_tokens,
)
from wood.auth.tokens import (
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from wood.users.models import UserModel

URL = "/auth/refresh"
REFRESH = TokenType.REFRESH


async def refresh(client, token: str):
    return await client.post(URL, json={"refresh_token": token})


@pytest.fixture
async def tokens(client, registered) -> dict[str, str]:
    r = await client.post("/auth/login", data={"username": EMAIL, "password": PASSWORD})
    assert r.status_code == 200
    return r.json()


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


async def test_refresh_stores_new_refresh_token(client, session, tokens):
    r = await refresh(client, tokens["refresh_token"])
    assert r.status_code == 200
    claims = decode_token(r.json()["refresh_token"], TokenType.REFRESH)

    _, new = await get_refresh_tokens(session)
    assert new.jti == claims.jti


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
        pytest.param(lambda uid: "garbage", id="garbage"),
        pytest.param(lambda uid: "a.b.c", id="three-garbage-segments"),
        pytest.param(create_access_token, id="access-instead-of-refresh"),
        pytest.param(
            lambda uid: encode_token(
                uid,
                type=REFRESH,
                iat=datetime.now(UTC) - timedelta(days=31),
                exp=datetime.now(UTC) - timedelta(days=1),
            ),
            id="expired",
        ),
        pytest.param(
            lambda uid: encode_token(uid, secret="x" * 32, type=REFRESH),
            id="foreign-secret",
        ),
        pytest.param(
            lambda uid: encode_token(uid, sub="abc", type=REFRESH), id="non-numeric-sub"
        ),
        pytest.param(
            lambda uid: create_refresh_token(uid + 1000)[0], id="unknown-user"
        ),
        pytest.param(lambda uid: create_refresh_token(uid)[0], id="not-in-db"),
    ],
)
async def test_refresh_invalid_token(client, registered, make_token):
    r = await refresh(client, make_token(registered["id"]))
    assert_unauthorized(r)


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
    assert r.status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({}, id="empty-body"),
        pytest.param({"token": "x"}, id="wrong-field-name"),
        pytest.param({"refresh_token": None}, id="null-token"),
    ],
)
async def test_refresh_invalid_body(client, body):
    r = await client.post(URL, json=body)
    assert r.status_code == 422


async def test_refresh_token_in_query_rejected(client, tokens):
    r = await client.post(URL, params={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 422
