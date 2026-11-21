from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, update

from tests.helpers import EMAIL, assert_unauthorized, bearer, encode_token
from wood.auth.tokens import create_access_token, create_refresh_token
from wood.users.models import UserModel

URL = "/users/me"


async def test_me_returns_current_user(client, registered, auth_headers):
    r = await client.get(URL, headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == registered["id"]
    assert body["email"] == EMAIL
    assert body["is_active"] is True
    assert "hashed_password" not in body
    assert "password" not in body


async def test_me_without_header(client, registered):
    assert_unauthorized(await client.get(URL))


@pytest.mark.parametrize(
    "authorization",
    [
        pytest.param("Basic dXNlcjpwYXNz", id="basic-scheme"),
        pytest.param("Token {token}", id="other-scheme"),
        pytest.param("{token}", id="no-scheme"),
        pytest.param("Bearer", id="bearer-without-token"),
    ],
)
async def test_me_wrong_authorization_scheme(client, registered, authorization):
    token = create_access_token(registered["id"])
    r = await client.get(
        URL, headers={"Authorization": authorization.format(token=token)}
    )
    assert_unauthorized(r)


@pytest.mark.parametrize(
    "make_token",
    [
        pytest.param(lambda uid: "garbage", id="garbage"),
        pytest.param(lambda uid: "a.b.c", id="three-garbage-segments"),
        pytest.param(
            lambda uid: create_refresh_token(uid)[0], id="refresh-instead-of-access"
        ),
        pytest.param(
            lambda uid: encode_token(
                uid,
                iat=datetime.now(UTC) - timedelta(minutes=10),
                exp=datetime.now(UTC) - timedelta(minutes=5),
            ),
            id="expired",
        ),
        pytest.param(
            lambda uid: encode_token(uid, secret="x" * 32), id="foreign-secret"
        ),
        pytest.param(lambda uid: encode_token(uid, sub="abc"), id="non-numeric-sub"),
        pytest.param(lambda uid: create_access_token(uid + 1000), id="unknown-user"),
    ],
)
async def test_me_invalid_token(client, registered, make_token):
    r = await client.get(URL, headers=bearer(make_token(registered["id"])))
    assert_unauthorized(r)


async def test_me_deleted_user(client, session, registered, auth_headers):
    await session.execute(delete(UserModel).where(UserModel.id == registered["id"]))
    await session.commit()

    assert_unauthorized(await client.get(URL, headers=auth_headers))


async def test_me_inactive_user(client, session, registered, auth_headers):
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(is_active=False)
    )
    await session.commit()

    r = await client.get(URL, headers=auth_headers)
    assert r.status_code == 403
