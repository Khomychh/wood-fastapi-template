from sqlalchemy import select

from tests.conftest import EMAIL, PASSWORD
from tests.test_refresh_token_model import make_user
from wood.models import RefreshTokenModel
from wood.security.tokens import TokenType, decode_token
from wood.services.tokens import issue_tokens


async def get_refresh_tokens(session) -> list[RefreshTokenModel]:
    stmt = select(RefreshTokenModel).order_by(RefreshTokenModel.id)
    return list(await session.scalars(stmt))


async def test_issue_tokens_stores_refresh_token(session):
    user = await make_user(session)

    pair = await issue_tokens(session, user.id)

    claim = decode_token(pair.refresh_token, TokenType.REFRESH)
    [row] = await get_refresh_tokens(session)
    assert row.jti == claim.jti
    assert row.user_id == user.id
    assert row.expires_at == claim.expires_at
    assert row.revoked_at is None

    assert decode_token(pair.access_token, TokenType.ACCESS).user_id == user.id


async def test_each_issue_creates_new_row(session):
    user = await make_user(session)

    await issue_tokens(session, user.id)
    await issue_tokens(session, user.id)

    first, second = await get_refresh_tokens(session)
    assert first.jti != second.jti


async def test_login_stores_refresh_token(client, session, registered):
    r = await client.post("/auth/login", data={"username": EMAIL, "password": PASSWORD})
    assert r.status_code == 200
    claims = decode_token(r.json()["refresh_token"], TokenType.REFRESH)

    [row] = await get_refresh_tokens(session)
    assert row.jti == claims.jti
    assert row.user_id == registered["id"]


async def test_refresh_stores_new_refresh_token(client, session, registered):
    r = await client.post("/auth/login", data={"username": EMAIL, "password": PASSWORD})
    r = await client.post(
        "/auth/refresh", json={"refresh_token": r.json()["refresh_token"]}
    )

    assert r.status_code == 200
    claims = decode_token(r.json()["refresh_token"], TokenType.REFRESH)
    _, new = await get_refresh_tokens(session)
    assert new.jti == claims.jti
