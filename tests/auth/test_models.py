from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from tests.helpers import make_user
from wood.auth.models import OAuthAccountModel, RefreshTokenModel
from wood.users.models import UserModel

JTI = "a" * 32


def google(user: UserModel, sub: str = "google-sub-1") -> OAuthAccountModel:
    return OAuthAccountModel(provider="google", provider_user_id=sub, user=user)


def refresh_token(user: UserModel, jti: str = JTI) -> RefreshTokenModel:
    now = datetime.now(UTC)
    return RefreshTokenModel(
        jti=jti,
        user_id=user.id,
        expires_at=now + timedelta(days=30),
        session_started_at=now,
    )


# OAuthAccountModel


async def test_same_provider_cannot_be_linked_twice(session):
    first = await make_user(session, email="first@example.com")
    second = await make_user(session, email="second@example.com")
    session.add(google(first))
    await session.commit()

    session.add(google(second))
    with pytest.raises(IntegrityError):
        await session.commit()


async def test_deleting_user_deletes_oauth_accounts(session):
    user = await make_user(session)
    session.add(google(user))
    await session.commit()

    await session.execute(delete(UserModel).where(UserModel.id == user.id))
    await session.commit()

    count = await session.scalar(select(func.count()).select_from(OAuthAccountModel))
    assert count == 0


# RefreshTokenModel


async def test_new_token_is_not_revoked(session):
    user = await make_user(session)
    token = refresh_token(user)
    session.add(token)
    await session.commit()

    assert token.revoked_at is None
    assert token.created_at is not None


async def test_jti_is_unique(session):
    first = await make_user(session, email="first@example.com")
    second = await make_user(session, email="second@example.com")

    session.add(refresh_token(first))
    await session.commit()

    session.add(refresh_token(second))
    with pytest.raises(IntegrityError):
        await session.commit()


async def test_deleting_user_deletes_refresh_tokens(session):
    user = await make_user(session)
    session.add(refresh_token(user))
    await session.commit()

    await session.execute(delete(UserModel).where(UserModel.id == user.id))
    await session.commit()

    count = await session.scalar(
        select(func.count())
        .select_from(RefreshTokenModel)
        .where(RefreshTokenModel.user_id == user.id)
    )
    assert count == 0
