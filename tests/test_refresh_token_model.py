from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from tests.conftest import EMAIL
from wood.models import RefreshTokenModel, UserModel
from wood.models.users import UserGroupEnum, UserGroupModel

JTI = "a" * 32


async def make_user(session, email: str = EMAIL) -> UserModel:
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
    )
    user = UserModel(email=email, hashed_password=None, group=group)
    session.add(user)
    await session.commit()
    return user


def refresh_token(user: UserModel, jti: str = JTI) -> RefreshTokenModel:
    return RefreshTokenModel(
        jti=jti, user_id=user.id, expires_at=datetime.now(UTC) + timedelta(days=30)
    )


async def test_new_token_is_not_revoked(session):
    user = await make_user(session)
    token = refresh_token(user)
    session.add(token)
    await session.commit()

    assert token.revoked_at is None
    assert token.created_at is not None


async def test_jti_is_unique(session):
    first = await make_user(session, "first@example.com")
    second = await make_user(session, "second@example.com")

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
