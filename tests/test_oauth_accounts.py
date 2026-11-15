import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from wood.models import OAuthAccountModel, UserGroupModel, UserModel
from wood.models.users import UserGroupEnum


async def make_user(session, email: str = "oauth@example.com") -> UserModel:
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
    )
    user = UserModel(email=email, hashed_password=None, group=group)
    session.add(user)
    await session.commit()
    return user


def google(user: UserModel, sub: str = "google-sub-1") -> OAuthAccountModel:
    return OAuthAccountModel(provider="google", provider_user_id=sub, user=user)


async def test_same_provider_cannot_be_linked_twice(session):
    first = await make_user(session, "first@example.com")
    second = await make_user(session, "second@example.com")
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
