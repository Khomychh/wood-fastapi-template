import pytest
from sqlalchemy import func, select

from wood.models import OAuthAccountModel, UserGroupModel, UserModel
from wood.models.users import UserGroupEnum
from wood.security.oauth.base import OAuthUserInfo
from wood.services.auth import get_or_create_oauth_user
from wood.services.exceptions import EmailNotVerifiedError, InactiveUserError

PROVIDER = "google"


EMAIL = "test@example.com"
HASHED_PASSWORD = "some-hash"
SUB = "google-sub-1"


def oauth_info(
    provider: str = PROVIDER,
    sub: str = SUB,
    email: str = EMAIL,
    email_verified: bool = True,
) -> OAuthUserInfo:
    return OAuthUserInfo(
        provider=provider,
        sub=sub,
        email=email,
        email_verified=email_verified,
    )


async def make_user(
    session, *, is_verified: bool = False, is_active: bool = True
) -> UserModel:
    """Користувач, який зареєстрований паролем"""
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
    )
    user = UserModel(
        email=EMAIL,
        hashed_password=HASHED_PASSWORD,
        is_verified=is_verified,
        is_active=is_active,
        group=group,
    )
    session.add(user)
    await session.commit()
    return user


async def count(session, model) -> int:
    return await session.scalar(select(func.count()).select_from(model))


async def test_creates_new_user(session):
    user = await get_or_create_oauth_user(session, oauth_info())

    assert user.email == EMAIL
    assert user.hashed_password is None
    assert user.is_verified is True
    assert user.group.name == UserGroupEnum.USER
    assert user.last_login_at is not None

    account = (await session.scalars(select(OAuthAccountModel))).one()
    assert (account.provider, account.provider_user_id, account.user_id) == (
        PROVIDER,
        SUB,
        user.id,
    )


async def test_second_login_returns_same_user(session):
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(session, oauth_info())

    assert first.id == second.id
    assert await count(session, UserModel) == 1
    assert await count(session, OAuthAccountModel) == 1


async def test_finds_user_by_sub_even_if_email_changed(session):
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(
        session, oauth_info(email="new@example.com")
    )

    assert first.id == second.id
    assert second.email == EMAIL
    assert await count(session, UserModel) == 1


async def test_same_sub_from_other_provider_is_different_accounts(session):
    await get_or_create_oauth_user(session, oauth_info())
    await get_or_create_oauth_user(
        session, oauth_info(provider="github", email="github@example.com")
    )

    assert await count(session, UserModel) == 2


async def test_links_to_existing_user_by_email(session):
    existing = await make_user(session, is_verified=True)

    user = await get_or_create_oauth_user(session, oauth_info(email="Test@Example.com"))

    assert user.id == existing.id
    assert user.hashed_password == HASHED_PASSWORD
    assert await count(session, UserModel) == 1
    assert await count(session, OAuthAccountModel) == 1


async def test_linking_unverified_user_removes_password(session):
    """Захист від pre-account takeover: пароль міг поставити хтось інший"""
    existing = await make_user(session, is_verified=False)

    user = await get_or_create_oauth_user(session, oauth_info())

    assert user.id == existing.id
    assert user.hashed_password is None
    assert user.is_verified is True


async def test_unverified_email_rejected_for_new_user(session):
    with pytest.raises(EmailNotVerifiedError):
        await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert await count(session, UserModel) == 0


async def test_unverified_email_not_linked_existing_user(session):
    await make_user(session)

    with pytest.raises(EmailNotVerifiedError):
        await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert await count(session, OAuthAccountModel) == 0


async def test_already_linked_user_can_login_with_unverified_email(session):
    """Перевіряє порядок перевірок. Людина могла змінити email, але sub той самий
    Відповідно замінений, але ще непідтверджений email не повинен користувачу заважати увійти"""
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert second.id == first.id


async def test_inactive_existing_user_not_linked(session):
    await make_user(session, is_active=False, is_verified=True)

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())

    assert await count(session, OAuthAccountModel) == 0


async def test_inactive_linked_user_rejected(session):
    user = await get_or_create_oauth_user(session, oauth_info())
    user.is_active = False
    await session.commit()

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())
