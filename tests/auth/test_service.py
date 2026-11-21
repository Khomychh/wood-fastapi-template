import pytest
from sqlalchemy import select

from tests.helpers import EMAIL, count, get_refresh_tokens, make_user
from wood.auth.exceptions import EmailNotVerifiedError, InactiveUserError
from wood.auth.models import OAuthAccountModel
from wood.auth.oauth.base import OAuthUserInfo
from wood.auth.service import get_or_create_oauth_user, issue_tokens
from wood.auth.tokens import TokenType, decode_token
from wood.users.models import UserGroupEnum, UserModel

PROVIDER = "google"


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


async def make_password_user(
    session, *, is_verified: bool = False, is_active: bool = True
) -> UserModel:
    """Користувач, який зареєстрований паролем"""
    return await make_user(
        session,
        hashed_password=HASHED_PASSWORD,
        is_verified=is_verified,
        is_active=is_active,
    )


# get_or_create_oauth_user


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


async def test_oauth_users_are_not_mixed_up(session):
    first_info = oauth_info(sub="sub-1", email="first@example.com")
    second_info = oauth_info(sub="sub-2", email="second@example.com")
    first = await get_or_create_oauth_user(session, first_info)
    second = await get_or_create_oauth_user(session, second_info)
    assert first.id != second.id

    assert (await get_or_create_oauth_user(session, first_info)).id == first.id
    assert (await get_or_create_oauth_user(session, second_info)).id == second.id


async def test_links_to_existing_user_by_email(session):
    existing = await make_password_user(session, is_verified=True)

    user = await get_or_create_oauth_user(session, oauth_info(email=EMAIL.upper()))

    assert user.id == existing.id
    assert user.hashed_password == HASHED_PASSWORD
    assert await count(session, UserModel) == 1
    assert await count(session, OAuthAccountModel) == 1


async def test_linking_unverified_user_removes_password(session):
    """Захист від pre-account takeover: пароль міг поставити хтось інший"""
    existing = await make_password_user(session, is_verified=False)

    user = await get_or_create_oauth_user(session, oauth_info())

    assert user.id == existing.id
    assert user.hashed_password is None
    assert user.is_verified is True


async def test_unverified_email_rejected_for_new_user(session):
    with pytest.raises(EmailNotVerifiedError):
        await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert await count(session, UserModel) == 0


async def test_unverified_email_not_linked_existing_user(session):
    await make_password_user(session)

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
    await make_password_user(session, is_active=False, is_verified=True)

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())

    assert await count(session, OAuthAccountModel) == 0


async def test_inactive_linked_user_rejected(session):
    user = await get_or_create_oauth_user(session, oauth_info())
    user.is_active = False
    await session.commit()

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())


# issue_tokens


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
