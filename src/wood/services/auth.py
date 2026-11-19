import asyncio
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from wood.models import OAuthAccountModel, UserGroupModel, UserModel
from wood.models.users import UserGroupEnum
from wood.schemas.users import normalize_email
from wood.security.oauth.base import OAuthUserInfo
from wood.security.passwords import verify_and_update_password, verify_dummy_password
from wood.services.exceptions import (
    EmailNotVerifiedError,
    InactiveUserError,
    InvalidCredentialsError,
)


async def authenticate(session: AsyncSession, email: str, password: str) -> UserModel:
    email = normalize_email(email)

    stmt = select(UserModel).where(UserModel.email == email)
    user = await session.scalar(stmt)

    if user is None or user.hashed_password is None:
        await asyncio.to_thread(verify_dummy_password, password)
        raise InvalidCredentialsError

    ok, new_hash = await asyncio.to_thread(
        verify_and_update_password, password, user.hashed_password
    )
    if not ok:
        raise InvalidCredentialsError

    if new_hash is not None:
        user.hashed_password = new_hash

    if not user.is_active:
        raise InactiveUserError

    user.last_login_at = datetime.now(UTC)
    await session.commit()
    return user


async def get_or_create_oauth_user(
    session: AsyncSession, info: OAuthUserInfo
) -> UserModel:
    # Спочатку пробуємо найти користувача за його OAuth-даними
    stmt = (
        select(UserModel)
        .join(UserModel.oauth_accounts)
        .where(
            OAuthAccountModel.provider == info.provider,
            OAuthAccountModel.provider_user_id == info.sub,
        )
    )
    user = await session.scalar(stmt)

    if user is not None:
        # Якщо користувач за його OAuth-даними вже існує, перевіряємо чи він активний
        if not user.is_active:
            raise InactiveUserError
    else:
        # Якщо користувача немає, то створюємо нового користувача
        if not info.email_verified:
            raise EmailNotVerifiedError

        # Перевіряємо чи користувач з таким email вже існує у нас
        email = normalize_email(info.email)
        user = await session.scalar(select(UserModel).where(UserModel.email == email))

        if user is None:
            # Якщо не існує, то створюємо нового користувача
            stmt = select(UserGroupModel).where(
                UserGroupModel.name == UserGroupEnum.USER
            )
            user_group = (await session.scalars(stmt)).one()
            user = UserModel(
                email=email, hashed_password=None, is_verified=True, group=user_group
            )

        else:
            # якщо користувач з таким email вже існує, то перевіряємо чи він активний
            if not user.is_active:
                raise InactiveUserError
            if not user.is_verified:
                user.is_verified = True

                # Акаунт міг створити хтось інший — забираємо в нього всі способи входу
                user.hashed_password = None

        session.add(
            OAuthAccountModel(
                provider=info.provider, provider_user_id=info.sub, user=user
            )
        )

    user.last_login_at = datetime.now(UTC)
    await session.commit()
    return user
