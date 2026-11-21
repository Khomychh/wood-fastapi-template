import asyncio
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from wood.auth.exceptions import (
    EmailNotVerifiedError,
    InactiveUserError,
    InvalidCredentialsError,
    UserAlreadyExistsError,
)
from wood.auth.models import OAuthAccountModel, RefreshTokenModel
from wood.auth.oauth.base import OAuthUserInfo
from wood.auth.passwords import (
    hash_password,
    verify_and_update_password,
    verify_dummy_password,
    verify_password,
)
from wood.auth.schemas import TokenPair, UserCreate
from wood.auth.tokens import create_access_token, create_refresh_token
from wood.users.models import UserGroupEnum, UserGroupModel, UserModel
from wood.users.schemas import normalize_email


async def register_user(session: AsyncSession, data: UserCreate) -> UserModel:
    hashed = await asyncio.to_thread(hash_password, data.password)
    stmt = select(UserGroupModel).where(UserGroupModel.name == UserGroupEnum.USER)
    user_group = (await session.scalars(stmt)).one()

    user = UserModel(
        email=data.email,
        hashed_password=hashed,
        group=user_group,
    )  # is_active, is_verified мають значення за замовчуванням, тому не передаємо

    session.add(user)
    try:
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise UserAlreadyExistsError(data.email) from e

    return user


async def change_password(
    session: AsyncSession,
    user: UserModel,
    current_password: str | None,
    new_password: str,
) -> None:
    if user.hashed_password is not None:
        if current_password is None:
            raise InvalidCredentialsError
        ok = await asyncio.to_thread(
            verify_password, current_password, user.hashed_password
        )
        if not ok:
            raise InvalidCredentialsError

    user.hashed_password = await asyncio.to_thread(hash_password, new_password)
    await session.commit()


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
        .join(OAuthAccountModel, OAuthAccountModel.user_id == UserModel.id)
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


async def issue_tokens(session: AsyncSession, user_id: int) -> TokenPair:
    """Видає пару токенів і зберігає jti refresh-токена в БД."""
    refresh_token, claims = create_refresh_token(user_id)
    session.add(
        RefreshTokenModel(jti=claims.jti, user_id=user_id, expires_at=claims.expires_at)
    )
    await session.commit()

    access_token = create_access_token(user_id)
    return TokenPair(access_token=access_token, refresh_token=refresh_token)
