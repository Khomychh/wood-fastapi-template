import asyncio

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from wood.models import UserGroupModel, UserModel
from wood.models.users import UserGroupEnum
from wood.schemas.users import UserCreate
from wood.security.passwords import hash_password, verify_password
from wood.services.exceptions import InvalidCredentialsError, UserAlreadyExistsError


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
