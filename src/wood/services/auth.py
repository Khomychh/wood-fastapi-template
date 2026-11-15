import asyncio
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from wood.models import UserModel
from wood.schemas.users import normalize_email
from wood.security.passwords import verify_and_update_password, verify_dummy_password
from wood.services.exceptions import InactiveUserError, InvalidCredentialsError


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
