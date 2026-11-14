from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from wood.db import get_session
from wood.models import UserModel
from wood.security.tokens import InvalidTokenError, TokenType, decode_token

SessionDep = Annotated[AsyncSession, Depends(get_session)]

# dependency. дістає токен із заголовка Authorization: Bearer і віддає його рядком
# не перевіряє його
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


CURRENT_USER_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_401_UNAUTHORIZED: {
        "description": "Missing, invalid or expired credentials"
    },
    status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
}


async def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    session: SessionDep,
) -> UserModel:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        user_id = decode_token(token, TokenType.ACCESS)
    except InvalidTokenError as e:
        raise credentials_exception from e

    user = await session.get(UserModel, user_id)
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is inactive",
        )
    return user


CurrentUser = Annotated[UserModel, Depends(get_current_user)]
