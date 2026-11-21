from functools import lru_cache
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from wood.config import settings
from wood.db import get_session
from wood.models import UserModel
from wood.security.oauth.base import OAuthProvider
from wood.security.oauth.google import GoogleProvider
from wood.security.tokens import InvalidTokenError, TokenType, decode_token

SessionDep = Annotated[AsyncSession, Depends(get_session)]

# Dependency. дістає токен із заголовка Authorization: Bearer і віддає його рядком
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
        claims = decode_token(token, TokenType.ACCESS)
    except InvalidTokenError as e:
        raise credentials_exception from e

    user = await session.get(UserModel, claims.user_id)
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is inactive",
        )
    return user


CurrentUser = Annotated[UserModel, Depends(get_current_user)]


@lru_cache  # Потрібно, бо PyJWKClient всередині GoogleProvider кешує ключі Google
def get_oauth_providers() -> dict[str, OAuthProvider]:
    providers: dict[str, OAuthProvider] = {}
    if settings.GOOGLE_CLIENT_ID:
        providers["google"] = GoogleProvider(settings.GOOGLE_CLIENT_ID)
    return providers


def get_oauth_provider(
    provider: str,
    providers: Annotated[dict[str, OAuthProvider], Depends(get_oauth_providers)],
) -> OAuthProvider:
    oauth_provider = providers.get(provider)
    if oauth_provider is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Unknown OAuth provider: {provider}",
        )
    return oauth_provider


OAuthProviderDep = Annotated[OAuthProvider, Depends(get_oauth_provider)]
