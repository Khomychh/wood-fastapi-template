import logging
from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import Annotated, Any

from fastapi import Depends, status
from fastapi.security import OAuth2PasswordBearer

from wood.auth.oauth.base import OAuthProvider
from wood.auth.oauth.google import GoogleProvider
from wood.auth.tokens import InvalidTokenError, TokenType, decode_token
from wood.core.config import settings
from wood.core.dependencies import SessionDep
from wood.core.errors import ApiError
from wood.users.models import UserGroupEnum, UserModel

logger = logging.getLogger(__name__)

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
    credentials_exception = ApiError(
        status_code=status.HTTP_401_UNAUTHORIZED,
        code="invalid_token",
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
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        )
    return user


CurrentUser = Annotated[UserModel, Depends(get_current_user)]


def require_groups(
    *groups: UserGroupEnum,
) -> Callable[[UserModel], Awaitable[UserModel]]:
    async def dependency(user: CurrentUser) -> UserModel:
        if user.is_superuser or user.group.name in groups:
            return user
        logger.warning(
            "Permission denied",
            extra={
                "user_id": user.id,
                "required_groups": [g.value for g in groups],
            },
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="permission_denied",
            detail="Not enough permissions",
        )

    return dependency


ModeratorUser = Annotated[
    UserModel, Depends(require_groups(UserGroupEnum.MODERATOR, UserGroupEnum.ADMIN))
]
AdminUser = Annotated[UserModel, Depends(require_groups(UserGroupEnum.ADMIN))]


@lru_cache  # Потрібно, бо PyJWKClient всередині GoogleProvider кешує ключі Google
def get_oauth_providers() -> dict[str, OAuthProvider]:
    providers: dict[str, OAuthProvider] = {}
    if settings.GOOGLE_CLIENT_ID and settings.GOOGLE_CLIENT_SECRET:
        providers["google"] = GoogleProvider(
            settings.GOOGLE_CLIENT_ID, settings.GOOGLE_CLIENT_SECRET.get_secret_value()
        )
    return providers


def get_oauth_provider(
    provider: str,
    providers: Annotated[dict[str, OAuthProvider], Depends(get_oauth_providers)],
) -> OAuthProvider:
    oauth_provider = providers.get(provider)
    if oauth_provider is None:
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="unknown_oauth_provider",
            detail=f"Unknown OAuth provider: {provider}",
        )
    return oauth_provider


OAuthProviderDep = Annotated[OAuthProvider, Depends(get_oauth_provider)]
