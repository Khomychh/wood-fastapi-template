import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Annotated, Any

from fastapi import Depends, Header, Response, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession

from wood.auth.oauth.base import OAuthProvider
from wood.auth.oauth.google import GoogleProvider
from wood.auth.schemas import AccessToken, TokenPair
from wood.auth.service import get_mfa_enabled
from wood.auth.tokens import InvalidTokenError, TokenClaims, TokenType, decode_token
from wood.core.config import API_PREFIX, settings
from wood.core.dependencies import SessionDep
from wood.core.errors import ApiError
from wood.users.models import UserModel
from wood.users.permissions import Permission, has_admin_access, has_permission

logger = logging.getLogger(__name__)

# Dependency. дістає токен із заголовка Authorization: Bearer і віддає його рядком
# не перевіряє його
oauth2_scheme = OAuth2PasswordBearer(tokenUrl=f"{API_PREFIX}/auth/login")

# Скільки часу після входу дозволені чутливі дії
RECENT_LOGIN_MAX_AGE = timedelta(minutes=10)
CURRENT_USER_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_401_UNAUTHORIZED: {
        "description": "Missing, invalid or expired credentials"
    },
    status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
}


async def get_access_claims(
    token: Annotated[str, Depends(oauth2_scheme)],
) -> TokenClaims:
    try:
        return decode_token(token, TokenType.ACCESS)
    except InvalidTokenError as e:
        raise _credentials_exception() from e


AccessClaims = Annotated[TokenClaims, Depends(get_access_claims)]


async def get_current_user(claims: AccessClaims, session: SessionDep) -> UserModel:
    user = await session.get(UserModel, claims.user_id)
    if user is None:
        raise _credentials_exception()

    if not user.is_active:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        )
    return user


CurrentUser = Annotated[UserModel, Depends(get_current_user)]


async def require_recent_login(user: CurrentUser, claims: AccessClaims) -> UserModel:
    """Для чутливих дій (ввімкнення MFA тощо) мало валідного токена, потрібен нещодавній вхід.

    Інакше вкрадений токен дав би, наприклад, прив'язати MFA до чужого телефону й заблокувати
    власника. Refresh час входу не оновлює, тож вкрадений refresh-токен теж не допоможе
    """
    auth_time = claims.auth_time
    if auth_time is None or datetime.now(UTC) - auth_time > RECENT_LOGIN_MAX_AGE:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="reauthentication_required",
            detail="Sign in again to continue",
        )
    return user


RecentlyAuthenticatedUser = Annotated[UserModel, Depends(require_recent_login)]


def require_permission(
    permission: Permission,
) -> Callable[[UserModel, AsyncSession], Awaitable[UserModel]]:
    """Роут лише для тих, у кого є право: Depends(require_permission(Permission.X))"""

    async def dependency(user: CurrentUser, session: SessionDep) -> UserModel:
        if not has_permission(user, permission):
            logger.warning(
                "Permission denied",
                extra={"user_id": user.id, "required_permission": permission},
            )
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="permission_denied",
                detail="Not enough permissions",
            )
        # Акаунт персоналу — найцінніша ціль, тож самого пароля мало.
        # Право в API може мати й не персонал (гравець, студент) — від них MFA не вимагаємо
        if (
            settings.STAFF_REQUIRE_MFA
            and has_admin_access(user)
            and not await get_mfa_enabled(session, user.id)
        ):
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="mfa_required",
                detail="Multi-factor authentication is required",
            )
        return user

    return dependency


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


def is_native_client(x_client: Annotated[str | None, Header()] = None) -> bool:
    """Нативний застосунок (не браузер) просить токени в тілі заголовком X-Client: native"""
    return x_client == "native"


NativeClient = Annotated[bool, Depends(is_native_client)]

REFRESH_COOKIE = "refresh_token"
# Браузер надсилає cookie лише на /api/auth/..., а не з кожним запитом до API
REFRESH_COOKIE_PATH = f"{API_PREFIX}/auth"


def deliver_tokens(
    response: Response, tokens: TokenPair, native: bool
) -> TokenPair | AccessToken:
    """Віддає щойно видані токени клієнту. Так роблять усі endpoint'и, що видають токени.

    Нативному застосунку — обидва в тілі. Браузеру — access у тілі, а refresh
    у httpOnly cookie, яку JavaScript не прочитає
    """
    if native:
        return tokens
    response.set_cookie(
        REFRESH_COOKIE,
        tokens.refresh_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60,
        path=REFRESH_COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="strict",
    )
    return AccessToken(access_token=tokens.access_token)


def delete_refresh_cookie(response: Response) -> None:
    # Шлях і прапорці — як при встановленні, інакше браузер вважатиме це іншою cookie
    response.delete_cookie(
        REFRESH_COOKIE,
        path=REFRESH_COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="strict",
    )


def _credentials_exception() -> ApiError:
    return ApiError(
        status_code=status.HTTP_401_UNAUTHORIZED,
        code="invalid_token",
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
