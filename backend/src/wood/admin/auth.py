import time

from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request
from starlette_admin.auth import AdminUser, AuthProvider
from starlette_admin.exceptions import LoginFailed

from wood.auth.exceptions import (
    InactiveUserError,
    InvalidCredentialsError,
    InvalidMfaCodeError,
    MfaRequiredError,
)
from wood.auth.service import get_admin_user, login_admin
from wood.core.config import settings
from wood.core.rate_limit import RateLimitExceededError, check_rate_limit, client_ip
from wood.users.exceptions import PermissionDeniedError
from wood.users.schemas import normalize_email


class AdminAuthProvider(AuthProvider):
    async def login(
        self, username: str, password: str, remember_me: bool, request: Request
    ) -> None:
        session: AsyncSession = request.state.session
        code = str((await request.form()).get("code") or "")
        try:
            await check_rate_limit("10/minute", "admin_login", client_ip(request))
            await check_rate_limit("5/minute", "admin_login", normalize_email(username))
            user = await login_admin(session, username, password, code)
        except RateLimitExceededError as e:
            raise LoginFailed("Too many attempts, try again later") from e
        except MfaRequiredError as e:
            raise LoginFailed("Enable two-factor authentication first") from e
        except (
            InvalidCredentialsError,
            InactiveUserError,
            PermissionDeniedError,
            InvalidMfaCodeError,
        ) as e:
            # Одна відповідь на все: не підказуємо, який з факторів неправильний
            raise LoginFailed("Invalid email, password or code") from e

        request.session.clear()
        request.session.update({"user_id": user.id, "login_at": int(time.time())})

    async def authenticate(self, request: Request) -> AdminUser | None:
        user_id = request.session.get("user_id")
        login_at = request.session.get("login_at")
        if user_id is None or login_at is None:
            return None
        if time.time() - login_at >= settings.ADMIN_SESSION_MAX_HOURS * 3600:
            request.session.clear()
            return None

        # Права, активність і MFA перевіряються в БД на кожен запит, тож забрати доступ можна одразу
        user = await get_admin_user(request.state.session, user_id)
        if user is None:
            request.session.clear()
            return None

        # Розділи адмінки беруть звідси, хто виконує дію (admin_user зайняте бібліотекою)
        request.state.staff_user = user
        return AdminUser(username=user.email)

    async def logout(self, request: Request) -> None:
        request.session.clear()
