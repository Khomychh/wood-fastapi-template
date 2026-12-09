import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

import jwt

from wood.core.config import settings

ALGORITHM = "HS256"


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"
    MFA = "mfa"


class InvalidTokenError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class TokenClaims:
    user_id: int
    jti: str
    expires_at: datetime
    # Коли користувач востаннє входив (паролем чи через OAuth). Refresh його не оновлює.
    # None — невідомо, тобто вхід не вважається нещодавнім
    auth_time: datetime | None = None


def _create_token(
    user_id: int,
    token_type: TokenType,
    expires_delta: timedelta,
    not_after: datetime | None = None,
    auth_time: datetime | None = None,
) -> tuple[str, TokenClaims]:
    now = datetime.now(UTC).replace(microsecond=0)
    expires_at = now + expires_delta
    if not_after is not None:
        # Токен не може жити довше за сесію
        expires_at = min(expires_at, not_after.replace(microsecond=0))
    claims = TokenClaims(
        user_id=user_id,
        jti=uuid.uuid4().hex,
        expires_at=expires_at,
        auth_time=auth_time.replace(microsecond=0) if auth_time is not None else None,
    )
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "type": token_type.value,
        "iat": now,
        "exp": claims.expires_at,
        "jti": claims.jti,
    }
    if claims.auth_time is not None:
        # Назва й формат (секунди) — як в OpenID Connect
        payload["auth_time"] = int(claims.auth_time.timestamp())
    token = jwt.encode(
        payload, settings.SECRET_KEY.get_secret_value(), algorithm=ALGORITHM
    )
    return token, claims


def create_access_token(user_id: int, auth_time: datetime | None = None) -> str:
    token, _ = _create_token(
        user_id,
        TokenType.ACCESS,
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
        auth_time=auth_time,
    )
    return token


def create_refresh_token(
    user_id: int, not_after: datetime | None = None
) -> tuple[str, TokenClaims]:
    return _create_token(
        user_id,
        TokenType.REFRESH,
        timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        not_after=not_after,
    )


def create_mfa_token(user_id: int) -> str:
    token, _ = _create_token(
        user_id,
        TokenType.MFA,
        timedelta(minutes=settings.MFA_TOKEN_EXPIRE_MINUTES),
    )
    return token


def decode_token(token: str, expected_type: TokenType) -> TokenClaims:
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY.get_secret_value(),
            algorithms=[ALGORITHM],
            options={
                "require": [
                    "exp",  # Коли токен спливає
                    "iat",  # Коли токен створений
                    "sub",  # Чий це токен. user_id
                    "type",  # Тип токена
                    "jti",  # Унікальний ідентифікатор токена
                ]
            },
        )
        if payload.get("type") != expected_type.value:
            raise InvalidTokenError("Invalid token type")
        auth_time = payload.get("auth_time")
        return TokenClaims(
            # [] а не get(): ці поля обов'язкові (require вище), тож вони точно є
            user_id=int(payload["sub"]),
            jti=payload["jti"],
            expires_at=datetime.fromtimestamp(payload["exp"], UTC),
            auth_time=(
                datetime.fromtimestamp(auth_time, UTC)
                if auth_time is not None
                else None
            ),
        )
    except (jwt.PyJWTError, ValueError, TypeError) as e:
        raise InvalidTokenError("Invalid token") from e
