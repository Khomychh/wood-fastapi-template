import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import jwt

from wood.config import settings
from wood.schemas.auth import TokenPair

ALGORITHM = "HS256"


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"


class InvalidTokenError(Exception):
    pass


def _create_token(user_id: int, token_type: TokenType, expires_delta: timedelta) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user_id),
        "type": token_type.value,
        "iat": now,
        "exp": now + expires_delta,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(
        payload, settings.SECRET_KEY.get_secret_value(), algorithm=ALGORITHM
    )


def create_access_token(user_id: int) -> str:
    return _create_token(
        user_id,
        TokenType.ACCESS,
        timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    )


def create_refresh_token(user_id: int) -> str:
    return _create_token(
        user_id, TokenType.REFRESH, timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )


def decode_token(token: str, expected_type: TokenType) -> int:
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
        return int(payload.get("sub"))
    except (jwt.PyJWTError, ValueError) as e:
        raise InvalidTokenError("Invalid token") from e


def issue_tokens(user_id: int) -> TokenPair:
    access_token = create_access_token(user_id)
    refresh_token = create_refresh_token(user_id)
    return TokenPair(access_token=access_token, refresh_token=refresh_token)
