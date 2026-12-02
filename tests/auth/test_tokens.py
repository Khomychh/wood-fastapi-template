from datetime import UTC, datetime, timedelta

import jwt
import pytest

from wood.auth.tokens import (
    ALGORITHM,
    InvalidTokenError,
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
)
from wood.core.config import settings


def _encode(payload: dict, secret: str | None = None) -> str:
    """Функція потрібна для генерації зламаних токенів"""
    secret = secret or settings.SECRET_KEY.get_secret_value()
    return jwt.encode(payload, secret, algorithm=ALGORITHM)


def _valid_payload(**overrides) -> dict:
    """Функція повертає повністю валідний payload, в якому можна змінювати одне поле (sub="abc") або видалити одне (del payload["sub"])"""
    now = datetime.now(UTC)
    payload = {
        "sub": "19",
        "type": TokenType.ACCESS,
        "iat": now,
        "exp": now + timedelta(minutes=5),
        "jti": "x",
    }
    return payload | overrides


def test_helper_payload_is_accepted():
    """Функція перевіряє, що функція _valid_payload повертає валідний payload"""
    assert decode_token(_encode(_valid_payload()), TokenType.ACCESS).user_id == 19


def test_access_token_roundtrip():
    assert decode_token(create_access_token(19), TokenType.ACCESS).user_id == 19


def test_access_token_carries_auth_time():
    logged_in = datetime.now(UTC) - timedelta(hours=1)
    claims = decode_token(
        create_access_token(19, auth_time=logged_in), TokenType.ACCESS
    )
    assert claims.auth_time == logged_in.replace(microsecond=0)


def test_access_token_without_auth_time():
    assert decode_token(create_access_token(19), TokenType.ACCESS).auth_time is None


def test_refresh_token_roundtrip():
    token, claims = create_refresh_token(19)
    assert decode_token(token, TokenType.REFRESH) == claims


def test_access_token_rejected_as_refresh():
    with pytest.raises(InvalidTokenError):
        decode_token(create_access_token(19), TokenType.REFRESH)


def test_refresh_token_rejected_as_access():
    with pytest.raises(InvalidTokenError):
        decode_token(create_refresh_token(19)[0], TokenType.ACCESS)


def test_expired_token_rejected():
    past = datetime.now(UTC) - timedelta(minutes=10)
    token = _encode(_valid_payload(iat=past, exp=past + timedelta(minutes=5)))
    with pytest.raises(InvalidTokenError):
        decode_token(token, TokenType.ACCESS)


def test_token_signed_with_other_secret_rejected():
    token = _encode(_valid_payload(), secret="x" * 32)
    with pytest.raises(InvalidTokenError):
        decode_token(token, TokenType.ACCESS)


@pytest.mark.parametrize("claim", ["sub", "iat", "exp", "jti", "type"])
def test_missing_required_claim_rejected(claim: str):
    payload = _valid_payload()
    del payload[claim]
    with pytest.raises(InvalidTokenError):
        decode_token(_encode(payload), TokenType.ACCESS)


def test_tokens_are_unique():
    first = create_access_token(19)
    second = create_access_token(19)
    assert first != second


@pytest.mark.parametrize("token", ["", "abc", "a.b.c"])
def test_garbage_token_rejected(token: str):
    with pytest.raises(InvalidTokenError):
        decode_token(token, TokenType.ACCESS)


def test_non_numeric_sub_rejected():
    with pytest.raises(InvalidTokenError):
        decode_token(_encode(_valid_payload(sub="abc")), TokenType.ACCESS)


def test_refresh_token_expiry_capped_by_not_after():
    not_after = datetime.now(UTC) + timedelta(days=1)
    token, claims = create_refresh_token(19, not_after=not_after)
    assert claims.expires_at == not_after.replace(microsecond=0)
    assert decode_token(token, TokenType.REFRESH) == claims


def test_later_not_after_does_not_extend_refresh_token():
    before = datetime.now(UTC)
    _, claims = create_refresh_token(19, not_after=before + timedelta(days=365))

    assert claims.expires_at <= datetime.now(UTC) + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
