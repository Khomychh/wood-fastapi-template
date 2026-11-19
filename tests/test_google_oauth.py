from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from wood.security.oauth.base import OAuthError, OAuthUserInfo
from wood.security.oauth.google import GoogleProvider

CLIENT_ID = "test_client_id.apps.googleusercontent.com"
KID = "test_kid"

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _jwks() -> dict:
    """Те саме, що повертає https://www.googleapis.com/oauth2/v3/certs, але з нашим ключем"""
    jwk = RSAAlgorithm.to_jwk(PRIVATE_KEY.public_key(), as_dict=True)
    return {"keys": [jwk | {"kid": KID, "alg": "RS256", "use": "sig"}]}


def _valid_payload(**overrides) -> dict:
    now = datetime.now(UTC)
    payload = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "sub": "1234567890",
        "email": "test@example.com",
        "email_verified": True,
        "iat": now,
        "exp": now + timedelta(minutes=5),
    }
    return payload | overrides


def _encode(payload: dict, key=PRIVATE_KEY, kid: str = KID) -> str:
    return jwt.encode(payload, key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture
def jwks_client(monkeypatch) -> jwt.PyJWKClient:
    """Справжній PyJWKClient, але замість HTTP-запиту віддає наш JWKS"""
    client = jwt.PyJWKClient("https://example.invalid/certs")
    monkeypatch.setattr(client, "fetch_data", _jwks)
    return client


@pytest.fixture
def provider(jwks_client) -> GoogleProvider:
    return GoogleProvider(CLIENT_ID, jwks_client=jwks_client)


async def test_valid_token_returns_user_info(provider):
    info = await provider.get_user_info(_encode(_valid_payload()))
    assert info == OAuthUserInfo(
        provider="google",
        sub="1234567890",
        email="test@example.com",
        email_verified=True,
    )


@pytest.mark.parametrize(
    "issuer", ["https://accounts.google.com", "accounts.google.com"]
)
async def test_both_google_issuer_accepted(provider, issuer):
    info = await provider.get_user_info(_encode(_valid_payload(iss=issuer)))
    assert info == OAuthUserInfo(
        provider="google",
        sub="1234567890",
        email="test@example.com",
        email_verified=True,
    )


@pytest.mark.parametrize("value", [False, "true"])
async def test_email_not_verified_unless_true(provider, value):
    info = await provider.get_user_info(_encode(_valid_payload(email_verified=value)))
    assert info.email_verified is False


async def test_wrong_audience_rejected(provider):
    token = _encode(_valid_payload(aud="someone-else.apps.googleusercontent.com"))
    with pytest.raises(OAuthError):
        await provider.get_user_info(token)


async def test_wrong_issuer_rejected(provider):
    token = _encode(_valid_payload(iss="https://evil.example.com"))
    with pytest.raises(OAuthError):
        await provider.get_user_info(token)


async def test_expired_token_rejected(provider):
    past = datetime.now(UTC) - timedelta(hours=2)
    token = _encode(_valid_payload(iat=past, exp=past + timedelta(hours=1)))
    with pytest.raises(OAuthError):
        await provider.get_user_info(token)


async def test_token_signed_with_other_key_rejected(provider):
    token = _encode(_valid_payload(), key=OTHER_PRIVATE_KEY)
    with pytest.raises(OAuthError):
        await provider.get_user_info(token)


async def test_hs256_token_rejected(provider):
    """Атака alg confusion: токен підписаний симетрично, а не ключем Google"""
    token = jwt.encode(
        _valid_payload(), "x" * 32, algorithm="HS256", headers={"kid": KID}
    )
    with pytest.raises(OAuthError):
        await provider.get_user_info(token)


@pytest.mark.parametrize("claim", ["iss", "aud", "sub", "exp", "iat"])
async def test_missing_required_claim_rejected(provider, claim):
    payload = _valid_payload()
    del payload[claim]
    with pytest.raises(OAuthError):
        await provider.get_user_info(_encode(payload))


@pytest.mark.parametrize("email", [None, ""])
async def test_token_without_email_rejected(provider, email):
    payload = _valid_payload(email=email)
    if email is None:
        del payload["email"]
    with pytest.raises(OAuthError):
        await provider.get_user_info(_encode(payload))


async def test_jwks_network_error_raises_oauth_error(monkeypatch):
    client = jwt.PyJWKClient("https://example.invalid/certs")

    def fail():
        raise jwt.PyJWKClientConnectionError("Google is down")

    monkeypatch.setattr(client, "fetch_data", fail)
    provider = GoogleProvider(CLIENT_ID, jwks_client=client)
    with pytest.raises(OAuthError):
        await provider.get_user_info(_encode(_valid_payload()))
