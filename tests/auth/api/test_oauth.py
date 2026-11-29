import pytest
from pydantic import SecretStr
from sqlalchemy import select, update

from tests.helpers import EMAIL, count, until_rate_limited
from wood.auth.dependencies import get_oauth_providers
from wood.auth.models import OAuthAccountModel
from wood.auth.oauth.base import OAuthError, OAuthUserInfo
from wood.auth.oauth.google import GoogleProvider
from wood.auth.tokens import TokenType, decode_token
from wood.core.config import settings
from wood.main import app
from wood.users.models import UserModel

URL = "/auth/oauth/google"
GOOD_CODE = "good_code"
CODE_VERIFIER = "v" * 43
REDIRECT_URI = "http://localhost:3000/auth/google/callback"
SUB = "good-sub-1"


class FakeProvider:
    name = "google"

    def __init__(self) -> None:
        self.info = OAuthUserInfo(
            provider=self.name,
            sub=SUB,
            email=EMAIL,
            email_verified=True,
        )

    async def exchange_code(
        self, *, code: str, code_verifier: str, redirect_uri: str
    ) -> OAuthUserInfo:
        if (code, code_verifier, redirect_uri) != (
            GOOD_CODE,
            CODE_VERIFIER,
            REDIRECT_URI,
        ):
            raise OAuthError("Invalid code")
        return self.info


@pytest.fixture
def fake_provider(client):
    provider = FakeProvider()
    app.dependency_overrides[get_oauth_providers] = lambda: {"google": provider}
    return provider


async def oauth_login(client, code: str = GOOD_CODE, url: str = URL):
    return await client.post(
        url,
        json={
            "code": code,
            "code_verifier": CODE_VERIFIER,
            "redirect_uri": REDIRECT_URI,
        },
    )


async def test_creates_user_returns_tokens(client, session, fake_provider):
    r = await oauth_login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer"

    user = await session.scalar(select(UserModel).where(UserModel.email == EMAIL))
    assert user is not None
    assert decode_token(body["access_token"], TokenType.ACCESS).user_id == user.id
    assert decode_token(body["refresh_token"], TokenType.REFRESH).user_id == user.id
    assert await count(session, OAuthAccountModel) == 1


async def test_unknown_provider(client, fake_provider):
    r = await oauth_login(client, url="/auth/oauth/github")
    assert r.status_code == 404


async def test_email_not_verified(client, session, fake_provider):
    fake_provider.info = OAuthUserInfo(
        provider="google",
        sub=SUB,
        email=EMAIL,
        email_verified=False,
    )
    r = await oauth_login(client)
    assert r.status_code == 403
    assert r.json()["detail"] == "Email is not verified"
    assert await count(session, UserModel) == 0


async def test_inactive_user(client, session, fake_provider):
    await oauth_login(client)
    await session.execute(update(UserModel).values(is_active=False))
    await session.commit()

    r = await oauth_login(client)
    assert r.status_code == 403
    assert r.json()["detail"] == "User is inactive"


async def test_empty_body(client, fake_provider):
    r = await client.post(URL, json={})
    assert r.status_code == 422


@pytest.fixture
def clear_providers_cache():
    get_oauth_providers.cache_clear()
    yield
    get_oauth_providers.cache_clear()


def test_google_registered_when_configured(monkeypatch, clear_providers_cache):
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "my-client-id")
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", SecretStr("my-secret"))
    google = get_oauth_providers()["google"]
    assert isinstance(google, GoogleProvider)
    assert google.client_id == "my-client-id"
    assert google.client_secret == "my-secret"


@pytest.mark.parametrize(
    ("client_id", "client_secret"),
    [(None, SecretStr("my-secret")), ("my-client-id", None)],
)
async def test_google_disabled_without_credentials(
    client, monkeypatch, clear_providers_cache, client_id, client_secret
):
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", client_id)
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", client_secret)
    assert get_oauth_providers() == {}
    r = await oauth_login(client)
    assert r.status_code == 404


async def test_invalid_code(client, session, fake_provider):
    r = await oauth_login(client, code="bad-code")
    assert r.status_code == 401
    assert await count(session, UserModel) == 0


async def test_oauth_rate_limited(client, fake_provider):
    await until_rate_limited(lambda _: oauth_login(client, code="bad-code"))
