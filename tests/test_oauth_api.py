import pytest
from sqlalchemy import func, select, update

from tests.conftest import EMAIL
from wood.api.deps import get_oauth_providers
from wood.config import settings
from wood.main import app
from wood.models import OAuthAccountModel, UserModel
from wood.security.oauth.base import OAuthError, OAuthUserInfo
from wood.security.oauth.google import GoogleProvider
from wood.security.tokens import TokenType, decode_token

URL = "/auth/oauth/google"
GOOD_TOKEN = "good_token"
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

    async def get_user_info(self, token: str) -> OAuthUserInfo:
        if token != GOOD_TOKEN:
            raise OAuthError("Invalid token")
        return self.info


@pytest.fixture
def fake_provider(client):
    provider = FakeProvider()
    app.dependency_overrides[get_oauth_providers] = lambda: {"google": provider}
    return provider


async def oauth_login(client, token: str = GOOD_TOKEN, url: str = URL):
    return await client.post(url, json={"token": token})


async def count(session, model) -> int:
    return await session.scalar(select(func.count()).select_from(model))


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
    assert r.json()["detail"] == "Unknown OAuth provider: github"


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


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({}, id="empty-body"),
        pytest.param({"id_token": "x"}, id="wrong-field-name"),
        pytest.param({"token": None}, id="null-token"),
    ],
)
async def test_invalid_body(client, fake_provider, body):
    r = await client.post(URL, json=body)
    assert r.status_code == 422


@pytest.fixture
def clear_providers_cache():
    get_oauth_providers.cache_clear()
    yield
    get_oauth_providers.cache_clear()


def test_google_registered_when_client_id_set(monkeypatch, clear_providers_cache):
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "my-client-id")
    google = get_oauth_providers()["google"]
    assert isinstance(google, GoogleProvider)
    assert google.client_id == "my-client-id"


async def test_google_disabled_without_client_id(
    client, monkeypatch, clear_providers_cache
):
    # noinspection PyUnresolvedReferences
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", None)
    assert get_oauth_providers() == {}
    r = await oauth_login(client)
    assert r.status_code == 404


async def test_invalid_token(client, session, fake_provider):
    r = await oauth_login(client, token="bad-token")
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid OAuth token"
    assert await count(session, UserModel) == 0
