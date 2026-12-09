import pytest
from pydantic import SecretStr
from sqlalchemy import select, update

from tests.helpers import (
    EMAIL,
    NATIVE,
    assert_error,
    count,
    make_admin,
    make_user,
    refresh_cookie,
    totp_code,
    until_rate_limited,
)
from wood.auth.dependencies import get_oauth_providers
from wood.auth.models import OAuthAccountModel
from wood.auth.oauth.base import OAuthError, OAuthUserInfo
from wood.auth.oauth.google import GoogleProvider
from wood.auth.service import invite_user_by_admin
from wood.auth.tokens import TokenType, decode_token
from wood.core.config import settings
from wood.main import app
from wood.users.models import UserGroupEnum, UserModel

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


async def oauth_login(
    client, code: str = GOOD_CODE, url: str = URL, headers: dict | None = None
):
    return await client.post(
        url,
        headers=headers,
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
    assert decode_token(refresh_cookie(r), TokenType.REFRESH).user_id == user.id
    assert await count(session, OAuthAccountModel) == 1


async def test_unknown_provider(client, fake_provider):
    r = await oauth_login(client, url="/auth/oauth/github")
    assert_error(r, 404, "unknown_oauth_provider")


async def test_email_not_verified(client, session, fake_provider):
    fake_provider.info = OAuthUserInfo(
        provider="google",
        sub=SUB,
        email=EMAIL,
        email_verified=False,
    )
    r = await oauth_login(client)
    assert_error(r, 403, "email_not_verified")
    assert await count(session, UserModel) == 0


async def test_inactive_user(client, session, fake_provider):
    await oauth_login(client)
    await session.execute(update(UserModel).values(is_active=False))
    await session.commit()

    r = await oauth_login(client)
    assert_error(r, 403, "user_inactive")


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
    assert_error(r, 401, "invalid_authorization_code")
    assert await count(session, UserModel) == 0


async def test_oauth_rate_limited(client, fake_provider):
    await until_rate_limited(lambda _: oauth_login(client, code="bad-code"))


async def test_mfa_user_gets_mfa_token(client, session, fake_provider, enabled_mfa):
    r = await oauth_login(client)
    assert r.status_code == 200
    body = r.json()
    assert "access_token" not in body

    # Прив'язка Google-акаунта збережена, але вхід ще не завершено
    assert await count(session, OAuthAccountModel) == 1
    user = await session.scalar(select(UserModel).where(UserModel.email == EMAIL))

    r = await client.post(
        "/auth/mfa/verify",
        json={
            "mfa_token": body["mfa_token"],
            "code": totp_code(enabled_mfa["secret"], steps_ahead=1),
        },
    )
    assert r.status_code == 200
    assert decode_token(r.json()["access_token"], TokenType.ACCESS).user_id == user.id


async def test_native_client_gets_both_tokens_in_body(client, fake_provider):
    r = await oauth_login(client, headers=NATIVE)
    assert r.status_code == 200
    assert "refresh_token" in r.json()
    assert "set-cookie" not in r.headers


async def test_registration_closed_new_user(
    client, session, fake_provider, monkeypatch
):
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)

    r = await oauth_login(client)
    assert_error(r, 403, "registration_closed")
    assert await count(session, UserModel) == 0
    assert await count(session, OAuthAccountModel) == 0


async def test_registration_closed_existing_user_links(
    client, session, fake_provider, monkeypatch
):
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)
    await make_user(session, is_verified=True)

    r = await oauth_login(client)
    assert r.status_code == 200
    assert await count(session, OAuthAccountModel) == 1


async def test_invited_user_accepts_via_oauth_with_registration_closed(
    client, session, fake_provider, monkeypatch
):
    # Запрошений натиснув «Увійти через Google» замість того, щоб задати пароль
    invited_email = "invited@example.com"
    owner = await make_admin(session)
    invited, invite_token = await invite_user_by_admin(
        session, owner, invited_email, UserGroupEnum.USER
    )
    fake_provider.info = OAuthUserInfo(
        provider="google", sub=SUB, email=invited_email, email_verified=True
    )
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)

    r = await oauth_login(client)

    assert r.status_code == 200
    await session.refresh(invited)
    assert invited.is_verified is True
    # Запрошення прийняте, тож старе посилання вже не дає задати пароль
    r = await client.post(
        "/auth/accept-invite",
        json={"token": invite_token, "password": "bright cedar lantern"},
    )
    assert_error(r, 400, "invalid_email_token")
