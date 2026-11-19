import asyncio
from typing import Any

import jwt

from wood.security.oauth.base import OAuthError, OAuthUserInfo

GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


class GoogleProvider:
    name = "google"

    def __init__(self, client_id: str, jwks_client: jwt.PyJWKClient | None = None):
        self.client_id = client_id
        self.jwks_client = jwks_client or jwt.PyJWKClient(GOOGLE_JWKS_URL)

    async def get_user_info(self, token: str) -> OAuthUserInfo:
        try:
            payload = await asyncio.to_thread(self._decode, token)
        except jwt.PyJWTError as e:
            raise OAuthError("Invalid Google token") from e

        email = payload.get("email")
        if not email:
            raise OAuthError("Google token has no email")

        return OAuthUserInfo(
            provider=self.name,
            sub=payload.get("sub"),
            email=email,
            email_verified=payload.get("email_verified") is True,
        )

    def _decode(self, token: str) -> dict[str, Any]:
        """Дістає ключ Google за kid і перевіряє підпис та claims"""
        signing_key = self.jwks_client.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            issuer=GOOGLE_ISSUERS,
            audience=self.client_id,
            options={"require": ["exp", "iat", "iss", "sub", "aud"]},
        )
