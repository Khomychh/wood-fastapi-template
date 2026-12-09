import asyncio
from typing import Any

import httpx
import jwt

from wood.auth.oauth.base import OAuthError, OAuthUserInfo

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


class GoogleProvider:
    name = "google"

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        jwks_client: jwt.PyJWKClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.jwks_client = jwks_client or jwt.PyJWKClient(GOOGLE_JWKS_URL)
        self.transport = transport

    async def exchange_code(
        self, *, code: str, code_verifier: str, redirect_uri: str
    ) -> OAuthUserInfo:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }
        try:
            async with httpx.AsyncClient(
                transport=self.transport, timeout=10
            ) as client:
                response = await client.post(GOOGLE_TOKEN_URL, data=data)
        except httpx.HTTPError as e:
            raise OAuthError("Google token endpoint is unavailable") from e

        if response.status_code != httpx.codes.OK:
            raise OAuthError(f"Google rejected the authorization code: {response.text}")

        id_token = response.json().get("id_token")
        if not id_token:
            raise OAuthError("Google response has no id_token")
        return await self.verify_id_token(id_token)

    async def verify_id_token(self, token: str) -> OAuthUserInfo:
        try:
            payload = await asyncio.to_thread(self._decode, token)
        except jwt.PyJWTError as e:
            raise OAuthError("Invalid Google token") from e

        email = payload.get("email")
        if not email:
            raise OAuthError("Google token has no email")

        return OAuthUserInfo(
            provider=self.name,
            sub=payload["sub"],  # Обов'язкове поле, jwt.decode уже перевірив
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
