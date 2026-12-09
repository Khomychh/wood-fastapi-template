from dataclasses import dataclass
from typing import Protocol


class OAuthError(Exception):
    """Провайдер не підтвердив особу: токен не валідний, прострочений або чужий"""


@dataclass(frozen=True, slots=True)
class OAuthUserInfo:
    """Підтверджені дані користувача від провайдера OAuth"""

    provider: str  # Наприклад "google"
    sub: str  # Постійний унікальний ідентифікатор користувача в провайдера, email може змінитися
    email: str
    email_verified: bool


class OAuthProvider(Protocol):
    name: str

    async def exchange_code(
        self, *, code: str, code_verifier: str, redirect_uri: str
    ) -> OAuthUserInfo:
        """Обмінює authorization code на дані юзера. Кидає OAuthError, якщо провайдер не підтвердив особу"""
