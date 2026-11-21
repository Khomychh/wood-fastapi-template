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

    async def get_user_info(self, token: str) -> OAuthUserInfo:
        """Перевіряє токен від клієнта і повертає дані юзера. Кидає OAuthError, якщо токен не валідний"""
        ...
