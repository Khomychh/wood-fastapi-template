"""Реєстр усіх ORM-моделей.

Alembic (autogenerate) і тести (create_all) бачать лише імпортовані моделі,
тому кожну нову модель треба додати сюди.
"""

from wood.auth.models import OAuthAccountModel, RefreshTokenModel
from wood.users.models import UserGroupModel, UserModel, UserProfileModel

__all__ = [
    "OAuthAccountModel",
    "RefreshTokenModel",
    "UserGroupModel",
    "UserModel",
    "UserProfileModel",
]
