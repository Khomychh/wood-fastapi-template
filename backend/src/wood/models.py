"""Реєстр усіх ORM-моделей.

Alembic (autogenerate) і тести (create_all) бачать лише імпортовані моделі,
тому кожну нову модель треба додати сюди.
"""

from wood.audit.models import AuditLogModel
from wood.auth.models import (
    EmailTokenModel,
    MfaModel,
    MfaRecoveryCodeModel,
    OAuthAccountModel,
    RefreshTokenModel,
)
from wood.users.models import UserGroupModel, UserModel, UserProfileModel

__all__ = [
    "AuditLogModel",
    "EmailTokenModel",
    "MfaModel",
    "MfaRecoveryCodeModel",
    "OAuthAccountModel",
    "RefreshTokenModel",
    "UserGroupModel",
    "UserModel",
    "UserProfileModel",
]
