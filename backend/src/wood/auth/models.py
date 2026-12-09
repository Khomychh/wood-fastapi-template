import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from wood.core.db import Base
from wood.core.mixins import TimestampMixin

if TYPE_CHECKING:
    from wood.users.models import UserModel


class OAuthAccountModel(TimestampMixin, Base):
    __tablename__ = "oauth_accounts"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "provider_user_id",
            name="uq_oauth_accounts_provider_provider_user_id",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(50))
    provider_user_id: Mapped[str] = mapped_column(String(255))

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    # Без зворотного зв'язку: UserModel не знає про моделі інших доменів
    user: Mapped[UserModel] = relationship()

    def __repr__(self) -> str:
        return f"<OAuthAccountModel(id={self.id}, provider={self.provider}, provider_user_id={self.provider_user_id}, user_id={self.user_id})>"


class RefreshTokenModel(TimestampMixin, Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    jti: Mapped[str] = mapped_column(String(32), unique=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    session_started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    def __repr__(self) -> str:
        return f"<RefreshTokenModel(id={self.id}, user_id={self.user_id}, revoked_at={self.revoked_at})>"


class EmailTokenPurpose(enum.StrEnum):
    VERIFY_EMAIL = "verify_email"
    RESET_PASSWORD = "reset_password"
    INVITE = "invite"


class EmailTokenModel(TimestampMixin, Base):
    __tablename__ = "email_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    purpose: Mapped[EmailTokenPurpose] = mapped_column(
        Enum(
            EmailTokenPurpose,
            values_callable=lambda obj: [e.value for e in obj],
            # VARCHAR замість типу Postgres: нове значення purpose не потребує ALTER TYPE
            native_enum=False,
            length=32,
        )
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    def __repr__(self) -> str:
        return f"<EmailTokenModel(id={self.id}, user_id={self.user_id}, purpose={self.purpose}, used_at={self.used_at})>"


class MfaModel(TimestampMixin, Base):
    """TOTP-секрет користувача.

    secret_encrypted — робочий секрет, є лише коли MFA ввімкнена (enabled_at заповнено).
    pending_secret_encrypted — новий секрет, який ще не підтвердили кодом.
    Поки новий секрет не підтверджено, робочий не змінюється: старий телефон працює
    """

    __tablename__ = "mfa"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), unique=True
    )
    secret_encrypted: Mapped[str | None] = mapped_column(String(255))
    pending_secret_encrypted: Mapped[str | None] = mapped_column(String(255))
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Крок останнього прийнятого коду: той самий код двічі не спрацює
    last_used_step: Mapped[int | None]

    def __repr__(self) -> str:
        return f"<MfaModel(id={self.id}, user_id={self.user_id}, enabled_at={self.enabled_at})>"


class MfaRecoveryCodeModel(TimestampMixin, Base):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    code_hash: Mapped[str] = mapped_column(String(64), unique=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    def __repr__(self) -> str:
        return f"<MfaRecoveryCodeModel(id={self.id}, user_id={self.user_id}, used_at={self.used_at})>"
