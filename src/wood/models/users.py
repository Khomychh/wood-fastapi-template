import enum
from datetime import date, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Date, DateTime, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

from wood.db import Base
from wood.models.mixins import TimestampMixin

if TYPE_CHECKING:
    from wood.models.oauth import OAuthAccountModel


class UserGroupEnum(enum.StrEnum):
    USER = "user"
    MODERATOR = "moderator"
    ADMIN = "admin"


class GenderEnum(enum.StrEnum):
    MAN = "man"
    WOMAN = "woman"


class UserGroupModel(Base):
    __tablename__ = "user_groups"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[UserGroupEnum] = mapped_column(
        Enum(
            # беремо значення, а не імена
            UserGroupEnum,
            values_callable=lambda obj: [e.value for e in obj],
            name="user_group_enum",
        ),
        nullable=False,
        unique=True,
    )

    users: Mapped[list[UserModel]] = relationship(back_populates="group")

    def __repr__(self) -> str:
        return f"<UserGroupModel(id={self.id}, name={self.name})>"


class UserModel(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    hashed_password: Mapped[str | None] = mapped_column(String(255))
    oauth_accounts: Mapped[list[OAuthAccountModel]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="raise",
    )

    is_active: Mapped[bool] = mapped_column(default=True, server_default="true")
    is_verified: Mapped[bool] = mapped_column(default=False, server_default="false")
    # is_superuser це власник системи, якому можна все. Очікується, що це поле можна змінювати лише CLI-командою
    is_superuser: Mapped[bool] = mapped_column(default=False, server_default="false")

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    profile: Mapped[UserProfileModel | None] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="raise",
    )

    group_id: Mapped[int] = mapped_column(ForeignKey("user_groups.id"), nullable=False)
    group: Mapped[UserGroupModel] = relationship(back_populates="users", lazy="joined")

    def __repr__(self) -> str:
        return (
            f"<UserModel(id={self.id}, email={self.email}, is_active={self.is_active})>"
        )

    @validates("email")
    def validate_email(self, key, value) -> str:
        return value.strip().lower()


class UserProfileModel(Base):
    __tablename__ = "user_profiles"

    id: Mapped[int] = mapped_column(primary_key=True)
    first_name: Mapped[str | None] = mapped_column(String(100))
    last_name: Mapped[str | None] = mapped_column(String(100))

    phone: Mapped[str | None] = mapped_column(String(20))
    avatar: Mapped[str | None] = mapped_column(String(255))
    gender: Mapped[GenderEnum | None] = mapped_column(
        Enum(
            GenderEnum,
            values_callable=lambda obj: [e.value for e in obj],
            name="gender_enum",
        )
    )
    date_of_birth: Mapped[date | None] = mapped_column(Date)

    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    user: Mapped[UserModel] = relationship(back_populates="profile")
