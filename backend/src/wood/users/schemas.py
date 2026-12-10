from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from wood.users.permissions import Permission


def normalize_email(value: str) -> str:
    return value.strip().lower()


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    is_active: bool
    is_verified: bool
    created_at: datetime


class UserMe(UserRead):
    avatar_url: str | None = None


class AvatarRead(BaseModel):
    avatar_url: str


class GroupForm(BaseModel):
    """Форма групи в адмінці: створення й редагування"""

    # Назва потрапляє в журнал і, можливо, в код проєкту, тож лише латиниця, цифри й _
    name: str = Field(max_length=50, pattern=r"^[a-z][a-z0-9_]*$")
    permissions: list[Permission]

    @field_validator("name", mode="before")
    @classmethod
    def _normalize_name(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value
