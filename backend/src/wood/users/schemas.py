from datetime import datetime

from pydantic import BaseModel, ConfigDict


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
