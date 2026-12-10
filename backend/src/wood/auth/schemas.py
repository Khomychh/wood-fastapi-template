from typing import Any

from pydantic import BaseModel, EmailStr, Field, field_validator

from wood.auth.mfa import normalize_code
from wood.auth.passwords import validate_password_strength
from wood.users.permissions import Permission
from wood.users.schemas import normalize_email


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    """Refresh-токен у тілі: так його надсилає нативний застосунок"""

    refresh_token: str


class AccessToken(BaseModel):
    """Відповідь входу: refresh-токен не тут, а в httpOnly cookie"""

    access_token: str
    token_type: str = "bearer"


class OAuthLoginRequest(BaseModel):
    code: str
    # RFC 7636: 43-128 символів з набору [A-Za-z0-9-._~]
    code_verifier: str = Field(
        min_length=43, max_length=128, pattern=r"^[A-Za-z0-9._~-]+$", repr=False
    )
    redirect_uri: str


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(repr=False)

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, value: Any) -> Any:
        """Clean and normalize email address before validation."""
        if isinstance(value, str):
            return normalize_email(value)
        return value

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return validate_password_strength(value)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(repr=False)
    new_password: str = Field(repr=False)
    logout_other_devices: bool = True

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return validate_password_strength(value)


class EmailTokenRequest(BaseModel):
    token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, value: Any) -> Any:
        """Clean and normalize email address before validation."""
        if isinstance(value, str):
            return normalize_email(value)
        return value


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(repr=False)

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return validate_password_strength(value)


class InviteRequest(BaseModel):
    """Форма запрошення в адмінці"""

    email: EmailStr
    group: str = Field(min_length=1, max_length=50)

    @field_validator("email", mode="before")
    @classmethod
    def _normalize_email(cls, value: Any) -> Any:
        """Clean and normalize email address before validation."""
        if isinstance(value, str):
            return normalize_email(value)
        return value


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


class AcceptInviteRequest(BaseModel):
    token: str
    password: str = Field(repr=False)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return validate_password_strength(value)


class MfaStatus(BaseModel):
    enabled: bool
    recovery_codes_left: int


class MfaSetupResponse(BaseModel):
    secret: str  # Для ручного введення, якщо QR-код не сканується
    otpauth_uri: str


class MfaCodeRequest(BaseModel):
    """Код із застосунку"""

    code: str = Field(max_length=32, repr=False)

    @field_validator("code")
    @classmethod
    def _normalize_code(cls, value: str) -> str:
        return normalize_code(value)


class MfaConfirmResponse(BaseModel):
    # Лише при першому ввімкненні. При перенесенні на інший пристрій — None:
    # старі коди відновлення лишаються
    recovery_codes: list[str] | None


class RecoveryCodesResponse(BaseModel):
    recovery_codes: list[str]


class MfaChallenge(BaseModel):
    mfa_token: str


class MfaVerifyRequest(MfaCodeRequest):
    """Код із застосунку, або код відновлення"""

    mfa_token: str = Field(repr=False)
