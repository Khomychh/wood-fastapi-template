import re
import string

from pwdlib import PasswordHash
from pydantic_core import PydanticCustomError

# Я використовую pwdlib, тому що він зручний для міграції хешів,
# якщо ви хочете змінити алгоритм хешування, то це просто.
password_hasher = PasswordHash.recommended()


MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

_DUMMY_HASH = password_hasher.hash("dummy-password-for-timing")


def hash_password(raw_password: str) -> str:
    return password_hasher.hash(raw_password)


def verify_password(raw_password: str, hashed_password: str) -> bool:
    return password_hasher.verify(raw_password, hashed_password)


def verify_and_update_password(
    raw_password: str, hashed_password: str
) -> tuple[bool, str | None]:
    """Якщо параль правильний і хеш свіжий то повертає (True, None),
    якщо пароль правильний і хеш не свіжий то повертає (True, новий хеш)"""
    return password_hasher.verify_and_update(raw_password, hashed_password)


def verify_dummy_password(raw_password: str) -> bool:
    return password_hasher.verify(raw_password, _DUMMY_HASH)


def validate_password_strength(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PydanticCustomError(
            "password_too_short",
            "Password must be at least {min_length} characters long",
            {"min_length": MIN_PASSWORD_LENGTH},
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PydanticCustomError(
            "password_too_long",
            "Password must be at most {max_length} characters long",
            {"max_length": MAX_PASSWORD_LENGTH},
        )
    if any(ch.isspace() for ch in password):
        raise PydanticCustomError(
            "password_has_whitespace", "Password must not contain whitespace"
        )
    if not re.search(r"[a-z]", password):
        raise PydanticCustomError(
            "password_no_lowercase",
            "Password must contain at least one lowercase letter",
        )
    if not re.search(r"[A-Z]", password):
        raise PydanticCustomError(
            "password_no_uppercase",
            "Password must contain at least one uppercase letter",
        )
    if not re.search(r"\d", password):
        raise PydanticCustomError(
            "password_no_digit", "Password must contain at least one digit"
        )
    if not any(ch in string.punctuation for ch in password):
        raise PydanticCustomError(
            "password_no_special",
            "Password must contain at least one special character ({special})",
            {"special": string.punctuation},
        )
    return password
