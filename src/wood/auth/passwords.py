from functools import cache
from importlib.resources import files

from pwdlib import PasswordHash
from pydantic_core import PydanticCustomError

# Я використовую pwdlib, тому що він зручний для міграції хешів,
# якщо ви хочете змінити алгоритм хешування, то це просто.
password_hasher = PasswordHash.recommended()


# NIST SP 800-63B-4: мінімум 15, коли пароль — єдиний спосіб входу (без MFA)
MIN_PASSWORD_LENGTH = 15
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
    # NIST SP 800-63B: важить довжина й те, що пароля немає серед поширених.
    # Вимог до складу (великі літери, цифри, спецсимволи) немає, пробіли дозволені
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
    if password.casefold() in _common_passwords():
        raise PydanticCustomError(
            "password_too_common", "This password is too common, choose another one"
        )
    return password


@cache
def _common_passwords() -> frozenset[str]:
    """Поширені паролі з витоків (список NCSC, 100 тис.), не коротші за мінімум"""
    text = files("wood.auth").joinpath("common_passwords.txt").read_text("utf-8")
    return frozenset(text.splitlines())
