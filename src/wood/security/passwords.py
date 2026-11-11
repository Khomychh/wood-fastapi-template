import re
import string

from pwdlib import PasswordHash

# Я використовую pwdlib, тому що він зручний для міграції хешів,
# якщо ви хочете змінити алгоритм хешування, то це просто.
password_hasher = PasswordHash.recommended()


MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128


def hash_password(raw_password: str) -> str:
    return password_hasher.hash(raw_password)


def verify_password(raw_password: str, hashed_password: str) -> bool:
    return password_hasher.verify(raw_password, hashed_password)


def verify_and_update_password(
    raw_password: str, hashed_password: str
) -> tuple[bool, str | None]:
    return password_hasher.verify_and_update(raw_password, hashed_password)


def validate_password_strength(password: str) -> str:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long"
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password must be at most {MAX_PASSWORD_LENGTH} characters long"
        )
    if any(ch.isspace() for ch in password):
        raise ValueError("Password must not contain whitespace")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must contain at least one lowercase letter")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must contain at least one uppercase letter")
    if not re.search(r"\d", password):
        raise ValueError("Password must contain at least one digit")
    if not any(ch in string.punctuation for ch in password):
        raise ValueError(
            "Password must contain at least one special character "
            f"({string.punctuation})"
        )
    return password
