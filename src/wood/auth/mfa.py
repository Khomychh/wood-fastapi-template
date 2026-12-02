"""MFA: коди із застосунку-автентифікатора (TOTP) і коди відновлення"""

import hashlib
import hmac
import secrets
import time
from functools import cache

import pyotp
from cryptography.fernet import Fernet

from wood.core.config import settings

RECOVERY_CODES_COUNT = 10


def generate_secret() -> str:
    return pyotp.random_base32()


def encrypt_secret(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def decrypt_secret(encrypted: str) -> str:
    return _fernet().decrypt(encrypted.encode()).decode()


def provisioning_uri(secret: str, email: str) -> str:
    """otpauth://-посилання. Фронтенд показує його QR-кодом для застосунку"""
    return pyotp.TOTP(secret).provisioning_uri(
        name=email, issuer_name=settings.APP_NAME
    )


def verify_totp(secret: str, code: str, last_used_step: int | None) -> int | None:
    """Повертає крок коду (30-секундний інтервал) або None, якщо код не підходить.

    Приймає й сусідні кроки: годинник телефону може трохи відставати чи поспішати.
    Код з кроку, не пізнішого за last_used_step, уже використано, тож він не підходить.
    """
    totp = pyotp.TOTP(secret)
    current = totp.timecode(time.time())
    for step in (current - 1, current, current + 1):
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def generate_recovery_codes() -> list[str]:
    # 64 біти випадковості: sha256 без солі не підібрати навіть після витоку БД
    return [_format_code(secrets.token_hex(8)) for _ in range(RECOVERY_CODES_COUNT)]


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(normalize_code(code).encode()).hexdigest()


def normalize_code(code: str) -> str:
    """Прибирає пробіли й дефіси, які людина могла ввести, і переводить у нижній регістр"""
    return code.replace("-", "").replace(" ", "").lower()


def _format_code(raw: str) -> str:
    """abcd1234ef567890 → abcd-1234-ef56-7890, щоб людині було легше переписати"""
    return "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))


@cache
def _fernet() -> Fernet:
    return Fernet(settings.MFA_ENCRYPTION_KEY.get_secret_value())
