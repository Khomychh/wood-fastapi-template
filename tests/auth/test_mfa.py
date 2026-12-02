import pyotp
import pytest

from wood.auth.mfa import (
    RECOVERY_CODES_COUNT,
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    generate_secret,
    hash_recovery_code,
    verify_totp,
)

NOW = 1_800_000_000.0  # Фіксований час, щоб тест не залежав від межі 30 секунд


@pytest.fixture
def frozen_secret(monkeypatch) -> str:
    monkeypatch.setattr("time.time", lambda: NOW)
    return generate_secret()


def code_at(secret: str, steps: int) -> str:
    return pyotp.TOTP(secret).at(NOW + 30 * steps)


@pytest.mark.parametrize("steps", [-1, 0, 1])
def test_verify_totp_accepts_adjacent_steps(frozen_secret, steps):
    current = pyotp.TOTP(frozen_secret).timecode(NOW)
    assert (
        verify_totp(frozen_secret, code_at(frozen_secret, steps), None)
        == current + steps
    )


@pytest.mark.parametrize("steps", [-2, 2])
def test_verify_totp_rejects_distant_steps(frozen_secret, steps):
    assert verify_totp(frozen_secret, code_at(frozen_secret, steps), None) is None


def test_verify_totp_rejects_used_step(frozen_secret):
    step = verify_totp(frozen_secret, code_at(frozen_secret, 0), None)
    # Той самий код і старший за нього більше не підходять, новіший — так
    assert verify_totp(frozen_secret, code_at(frozen_secret, 0), step) is None
    assert verify_totp(frozen_secret, code_at(frozen_secret, -1), step) is None
    assert verify_totp(frozen_secret, code_at(frozen_secret, 1), step) == step + 1


def test_secret_is_encrypted():
    secret = generate_secret()
    encrypted = encrypt_secret(secret)
    assert secret not in encrypted
    assert decrypt_secret(encrypted) == secret


def test_recovery_codes_are_unique():
    codes = generate_recovery_codes()
    assert len(set(codes)) == RECOVERY_CODES_COUNT


def test_recovery_code_hash_ignores_formatting():
    code = generate_recovery_codes()[0]
    messy = f"  {code.upper().replace('-', ' ')} "
    assert hash_recovery_code(messy) == hash_recovery_code(code)
