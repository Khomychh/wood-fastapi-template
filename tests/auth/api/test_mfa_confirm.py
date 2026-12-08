import time

from sqlalchemy import select

from tests.helpers import (
    EMAIL,
    assert_error,
    assert_unauthorized,
    count,
    login,
    refresh,
    totp_code,
    until_rate_limited,
)
from wood.auth.mfa import RECOVERY_CODES_COUNT, decrypt_secret
from wood.auth.models import MfaModel, MfaRecoveryCodeModel

URL = "/auth/mfa/confirm"


async def start_setup(client, headers) -> str:
    r = await client.post("/auth/mfa/setup", headers=headers)
    return r.json()["secret"]


async def mfa_enabled(client, headers) -> bool:
    """Питає статус"""
    return (await client.get("/auth/mfa", headers=headers)).json()["enabled"]


async def test_confirm_enables_mfa(client, verified_headers, email_sender):
    """Перевіряє успішне виконання"""
    secret = await start_setup(client, verified_headers)

    r = await client.post(
        URL, json={"code": totp_code(secret)}, headers=verified_headers
    )
    assert r.status_code == 200
    assert len(r.json()["recovery_codes"]) == RECOVERY_CODES_COUNT
    assert await mfa_enabled(client, verified_headers)

    # Перший лист — підтвердження після реєстрації, другий — про увімкнення MFA
    _, notice = email_sender.sent
    assert notice.to == EMAIL


async def test_confirm_wrong_code(client, verified_headers):
    await start_setup(client, verified_headers)

    r = await client.post(URL, json={"code": "000000"}, headers=verified_headers)
    assert_error(r, 400, "invalid_mfa_code")
    assert not await mfa_enabled(client, verified_headers)


async def test_confirm_without_setup(client, verified_headers):
    r = await client.post(URL, json={"code": "000000"}, headers=verified_headers)
    assert_error(r, 409, "mfa_setup_required")


async def test_new_setup_replaces_secret(client, verified_headers):
    old = await start_setup(client, verified_headers)
    new = await start_setup(client, verified_headers)

    r = await client.post(URL, json={"code": totp_code(old)}, headers=verified_headers)
    assert_error(r, 400, "invalid_mfa_code")
    r = await client.post(URL, json={"code": totp_code(new)}, headers=verified_headers)
    assert r.status_code == 200


async def test_confirm_twice(client, verified_headers, enabled_mfa):
    """Підтверджений секрет уже робочий, підтверджувати більше нічого"""
    code = totp_code(enabled_mfa["secret"], steps_ahead=1)
    r = await client.post(URL, json={"code": code}, headers=verified_headers)
    assert_error(r, 409, "mfa_setup_required")


async def test_move_to_new_device(
    client, session, verified_headers, enabled_mfa, email_sender
):
    new_secret = await start_setup(client, verified_headers)
    sent = len(email_sender.sent)

    r = await client.post(
        URL, json={"code": totp_code(new_secret)}, headers=verified_headers
    )
    assert r.status_code == 200
    # Нових кодів відновлення немає: старі лишаються
    assert r.json() == {"recovery_codes": None}
    assert await count(session, MfaRecoveryCodeModel) == RECOVERY_CODES_COUNT
    # Робочий секрет тепер від нового застосунку
    stored = (await session.scalars(select(MfaModel))).one()
    assert stored.secret_encrypted is not None
    assert decrypt_secret(stored.secret_encrypted) == new_secret
    # Лист про перенесення
    assert len(email_sender.sent) == sent + 1
    assert email_sender.sent[-1].to == EMAIL


async def test_confirm_rate_limited(client, verified_headers):
    await start_setup(client, verified_headers)
    r = await until_rate_limited(
        lambda _: client.post(URL, json={"code": "000000"}, headers=verified_headers)
    )
    # Швидкий перебір зупиняє хвилинний ліміт: чекати не довше хвилини
    assert int(r.headers["Retry-After"]) <= 60


async def test_slow_brute_force_hits_daily_limit(client, verified_headers, monkeypatch):
    await start_setup(client, verified_headers)
    # Спроба раз на 13 секунд: у будь-яких 60 секундах їх не більше 5,
    # тож хвилинний ліміт не спрацьовує, і зупинити може лише добовий
    clock = [time.time()]
    monkeypatch.setattr("time.time", lambda: clock[0])

    async def slow_attempt(_):
        clock[0] += 13
        return await client.post(URL, json={"code": "000000"}, headers=verified_headers)

    r = await until_rate_limited(slow_attempt)
    # Чекати треба не хвилину, а довше: спрацював саме добовий ліміт
    assert int(r.headers["Retry-After"]) > 60


async def test_confirm_revokes_sessions(client, verified_headers):
    tokens = await login(client)  # Сесія на іншому пристрої, почата без коду
    secret = await start_setup(client, verified_headers)

    r = await client.post(
        URL, json={"code": totp_code(secret)}, headers=verified_headers
    )
    assert r.status_code == 200
    assert_unauthorized(await refresh(client, tokens["refresh_token"]))
