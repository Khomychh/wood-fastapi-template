from sqlalchemy import update

from tests.helpers import (
    NATIVE,
    assert_error,
    bearer,
    login,
    make_user,
    refresh,
    refresh_cookie,
    totp_code,
    until_rate_limited,
)
from wood.auth.mfa import hash_recovery_code
from wood.auth.models import MfaRecoveryCodeModel
from wood.users.models import UserModel

URL = "/auth/mfa/verify"


async def verify(client, mfa_token: str, code: str):
    return await client.post(URL, json={"mfa_token": mfa_token, "code": code})


async def get_mfa_token(client) -> str:
    """Перший крок входу: пароль"""
    return (await login(client))["mfa_token"]


def next_code(enabled_mfa) -> str:
    """Код наступних 30 секунд: поточний уже використано при підтвердженні MFA"""
    return totp_code(enabled_mfa["secret"], steps_ahead=1)


async def test_verify_with_app_code(client, enabled_mfa):
    r = await verify(client, await get_mfa_token(client), next_code(enabled_mfa))
    assert r.status_code == 200
    assert (await refresh(client, refresh_cookie(r))).status_code == 200

    # Вхід свіжий: дія, яка вимагає нещодавнього входу, проходить
    r = await client.post("/auth/mfa/setup", headers=bearer(r.json()["access_token"]))
    assert r.status_code == 200


async def test_app_code_is_single_use(client, enabled_mfa):
    code = next_code(enabled_mfa)
    r = await verify(client, await get_mfa_token(client), code)
    assert r.status_code == 200

    r = await verify(client, await get_mfa_token(client), code)
    assert_error(r, 400, "invalid_mfa_code")


async def test_code_used_at_confirm_rejected(client, enabled_mfa):
    r = await verify(client, await get_mfa_token(client), enabled_mfa["used_code"])
    assert_error(r, 400, "invalid_mfa_code")


async def test_recovery_code_is_single_use(client, enabled_mfa):
    code = enabled_mfa["recovery_codes"][0]
    r = await verify(client, await get_mfa_token(client), code)
    assert r.status_code == 200

    r = await verify(client, await get_mfa_token(client), code)
    assert_error(r, 400, "invalid_mfa_code")


async def test_other_users_recovery_code_rejected(client, session, enabled_mfa):
    other = await make_user(session, email="other@example.com")
    code = "aaaa-bbbb-cccc-dddd"
    session.add(
        MfaRecoveryCodeModel(user_id=other.id, code_hash=hash_recovery_code(code))
    )
    await session.commit()

    r = await verify(client, await get_mfa_token(client), code)
    assert_error(r, 400, "invalid_mfa_code")


async def test_access_token_rejected(client, enabled_mfa):
    r = await verify(client, await get_mfa_token(client), next_code(enabled_mfa))
    access_token = r.json()["access_token"]

    r = await verify(client, access_token, "000000")
    assert_error(r, 401, "invalid_mfa_token")


async def test_mfa_disabled_after_password_step(client, verified_headers, enabled_mfa):
    mfa_token = await get_mfa_token(client)
    await client.post("/auth/mfa/disable", headers=verified_headers)
    # Нове налаштування почато, але не підтверджено: робочого секрету немає
    r = await client.post("/auth/mfa/setup", headers=verified_headers)

    r = await verify(client, mfa_token, totp_code(r.json()["secret"]))
    assert_error(r, 401, "invalid_mfa_token")


async def test_verify_inactive_user(client, session, registered, enabled_mfa):
    mfa_token = await get_mfa_token(client)
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(is_active=False)
    )
    await session.commit()

    r = await verify(client, mfa_token, next_code(enabled_mfa))
    assert_error(r, 403, "user_inactive")


async def test_verify_rate_limited(client, enabled_mfa):
    mfa_token = await get_mfa_token(client)
    await until_rate_limited(lambda _: verify(client, mfa_token, "000000"))


async def test_native_client_gets_both_tokens_in_body(client, enabled_mfa):
    mfa_token = await get_mfa_token(client)
    r = await client.post(
        URL,
        json={"mfa_token": mfa_token, "code": next_code(enabled_mfa)},
        headers=NATIVE,
    )
    assert r.status_code == 200
    assert "refresh_token" in r.json()
    assert "set-cookie" not in r.headers
