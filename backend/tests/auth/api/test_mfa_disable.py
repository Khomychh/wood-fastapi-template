from datetime import UTC, datetime, timedelta

from tests.helpers import EMAIL, assert_error, bearer, count, encode_token
from wood.auth.models import MfaRecoveryCodeModel

URL = "/auth/mfa/disable"


async def mfa_enabled(client, headers) -> bool:
    return (await client.get("/auth/mfa", headers=headers)).json()["enabled"]


async def test_disable(client, session, verified_headers, enabled_mfa, email_sender):
    sent = len(email_sender.sent)

    r = await client.post(URL, headers=verified_headers)
    assert r.status_code == 204
    assert not await mfa_enabled(client, verified_headers)
    # Коди відновлення теж видалено
    assert await count(session, MfaRecoveryCodeModel) == 0
    # Лист про вимкнення MFA
    assert len(email_sender.sent) == sent + 1
    assert email_sender.sent[-1].to == EMAIL


async def test_disable_requires_recent_login(
    client, registered, verified_headers, enabled_mfa
):
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    token = encode_token(registered["id"], auth_time=int(long_ago.timestamp()))

    r = await client.post(URL, headers=bearer(token))
    assert_error(r, 403, "reauthentication_required")
    assert await mfa_enabled(client, verified_headers)


async def test_disable_when_not_enabled(client, verified_headers):
    r = await client.post(URL, headers=verified_headers)
    assert_error(r, 409, "mfa_not_enabled")


async def test_disable_when_setup_not_confirmed(client, verified_headers):
    await client.post("/auth/mfa/setup", headers=verified_headers)

    r = await client.post(URL, headers=verified_headers)
    assert_error(r, 409, "mfa_not_enabled")
