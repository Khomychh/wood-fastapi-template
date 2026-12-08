from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from tests.helpers import assert_error, bearer, encode_token
from wood.auth.mfa import hash_recovery_code
from wood.auth.models import MfaRecoveryCodeModel

URL = "/auth/mfa/recovery-codes"


async def stored_hashes(session) -> set[str]:
    return set(await session.scalars(select(MfaRecoveryCodeModel.code_hash)))


async def test_new_codes_replace_old(client, session, verified_headers, enabled_mfa):
    r = await client.post(URL, headers=verified_headers)
    assert r.status_code == 200
    new_codes = r.json()["recovery_codes"]
    assert set(new_codes).isdisjoint(enabled_mfa["recovery_codes"])

    # У БД лише нові коди, старі більше не діють
    assert await stored_hashes(session) == {hash_recovery_code(c) for c in new_codes}


async def test_new_codes_require_recent_login(client, session, registered, enabled_mfa):
    long_ago = datetime.now(UTC) - timedelta(hours=2)
    token = encode_token(registered["id"], auth_time=int(long_ago.timestamp()))

    r = await client.post(URL, headers=bearer(token))
    assert_error(r, 403, "reauthentication_required")
    old = {hash_recovery_code(c) for c in enabled_mfa["recovery_codes"]}
    assert await stored_hashes(session) == old


async def test_new_codes_when_not_enabled(client, verified_headers):
    r = await client.post(URL, headers=verified_headers)
    assert_error(r, 409, "mfa_not_enabled")
