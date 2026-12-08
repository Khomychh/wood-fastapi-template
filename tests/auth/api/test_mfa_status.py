from datetime import UTC, datetime

from sqlalchemy import update

from wood.auth.mfa import RECOVERY_CODES_COUNT, hash_recovery_code
from wood.auth.models import MfaRecoveryCodeModel

URL = "/auth/mfa"


async def test_mfa_not_enabled_until_confirmed(client, verified_headers):
    await client.post("/auth/mfa/setup", headers=verified_headers)

    r = await client.get(URL, headers=verified_headers)
    assert r.json() == {"enabled": False, "recovery_codes_left": 0}


async def test_used_recovery_codes_not_counted(
    client, session, verified_headers, enabled_mfa
):
    await session.execute(
        update(MfaRecoveryCodeModel)
        .where(
            MfaRecoveryCodeModel.code_hash
            == hash_recovery_code(enabled_mfa["recovery_codes"][0])
        )
        .values(used_at=datetime.now(UTC))
    )
    await session.commit()

    r = await client.get(URL, headers=verified_headers)
    assert r.json() == {
        "enabled": True,
        "recovery_codes_left": RECOVERY_CODES_COUNT - 1,
    }
