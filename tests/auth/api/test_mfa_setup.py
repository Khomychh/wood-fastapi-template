from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from tests.helpers import assert_error, bearer, encode_token
from wood.auth.mfa import decrypt_secret
from wood.auth.models import MfaModel

URL = "/auth/mfa/setup"
LONG_AGO = datetime.now(UTC) - timedelta(hours=1)


async def test_setup_returns_secret_and_uri(client, verified_headers):
    r = await client.post(URL, headers=verified_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["otpauth_uri"].startswith("otpauth://totp/")
    assert f"secret={body['secret']}" in body["otpauth_uri"]


async def test_setup_stores_secret_encrypted(client, session, verified_headers):
    secret = (await client.post(URL, headers=verified_headers)).json()["secret"]

    stored = (await session.scalars(select(MfaModel))).one()
    encrypted = stored.pending_secret_encrypted
    assert encrypted is not None
    assert secret not in encrypted
    assert decrypt_secret(encrypted) == secret


async def test_setup_requires_recent_login(client, registered):
    token = encode_token(registered["id"], auth_time=int(LONG_AGO.timestamp()))

    r = await client.post(URL, headers=bearer(token))
    assert_error(r, 403, "reauthentication_required")


async def test_setup_requires_verified_email(client, auth_headers):
    """Інакше той, хто зареєструвався на чужий email, прив'язав би MFA до свого телефону,
    і власник після входу через Google не пройшов би код"""
    r = await client.post(URL, headers=auth_headers)
    assert_error(r, 403, "email_not_verified")


async def test_unconfirmed_move_keeps_old_app(
    client, session, verified_headers, enabled_mfa
):
    # Людина почала перенесення і не відсканувала новий QR
    r = await client.post(URL, headers=verified_headers)
    assert r.status_code == 200

    # MFA досі ввімкнена, робочий секрет — від старого застосунку
    assert (await client.get("/auth/mfa", headers=verified_headers)).json()["enabled"]
    stored = (await session.scalars(select(MfaModel))).one()
    assert stored.secret_encrypted is not None
    assert decrypt_secret(stored.secret_encrypted) == enabled_mfa["secret"]
