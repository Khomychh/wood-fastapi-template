import hashlib
from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from tests.helpers import assert_error, token_from_email
from wood.auth.models import EmailTokenModel, EmailTokenPurpose

URL = "/auth/verify-email"


async def test_verify_email_success(client, auth_headers, email_sender):
    token = token_from_email(email_sender.sent[0])

    r = await client.post(URL, json={"token": token})
    assert r.status_code == 204

    me = await client.get("/users/me", headers=auth_headers)
    assert me.json()["is_verified"] is True


async def test_verify_email_token_is_single_use(client, registered, email_sender):
    token = token_from_email(email_sender.sent[0])
    r = await client.post(URL, json={"token": token})
    assert r.status_code == 204

    r = await client.post(URL, json={"token": token})
    assert_error(r, 400, "invalid_email_token")


async def test_verify_email_expired_token(client, session, registered, email_sender):
    token = token_from_email(email_sender.sent[0])
    await session.execute(
        update(EmailTokenModel).values(
            expires_at=datetime.now(UTC) - timedelta(seconds=1)
        )
    )
    await session.commit()

    r = await client.post(URL, json={"token": token})
    assert r.status_code == 400


async def test_verify_email_rejects_token_with_other_purpose(
    client, session, registered
):
    token = "reset-token"
    session.add(
        EmailTokenModel(
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            purpose=EmailTokenPurpose.RESET_PASSWORD,
            user_id=registered["id"],
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await session.commit()

    r = await client.post(URL, json={"token": token})
    assert r.status_code == 400
