from tests.helpers import (
    assert_error,
    assert_unauthorized,
    token_from_email,
    until_rate_limited,
)

URL = "/auth/verify-email/resend"


async def test_resend_sends_new_working_token(client, auth_headers, email_sender):
    r = await client.post(URL, headers=auth_headers)
    assert r.status_code == 202

    first, second = email_sender.sent
    assert second.to == first.to
    token = token_from_email(second)
    assert token != token_from_email(first)

    r = await client.post("/auth/verify-email", json={"token": token})
    assert r.status_code == 204


async def test_resend_when_already_verified(client, auth_headers, email_sender):
    token = token_from_email(email_sender.sent[0])
    await client.post("/auth/verify-email", json={"token": token})

    r = await client.post(URL, headers=auth_headers)
    assert_error(r, 409, "email_already_verified")
    assert len(email_sender.sent) == 1


async def test_resend_without_token(client):
    assert_unauthorized(await client.post(URL))


async def test_resend_rate_limited(client, auth_headers):
    await until_rate_limited(lambda _: client.post(URL, headers=auth_headers))
