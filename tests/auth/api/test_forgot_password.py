from tests.helpers import EMAIL, PASSWORD, make_user, until_rate_limited
from wood.auth.passwords import hash_password

URL = "/auth/forgot-password"


async def test_forgot_password_sends_email(client, registered, email_sender):
    r = await client.post(URL, json={"email": EMAIL})
    assert r.status_code == 202

    # Перший лист — підтвердження після реєстрації
    _, reset = email_sender.sent
    assert reset.to == EMAIL


async def test_forgot_password_normalizes_email(client, registered, email_sender):
    r = await client.post(URL, json={"email": f"  {EMAIL.upper()} "})
    assert r.status_code == 202
    _, reset = email_sender.sent
    assert reset.to == EMAIL


async def test_forgot_password_unknown_email(client, email_sender):
    r = await client.post(URL, json={"email": EMAIL})
    assert r.status_code == 202
    assert email_sender.sent == []


async def test_forgot_password_inactive_user(client, session, email_sender):
    await make_user(session, hashed_password=hash_password(PASSWORD), is_active=False)

    r = await client.post(URL, json={"email": EMAIL})
    assert r.status_code == 202
    assert email_sender.sent == []


async def test_forgot_password_oauth_only_user(client, session, email_sender):
    await make_user(session, hashed_password=None, is_verified=True)

    r = await client.post(URL, json={"email": EMAIL})
    assert r.status_code == 202
    assert len(email_sender.sent) == 1


async def test_forgot_password_rate_limited_by_ip(client):
    await until_rate_limited(
        lambda i: client.post(URL, json={"email": f"user{i}@example.com"})
    )


async def test_forgot_password_rate_limited_by_email(client):
    await until_rate_limited(lambda _: client.post(URL, json={"email": EMAIL}))

    # Інша адреса з тієї ж IP ще проходить, тож заблоковано саме email
    r = await client.post(URL, json={"email": "other@example.com"})
    assert r.status_code == 202
