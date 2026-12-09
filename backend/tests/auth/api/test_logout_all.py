from tests.helpers import PASSWORD, assert_unauthorized, bearer, login, refresh

URL = "/auth/logout-all"
OTHER_EMAIL = "other@example.com"


async def test_logout_all_revokes_all_sessions(client, registered):
    phone = await login(client)
    laptop = await login(client)

    r = await client.post(URL, headers=bearer(phone["access_token"]))
    assert r.status_code == 204
    assert r.content == b""

    assert_unauthorized(await refresh(client, phone["refresh_token"]))
    assert_unauthorized(await refresh(client, laptop["refresh_token"]))


async def test_logout_all_keeps_other_users_sessions(client, registered):
    r = await client.post(
        "/auth/register", json={"email": OTHER_EMAIL, "password": PASSWORD}
    )
    assert r.status_code == 201
    mine = await login(client)
    other = await login(client, email=OTHER_EMAIL)

    await client.post(URL, headers=bearer(mine["access_token"]))

    assert_unauthorized(await refresh(client, mine["refresh_token"]))
    r = await refresh(client, other["refresh_token"])
    assert r.status_code == 200


async def test_logout_all_without_token(client):
    assert_unauthorized(await client.post(URL))
