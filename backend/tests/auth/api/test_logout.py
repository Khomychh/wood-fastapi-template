import pytest

from tests.helpers import assert_unauthorized, login, refresh, refresh_cookie
from wood.auth.tokens import create_access_token

URL = "/auth/logout"


async def logout(client, token: str):
    return await client.post(URL, headers={"Cookie": f"refresh_token={token}"})


async def test_logout_revokes_refresh_token(client, registered):
    token = await login(client)
    r = await logout(client, token["refresh_token"])
    assert r.status_code == 204
    assert r.content == b""

    assert_unauthorized(await refresh(client, token["refresh_token"]))


async def test_logout_keeps_other_sessions(client, registered):
    phone = await login(client)
    laptop = await login(client)

    await logout(client, phone["refresh_token"])

    r = await refresh(client, laptop["refresh_token"])
    assert r.status_code == 200
    assert_unauthorized(await refresh(client, phone["refresh_token"]))


async def test_logout_twice(client, registered):
    token = await login(client)

    assert (await logout(client, token["refresh_token"])).status_code == 204
    assert (await logout(client, token["refresh_token"])).status_code == 204


async def test_logout_with_rotated_token_is_not_reuse(client, registered):
    old = await login(client)
    new = refresh_cookie(await refresh(client, old["refresh_token"]))

    assert (await logout(client, old["refresh_token"])).status_code == 204

    r = await refresh(client, new)
    assert r.status_code == 200


@pytest.mark.parametrize(
    "make_token",
    [
        pytest.param(lambda uid: "garbage", id="garbage"),
        pytest.param(create_access_token, id="access-instead-of-refresh"),
    ],
)
async def test_logout_invalid_token_still_204(client, registered, make_token):
    tokens = await login(client)
    r = await logout(client, make_token(registered["id"]))
    assert r.status_code == 204

    # Справжня сесія не постраждала
    assert (await refresh(client, tokens["refresh_token"])).status_code == 200


async def test_logout_without_cookie(client):
    r = await client.post(URL)
    assert r.status_code == 204


async def test_logout_deletes_cookie(client, registered):
    token = await login(client)
    r = await logout(client, token["refresh_token"])

    cookie = r.headers["set-cookie"].lower()
    assert cookie.startswith("refresh_token=")
    assert "max-age=0" in cookie
    assert "path=/api/auth" in cookie


async def test_native_logout_with_token_in_body(client, registered):
    token = (await login(client))["refresh_token"]
    r = await client.post(URL, json={"refresh_token": token})
    assert r.status_code == 204

    assert_unauthorized(await refresh(client, token))
