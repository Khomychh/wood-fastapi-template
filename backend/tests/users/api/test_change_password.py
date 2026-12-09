from sqlalchemy import update

from tests.helpers import (
    EMAIL,
    NATIVE,
    PASSWORD,
    assert_error,
    assert_unauthorized,
    bearer,
    login,
    refresh,
    refresh_cookie,
    until_rate_limited,
)
from wood.users.models import UserModel

URL = "/users/me/password"
NEW_PASSWORD = "bright cedar lantern"


async def change(
    client, headers, new_password=NEW_PASSWORD, current: str | None = PASSWORD
):
    body = {"new_password": new_password}
    if current is not None:
        body["current_password"] = current
    return await client.post(URL, json=body, headers=headers)


async def login_status(client, password: str) -> int:
    r = await client.post("/auth/login", data={"username": EMAIL, "password": password})
    return r.status_code


async def test_change_password(client, auth_headers):
    r = await change(client, auth_headers)
    assert r.status_code == 200

    assert await login_status(client, PASSWORD) == 401
    assert await login_status(client, NEW_PASSWORD) == 200


async def test_wrong_current_password(client, auth_headers):
    r = await change(client, auth_headers, current="Wr0ng!pass")
    assert_error(r, 400, "invalid_current_password")

    assert await login_status(client, PASSWORD) == 200
    assert await login_status(client, NEW_PASSWORD) == 401


async def test_missing_current_password(client, auth_headers):
    r = await change(client, auth_headers, current=None)
    assert r.status_code == 422

    assert await login_status(client, PASSWORD) == 200


async def test_user_without_password_cannot_set_password(
    client, session, registered, auth_headers
):
    # Так виглядає користувач, який увійшов, наприклад через Google
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(hashed_password=None)
    )

    await session.commit()
    assert await login_status(client, PASSWORD) == 401

    # Перший пароль — лише через лист, не з самим access-токеном
    r = await change(client, auth_headers, current="anything at all")
    assert_error(r, 400, "password_not_set")

    assert await login_status(client, NEW_PASSWORD) == 401


async def test_weak_new_password(client, auth_headers):
    r = await change(client, auth_headers, new_password="weak")

    assert await login_status(client, PASSWORD) == 200
    assert r.status_code == 422


async def test_without_token(client):
    r = await change(client, headers={})
    assert r.status_code == 401


async def test_change_password_revokes_other_sessions(client, auth_headers):
    other_device = await login(client)

    await change(client, auth_headers)

    assert_unauthorized(await refresh(client, other_device["refresh_token"]))


async def test_change_password_returns_working_tokens(client, registered, auth_headers):
    """Браузер лишається залогіненим: старий refresh-токен відкликано, а новий — у cookie"""
    r = await change(client, auth_headers)
    assert "refresh_token" not in r.json()

    me = await client.get("/users/me", headers=bearer(r.json()["access_token"]))
    assert me.json()["id"] == registered["id"]

    assert (await refresh(client, refresh_cookie(r))).status_code == 200


async def test_native_client_gets_both_tokens_in_body(client, auth_headers):
    r = await change(client, {**auth_headers, **NATIVE})
    assert r.status_code == 200
    assert "set-cookie" not in r.headers

    assert (await refresh(client, r.json()["refresh_token"])).status_code == 200


async def test_change_password_can_keep_other_sessions(client, auth_headers):
    other_device = await login(client)

    r = await client.post(
        URL,
        json={
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
            "logout_other_devices": False,
        },
        headers=auth_headers,
    )
    assert r.status_code == 200

    r = await refresh(client, other_device["refresh_token"])
    assert r.status_code == 200


async def test_change_password_rate_limited(client, auth_headers):
    await until_rate_limited(
        lambda _: change(client, auth_headers, current="Wr0ng!pass")
    )
