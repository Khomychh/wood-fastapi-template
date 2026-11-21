from sqlalchemy import update

from tests.helpers import EMAIL, PASSWORD
from wood.users.models import UserModel

URL = "/users/me/password"
NEW_PASSWORD = "N3w!password"


async def change(
    client, headers, new_password=NEW_PASSWORD, current: str | None = PASSWORD
):
    body = {"new_password": new_password}
    if current is not None:
        body["current_password"] = current
    return await client.post(URL, json=body, headers=headers)


async def login(client, password: str) -> int:
    r = await client.post("/auth/login", data={"username": EMAIL, "password": password})
    return r.status_code


async def test_change_password(client, auth_headers):
    r = await change(client, auth_headers)
    assert r.status_code == 204
    assert r.content == b""

    assert await login(client, PASSWORD) == 401
    assert await login(client, NEW_PASSWORD) == 200


async def test_wrong_current_password(client, auth_headers):
    r = await change(client, auth_headers, current="Wr0ng!pass")
    assert r.status_code == 400
    assert r.json()["detail"] == "Current password is incorrect"

    assert await login(client, PASSWORD) == 200
    assert await login(client, NEW_PASSWORD) == 401


async def test_missing_current_password(client, auth_headers):
    r = await change(client, auth_headers, current=None)
    assert r.status_code == 400

    assert await login(client, PASSWORD) == 200


async def test_user_without_password_sets_password(
    client, session, registered, auth_headers
):
    # Так виглядає користувач, який увійшов, наприклад через Google
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(hashed_password=None)
    )

    await session.commit()
    assert await login(client, PASSWORD) == 401

    r = await change(client, auth_headers, current=None)
    assert r.status_code == 204

    assert await login(client, NEW_PASSWORD) == 200


async def test_weak_new_password(client, auth_headers):
    r = await change(client, auth_headers, new_password="weak")

    assert await login(client, PASSWORD) == 200
    assert r.status_code == 422


async def test_without_token(client):
    r = await change(client, headers={})
    assert r.status_code == 401
