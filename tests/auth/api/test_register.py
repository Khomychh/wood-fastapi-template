import pytest
from sqlalchemy import select

from wood.auth.passwords import verify_password
from wood.users.models import UserModel

URL = "/auth/register"
VALID = {
    "email": "test@example.com",
    "password": "Str0ng!pass",
}


async def test_register_success(client, session):
    r = await client.post(URL, json={**VALID, "email": "Test@Example.COM "})
    assert r.status_code == 201
    body = r.json()
    assert body["email"] == VALID["email"]
    assert "hashed_password" not in body

    user = await session.scalar(
        select(UserModel).where(UserModel.email == VALID["email"])
    )
    assert user is not None
    assert verify_password(VALID["password"], user.hashed_password)


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        pytest.param({**VALID, "email": "not-an-email"}, "email", id="invalid-email"),
        pytest.param({**VALID, "password": "weak"}, "password", id="weak-password"),
        pytest.param(
            {**VALID, "password": "STR0NG!PASS"}, "password", id="weak-password"
        ),
        pytest.param(
            {**VALID, "password": "str0ng!pass"}, "password", id="weak-password"
        ),
        pytest.param(
            {**VALID, "password": "Strong!pass"}, "password", id="weak-password"
        ),
        pytest.param(
            {**VALID, "password": "Str0ngpass1"}, "password", id="weak-password"
        ),
        pytest.param(
            {**VALID, "password": "Str0ng! pass1"}, "password", id="weak-password"
        ),
        pytest.param({"email": VALID["email"]}, "password", id="missing-password"),
        pytest.param({"password": VALID["password"]}, "email", id="missing-email"),
    ],
)
async def test_register_validation_error(client, payload, field):
    r = await client.post(URL, json=payload)
    assert r.status_code == 422
    assert r.json()["detail"][0]["loc"] == ["body", field]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({**VALID, "email": VALID["email"]}, id="duplicate-email"),
        pytest.param(
            {**VALID, "email": "Test@Example.COM "},
            id="duplicate-email-case-insensitive",
        ),
    ],
)
async def test_register_duplicate_email(client, payload):
    r = await client.post(URL, json={**VALID})
    assert r.status_code == 201

    r = await client.post(URL, json=payload)
    assert r.status_code == 409


@pytest.mark.parametrize("field", ["is_verified", "is_superuser"])
async def test_register_ignores_extra_fields(client, session, field):
    payload = {**VALID, field: True}
    r = await client.post(URL, json=payload)
    assert r.status_code == 201

    user = await session.scalar(
        select(UserModel).where(UserModel.email == VALID["email"])
    )
    assert user is not None
    assert getattr(user, field) is False
