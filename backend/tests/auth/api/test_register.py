import pytest
from sqlalchemy import select

from tests.helpers import assert_error, count, token_from_email, until_rate_limited
from wood.auth.passwords import verify_password
from wood.core.config import settings
from wood.users.models import UserModel

URL = "/auth/register"
VALID = {
    "email": "test@example.com",
    "password": "tall pine forest trail",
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
    ("password", "error_type"),
    [
        pytest.param("a" * 14, "password_too_short", id="too-short"),
        pytest.param("a" * 129, "password_too_long", id="too-long"),
        pytest.param("1q2w3e4r5t6y7u8i9o0p", "password_too_common", id="common"),
        pytest.param("1Q2W3E4R5T6Y7U8I9O0P", "password_too_common", id="common-case"),
    ],
)
async def test_register_weak_password(client, password, error_type):
    r = await client.post(URL, json={**VALID, "password": password})
    assert_error(r, 422, "validation_error")
    [error] = r.json()["detail"]
    assert error["loc"] == ["body", "password"]
    assert error["type"] == error_type


async def test_register_accepts_passphrase(client):
    # Без вимог до складу: малі літери й пробіли — нормальний пароль
    r = await client.post(URL, json={**VALID, "password": "only lowercase and spaces"})
    assert r.status_code == 201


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
    assert_error(r, 409, "user_already_exists")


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


async def test_register_sends_verification_email(client, email_sender):
    r = await client.post(URL, json=VALID)
    assert r.status_code == 201
    assert r.json()["is_verified"] is False

    [email] = email_sender.sent
    assert email.to == VALID["email"]
    assert token_from_email(email)


async def test_register_rate_limited(client):
    await until_rate_limited(
        lambda i: client.post(URL, json={**VALID, "email": f"user{i}@example.com"})
    )


async def test_register_closed(client, session, email_sender, monkeypatch):
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)

    r = await client.post(URL, json=VALID)
    assert_error(r, 403, "registration_closed")
    assert await count(session, UserModel) == 0
    assert email_sender.sent == []
