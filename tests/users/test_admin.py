import pytest
from sqlalchemy import select

from tests.helpers import (
    admin_login,
    enable_mfa,
    make_admin,
    make_user,
    totp_code,
)
from wood.auth.models import OAuthAccountModel, RefreshTokenModel
from wood.auth.passwords import hash_password
from wood.auth.service import issue_tokens
from wood.users.models import UserGroupEnum, UserModel

PLAYER_EMAIL = "player@example.com"


@pytest.fixture
async def logged_in(session, admin_client) -> UserModel:
    """Власник системи з MFA увійшов в адмінку"""
    admin = await make_admin(session)
    await admin_login(admin_client, totp_code(await enable_mfa(session, admin)))
    return admin


async def run_action(client, user: UserModel, name: str, data: dict | None = None):
    """Дія над рядком, як її шле JavaScript адмінки: CSRF-токен із cookie в заголовку"""
    return await client.post(
        "/admin/_api/users/row-action",
        params={"name": name, "pk": user.id},
        data=data,
        headers={"X-CSRFToken": client.cookies["starlette_admin_csrftoken"]},
    )


async def test_detail_shows_oauth_but_not_password_hash(
    session, admin_client, logged_in
):
    player = await make_user(
        session, email=PLAYER_EMAIL, hashed_password=hash_password("x" * 20)
    )
    session.add(
        OAuthAccountModel(provider="google", provider_user_id="1", user_id=player.id)
    )
    await session.commit()

    r = await admin_client.get("/admin/users/detail", params={"pk": player.id})

    assert r.status_code == 200
    assert PLAYER_EMAIL in r.text
    assert "google" in r.text
    assert player.hashed_password not in r.text


@pytest.mark.parametrize("path", ["/admin/users/create", "/admin/users/edit?pk=1"])
async def test_no_create_or_edit(admin_client, logged_in, path):
    r = await admin_client.get(path)
    assert r.status_code == 403


async def test_no_delete(session, admin_client, logged_in):
    player = await make_user(session, email=PLAYER_EMAIL)

    r = await run_action(admin_client, player, "delete")

    assert r.status_code == 400
    assert await session.get(UserModel, player.id) is not None


async def test_deactivate_ends_sessions(session, admin_client, logged_in):
    player = await make_user(session, email=PLAYER_EMAIL)
    await issue_tokens(session, player.id)

    r = await run_action(admin_client, player, "deactivate")

    assert r.status_code == 200
    await session.refresh(player)
    assert player.is_active is False
    token = await session.scalar(select(RefreshTokenModel))
    assert token.revoked_at is not None


async def test_change_group(session, admin_client, logged_in):
    player = await make_user(session, email=PLAYER_EMAIL)

    r = await run_action(admin_client, player, "change_group", {"group": "moderator"})

    assert r.status_code == 200
    await session.refresh(player)
    assert player.group.name == UserGroupEnum.MODERATOR


async def test_reset_mfa_sends_email(session, admin_client, logged_in, email_sender):
    player = await make_user(session, email=PLAYER_EMAIL)
    await enable_mfa(session, player)

    r = await run_action(admin_client, player, "reset_mfa")

    assert r.status_code == 200
    [email] = email_sender.sent
    assert email.to == PLAYER_EMAIL


async def test_group_admin_cannot_touch_owner(session, admin_client):
    admin = await make_admin(session, superuser=False, group=UserGroupEnum.ADMIN)
    await admin_login(admin_client, totp_code(await enable_mfa(session, admin)))
    owner = await make_user(session, email="owner@example.com")
    owner.is_superuser = True
    await session.commit()

    r = await run_action(admin_client, owner, "deactivate")

    assert r.status_code == 400
    await session.refresh(owner)
    assert owner.is_active is True
