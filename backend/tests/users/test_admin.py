import pytest
from sqlalchemy import select, update

from tests.helpers import (
    PASSWORD,
    admin_login,
    enable_mfa,
    make_admin,
    make_user,
    token_from_email,
    totp_code,
)
from wood.audit.models import AuditLogModel
from wood.auth.exceptions import InvalidEmailTokenError
from wood.auth.models import OAuthAccountModel, RefreshTokenModel
from wood.auth.passwords import hash_password
from wood.auth.service import accept_invite, invite_user_by_admin, issue_tokens
from wood.core.config import settings
from wood.users.models import UserModel

PLAYER_EMAIL = "player@example.com"
INVITED = "invited@example.com"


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


async def run_batch_action(client, name: str, data: dict):
    """Дія з кнопки над списком, без вибраних рядків"""
    return await client.post(
        "/admin/_api/users/action",
        params={"name": name},
        data=data,
        headers={"X-CSRFToken": client.cookies["starlette_admin_csrftoken"]},
    )


async def find_user(session, email: str) -> UserModel | None:
    return await session.scalar(select(UserModel).where(UserModel.email == email))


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
    assert player.group.name == "moderator"


async def test_reset_mfa_sends_email(session, admin_client, logged_in, email_sender):
    player = await make_user(session, email=PLAYER_EMAIL)
    await enable_mfa(session, player)

    r = await run_action(admin_client, player, "reset_mfa")

    assert r.status_code == 200
    [email] = email_sender.sent
    assert email.to == PLAYER_EMAIL


async def test_group_admin_cannot_touch_owner(session, admin_client):
    admin = await make_admin(session, superuser=False, group="admin")
    await admin_login(admin_client, totp_code(await enable_mfa(session, admin)))
    owner = await make_user(session, email="owner@example.com")
    owner.is_superuser = True
    await session.commit()

    r = await run_action(admin_client, owner, "deactivate")

    assert r.status_code == 400
    await session.refresh(owner)
    assert owner.is_active is True


async def test_invite_sends_email(session, admin_client, logged_in, email_sender):
    r = await run_batch_action(
        admin_client, "invite", {"email": " Invited@Example.COM", "group": "moderator"}
    )

    assert r.status_code == 200
    user = await find_user(session, INVITED)
    assert user is not None
    assert user.group.name == "moderator"
    [email] = email_sender.sent
    assert email.to == INVITED
    assert "/accept-invite?token=" in email.body
    # Посилання з листа справді працює
    await accept_invite(session, token_from_email(email), PASSWORD)


async def test_invite_works_with_registration_closed(
    session, admin_client, logged_in, email_sender, monkeypatch
):
    # Головний сценарій закритої системи: акаунти з'являються лише через запрошення
    monkeypatch.setattr(settings, "REGISTRATION_OPEN", False)

    r = await run_batch_action(
        admin_client, "invite", {"email": INVITED, "group": "user"}
    )

    assert r.status_code == 200
    assert await find_user(session, INVITED) is not None
    [email] = email_sender.sent
    assert email.to == INVITED


@pytest.mark.parametrize(
    "data",
    [
        pytest.param({"email": "not-an-email", "group": "user"}, id="bad-email"),
        pytest.param({"email": INVITED, "group": "owner"}, id="unknown-group"),
        pytest.param({"group": "user"}, id="no-email"),
    ],
)
async def test_invite_invalid_input(
    session, admin_client, logged_in, email_sender, data
):
    r = await run_batch_action(admin_client, "invite", data)

    assert r.status_code == 400
    assert await find_user(session, INVITED) is None
    assert email_sender.sent == []


async def test_invite_existing_email(session, admin_client, logged_in, email_sender):
    await make_user(session, email=INVITED)

    r = await run_batch_action(
        admin_client, "invite", {"email": INVITED, "group": "user"}
    )

    assert r.status_code == 400
    assert email_sender.sent == []


async def test_group_admin_cannot_invite_admin(session, admin_client, email_sender):
    admin = await make_admin(session, superuser=False, group="admin")
    await admin_login(admin_client, totp_code(await enable_mfa(session, admin)))

    r = await run_batch_action(
        admin_client, "invite", {"email": INVITED, "group": "admin"}
    )

    assert r.status_code == 400
    assert await find_user(session, INVITED) is None
    assert email_sender.sent == []


async def test_resend_invite_sends_new_link(
    session, admin_client, logged_in, email_sender
):
    user, first = await invite_user_by_admin(session, logged_in, INVITED, "user")

    r = await run_action(admin_client, user, "resend_invite")

    assert r.status_code == 200
    [email] = email_sender.sent
    assert email.to == INVITED
    assert "/accept-invite?token=" in email.body
    # Старе посилання анульовано, нове з листа працює
    with pytest.raises(InvalidEmailTokenError):
        await accept_invite(session, first, PASSWORD)
    await accept_invite(session, token_from_email(email), PASSWORD)


@pytest.mark.parametrize(
    "values",
    [
        pytest.param({"is_verified": True}, id="accepted"),
        pytest.param({"is_active": False}, id="deactivated"),
    ],
)
async def test_resend_invite_rejected(
    session, admin_client, logged_in, email_sender, values
):
    user, _ = await invite_user_by_admin(session, logged_in, INVITED, "user")
    await session.execute(
        update(UserModel).where(UserModel.id == user.id).values(**values)
    )
    await session.commit()

    r = await run_action(admin_client, user, "resend_invite")

    assert r.status_code == 400
    assert email_sender.sent == []


async def test_action_audited_with_logged_in_admin(session, admin_client, logged_in):
    player = await make_user(session, email=PLAYER_EMAIL)

    await run_action(admin_client, player, "deactivate")

    entry = (await session.scalars(select(AuditLogModel))).one()
    assert entry.actor_id == logged_in.id
    assert entry.target_id == str(player.id)


async def test_view_only_staff_sees_users_but_cannot_change(session, admin_client):
    """Група viewer має лише users.view: список бачить, дій і запрошень — ні"""
    viewer = await make_admin(session, superuser=False, group="viewer")
    await admin_login(admin_client, totp_code(await enable_mfa(session, viewer)))
    player = await make_user(session, email=PLAYER_EMAIL)

    assert (await admin_client.get("/admin/users/list")).status_code == 200
    assert (await run_action(admin_client, player, "deactivate")).status_code == 400
    r = await run_batch_action(
        admin_client, "invite", {"email": INVITED, "group": "user"}
    )
    assert r.status_code == 400

    await session.refresh(player)
    assert player.is_active is True
    assert await find_user(session, INVITED) is None


async def test_section_without_permission_closed(session, admin_client):
    viewer = await make_admin(session, superuser=False, group="viewer")
    await admin_login(admin_client, totp_code(await enable_mfa(session, viewer)))

    r = await admin_client.get("/admin/audit/list")

    assert r.status_code == 403
