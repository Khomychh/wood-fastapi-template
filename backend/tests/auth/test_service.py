import hashlib
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest
from sqlalchemy import select, update

from tests.helpers import (
    EMAIL,
    PASSWORD,
    FakeEmailSender,
    count,
    encode_token,
    get_refresh_tokens,
    make_user,
)
from wood.audit.models import AuditLogModel
from wood.auth.exceptions import (
    DefaultGroupPermissionsError,
    EmailNotVerifiedError,
    GroupAlreadyExistsError,
    GroupNotEmptyError,
    InactiveUserError,
    InvalidEmailTokenError,
    InviteNotPendingError,
    MfaNotEnabledError,
    PermissionDeniedError,
    ProtectedGroupError,
    UnknownGroupError,
    UserAlreadyExistsError,
)
from wood.auth.mfa import hash_recovery_code
from wood.auth.models import (
    EmailTokenModel,
    EmailTokenPurpose,
    MfaModel,
    MfaRecoveryCodeModel,
    OAuthAccountModel,
    RefreshTokenModel,
)
from wood.auth.oauth.base import OAuthUserInfo
from wood.auth.passwords import verify_password
from wood.auth.permissions import Permission
from wood.auth.schemas import UserCreate
from wood.auth.service import (
    accept_invite,
    activate_user_by_admin,
    can_manage_user,
    change_group_by_admin,
    change_group_permissions_by_admin,
    create_group_by_admin,
    create_superuser,
    create_verification_token,
    deactivate_user_by_admin,
    delete_expired_tokens,
    delete_group_by_admin,
    get_assignable_groups,
    get_mfa_enabled,
    get_or_create_oauth_user,
    invite_user_by_admin,
    issue_tokens,
    register_user,
    rename_group_by_admin,
    resend_invite_by_admin,
    reset_mfa_by_admin,
    revoke_sessions_by_admin,
    rotate_refresh_token,
    send_invite_email,
    send_mfa_reset_email,
    send_password_reset_email,
    send_verification_email,
)
from wood.auth.tokens import InvalidTokenError, TokenType, decode_token
from wood.core.config import settings
from wood.users.models import UserGroupModel, UserModel

PROVIDER = "google"


HASHED_PASSWORD = "some-hash"
SUB = "google-sub-1"


def oauth_info(
    provider: str = PROVIDER,
    sub: str = SUB,
    email: str = EMAIL,
    email_verified: bool = True,
) -> OAuthUserInfo:
    return OAuthUserInfo(
        provider=provider,
        sub=sub,
        email=email,
        email_verified=email_verified,
    )


async def make_password_user(
    session, *, is_verified: bool = False, is_active: bool = True
) -> UserModel:
    """Користувач, який зареєстрований паролем"""
    return await make_user(
        session,
        hashed_password=HASHED_PASSWORD,
        is_verified=is_verified,
        is_active=is_active,
    )


# get_or_create_oauth_user


async def test_creates_new_user(session):
    user = await get_or_create_oauth_user(session, oauth_info())

    assert user.email == EMAIL
    assert user.hashed_password is None
    assert user.is_verified is True
    assert user.group.name == "user"
    # Вхід завершує _complete_login, а не пошук користувача
    assert user.last_login_at is None

    account = (await session.scalars(select(OAuthAccountModel))).one()
    assert (account.provider, account.provider_user_id, account.user_id) == (
        PROVIDER,
        SUB,
        user.id,
    )


async def test_second_login_returns_same_user(session):
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(session, oauth_info())

    assert first.id == second.id
    assert await count(session, UserModel) == 1
    assert await count(session, OAuthAccountModel) == 1


async def test_finds_user_by_sub_even_if_email_changed(session):
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(
        session, oauth_info(email="new@example.com")
    )

    assert first.id == second.id
    assert second.email == EMAIL
    assert await count(session, UserModel) == 1


async def test_same_sub_from_other_provider_is_different_accounts(session):
    await get_or_create_oauth_user(session, oauth_info())
    await get_or_create_oauth_user(
        session, oauth_info(provider="github", email="github@example.com")
    )

    assert await count(session, UserModel) == 2


async def test_oauth_users_are_not_mixed_up(session):
    first_info = oauth_info(sub="sub-1", email="first@example.com")
    second_info = oauth_info(sub="sub-2", email="second@example.com")
    first = await get_or_create_oauth_user(session, first_info)
    second = await get_or_create_oauth_user(session, second_info)
    assert first.id != second.id

    assert (await get_or_create_oauth_user(session, first_info)).id == first.id
    assert (await get_or_create_oauth_user(session, second_info)).id == second.id


async def test_links_to_existing_user_by_email(session):
    existing = await make_password_user(session, is_verified=True)
    await issue_tokens(session, existing.id)

    user = await get_or_create_oauth_user(session, oauth_info(email=EMAIL.upper()))

    assert user.id == existing.id
    assert user.hashed_password == HASHED_PASSWORD
    assert await count(session, UserModel) == 1
    assert await count(session, OAuthAccountModel) == 1
    [row] = await get_refresh_tokens(session)
    assert row.revoked_at is None


async def test_linking_unverified_user_revokes_sessions(session):
    existing = await make_password_user(session, is_verified=False)
    await issue_tokens(session, existing.id)

    await get_or_create_oauth_user(session, oauth_info())

    [row] = await get_refresh_tokens(session)
    assert row.revoked_at is not None


async def test_linking_unverified_user_removes_password(session):
    """Захист від pre-account takeover: пароль міг поставити хтось інший"""
    existing = await make_password_user(session, is_verified=False)

    user = await get_or_create_oauth_user(session, oauth_info())

    assert user.id == existing.id
    assert user.hashed_password is None
    assert user.is_verified is True


async def test_unverified_email_rejected_for_new_user(session):
    with pytest.raises(EmailNotVerifiedError):
        await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert await count(session, UserModel) == 0


async def test_unverified_email_not_linked_existing_user(session):
    await make_password_user(session)

    with pytest.raises(EmailNotVerifiedError):
        await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert await count(session, OAuthAccountModel) == 0


async def test_already_linked_user_can_login_with_unverified_email(session):
    """Перевіряє порядок перевірок. Людина могла змінити email, але sub той самий
    Відповідно замінений, але ще непідтверджений email не повинен користувачу заважати увійти"""
    first = await get_or_create_oauth_user(session, oauth_info())
    second = await get_or_create_oauth_user(session, oauth_info(email_verified=False))

    assert second.id == first.id


async def test_inactive_existing_user_not_linked(session):
    await make_password_user(session, is_active=False, is_verified=True)

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())

    assert await count(session, OAuthAccountModel) == 0


async def test_inactive_linked_user_rejected(session):
    user = await get_or_create_oauth_user(session, oauth_info())
    user.is_active = False
    await session.commit()

    with pytest.raises(InactiveUserError):
        await get_or_create_oauth_user(session, oauth_info())


# issue_tokens


async def test_issue_tokens_stores_refresh_token(session):
    user = await make_user(session)

    pair = await issue_tokens(session, user.id)

    claim = decode_token(pair.refresh_token, TokenType.REFRESH)
    [row] = await get_refresh_tokens(session)
    assert row.jti == claim.jti
    assert row.user_id == user.id
    assert row.expires_at == claim.expires_at
    assert row.revoked_at is None

    assert decode_token(pair.access_token, TokenType.ACCESS).user_id == user.id


async def test_each_issue_creates_new_row(session):
    user = await make_user(session)

    await issue_tokens(session, user.id)
    await issue_tokens(session, user.id)

    first, second = await get_refresh_tokens(session)
    assert first.jti != second.jti


# rotate_refresh_token


async def test_rotate_revokes_old_token(session):
    user = await make_user(session)
    old = await issue_tokens(session, user.id)

    new = await rotate_refresh_token(session, old.refresh_token)

    old_row, new_row = await get_refresh_tokens(session)
    assert old_row.revoked_at is not None
    assert new_row.revoked_at is None
    assert new_row.jti == decode_token(new.refresh_token, TokenType.REFRESH).jti


async def test_reuse_revokes_all_tokens_of_this_user_only(session):
    user = await make_user(session)
    other = await make_user(session, email="other@example.com")
    stolen = await issue_tokens(session, user.id)
    await issue_tokens(session, user.id)  # вхід з іншого пристрою
    await issue_tokens(session, other.id)
    await rotate_refresh_token(session, stolen.refresh_token)

    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, stolen.refresh_token)

    rows = await get_refresh_tokens(session)
    assert all(r.revoked_at is not None for r in rows if r.user_id == user.id)
    assert all(r.revoked_at is None for r in rows if r.user_id == other.id)


async def test_jti_of_other_user_rejected(session):
    """Токен з чужим jti можна підробити лише з нашим SECRET_KEY, але перевіряємо й це"""
    user = await make_user(session)
    other = await make_user(session, email="other@example.com")
    pair = await issue_tokens(session, other.id)
    jti = decode_token(pair.refresh_token, TokenType.REFRESH).jti

    forged = encode_token(user.id, type=TokenType.REFRESH.value, jti=jti)
    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, forged)


# Абсолютна межа сесії


async def test_login_starts_new_session(session):
    user = await make_user(session)
    before = datetime.now(UTC)

    await issue_tokens(session, user.id)

    [row] = await get_refresh_tokens(session)
    assert before <= row.session_started_at <= datetime.now(UTC)


async def test_rotation_keeps_session_start(session):
    user = await make_user(session)
    old = await issue_tokens(session, user.id)

    await rotate_refresh_token(session, old.refresh_token)

    old_row, new_row = await get_refresh_tokens(session)
    assert old_row.session_started_at == new_row.session_started_at


async def test_refresh_token_does_not_outlive_session(session):
    user = await make_user(session)
    started = datetime.now(UTC) - timedelta(days=settings.REFRESH_SESSION_MAX_DAYS - 10)
    pair = await issue_tokens(session, user.id, session_started_at=started)

    deadline = started + timedelta(days=settings.REFRESH_SESSION_MAX_DAYS)
    claims = decode_token(pair.refresh_token, TokenType.REFRESH)

    assert claims.expires_at == deadline.replace(microsecond=0)


async def test_rotation_rejected_after_session_deadline(session):
    user = await make_user(session)
    pair = await issue_tokens(session, user.id)
    long_ago = datetime.now(UTC) - timedelta(days=settings.REFRESH_SESSION_MAX_DAYS + 1)
    await session.execute(update(RefreshTokenModel).values(session_started_at=long_ago))
    await session.commit()

    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, pair.refresh_token)


# create_verification_token


async def test_verification_token_stored_as_hash(session):
    user = await make_user(session)

    token = await create_verification_token(session, user)

    row = (await session.scalars(select(EmailTokenModel))).one()
    assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()


async def test_send_verification_email(monkeypatch):
    # Нетипові значення, щоб захардкоджений текст не пройшов тест
    monkeypatch.setattr(settings, "FRONTEND_URL", "https://wood.example")
    monkeypatch.setattr(settings, "VERIFY_EMAIL_TOKEN_EXPIRE_HOURS", 7)
    sender = FakeEmailSender()

    await send_verification_email(sender, EMAIL, "abc123")

    [email] = sender.sent
    assert email.to == EMAIL
    assert "https://wood.example/verify-email?token=abc123" in email.body
    assert "7 hours" in email.body


async def test_send_password_reset_email(monkeypatch):
    # Нетипові значення, щоб захардкоджений текст не пройшов тест
    monkeypatch.setattr(settings, "FRONTEND_URL", "https://wood.example")
    monkeypatch.setattr(settings, "RESET_PASSWORD_TOKEN_EXPIRE_MINUTES", 17)
    sender = FakeEmailSender()

    await send_password_reset_email(sender, EMAIL, "abc123")

    [email] = sender.sent
    assert email.to == EMAIL
    assert "https://wood.example/reset-password?token=abc123" in email.body
    assert "17 minutes" in email.body


# reset_mfa_by_admin


async def make_owner(session) -> UserModel:
    owner = await make_user(session, email="owner@example.com")
    owner.is_superuser = True
    await session.commit()
    return owner


async def make_user_with_mfa(session) -> UserModel:
    user = await make_user(session)
    session.add(
        MfaModel(user_id=user.id, secret_encrypted="x", enabled_at=datetime.now(UTC))
    )
    session.add(
        MfaRecoveryCodeModel(
            user_id=user.id, code_hash=hash_recovery_code("aaaa-bbbb-cccc-dddd")
        )
    )
    await session.commit()
    return user


async def test_admin_reset_mfa(session):
    user = await make_user_with_mfa(session)
    tokens = await issue_tokens(session, user.id)
    owner = await make_owner(session)

    await reset_mfa_by_admin(session, owner, user)

    assert not await get_mfa_enabled(session, user.id)
    assert await count(session, MfaRecoveryCodeModel) == 0
    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, tokens.refresh_token)


async def test_admin_reset_without_mfa(session):
    user = await make_user(session)
    owner = await make_owner(session)
    with pytest.raises(MfaNotEnabledError):
        await reset_mfa_by_admin(session, owner, user)


async def test_send_mfa_reset_email():
    sender = FakeEmailSender()

    await send_mfa_reset_email(sender, EMAIL)

    [email] = sender.sent
    assert email.to == EMAIL


async def test_create_superuser(session):
    user = await create_superuser(session, UserCreate(email=EMAIL, password=PASSWORD))

    assert user.is_superuser
    assert user.is_verified
    assert user.group.name == "admin"
    assert verify_password(PASSWORD, cast(str, user.hashed_password))


async def test_registered_user_is_not_superuser(session):
    user = await register_user(session, UserCreate(email=EMAIL, password=PASSWORD))

    assert not user.is_superuser
    assert user.group.name == "user"


# Адмін керує користувачами


ADMIN_PERMISSIONS = ["admin.access", "users.view", "users.edit", "audit.view"]


def staff(
    user_id: int, permissions: list[str] | None = None, superuser: bool = False
) -> UserModel:
    """Користувач у пам'яті, у групі з цими правами"""
    group = UserGroupModel(name="group", permissions=permissions or [])
    return UserModel(id=user_id, is_superuser=superuser, group=group)


@pytest.mark.parametrize(
    ("admin", "user", "allowed"),
    [
        pytest.param(staff(1, ADMIN_PERMISSIONS), staff(2), True, id="admin-user"),
        pytest.param(
            staff(1, ["admin.access", "users.view"]),
            staff(2),
            False,
            id="view-only-staff-user",
        ),
        pytest.param(
            staff(1, ADMIN_PERMISSIONS),
            staff(2, ["admin.access", "audit.view"]),
            False,
            id="admin-other-staff",
        ),
        pytest.param(
            staff(1, superuser=True),
            staff(2, ADMIN_PERMISSIONS),
            True,
            id="owner-admin",
        ),
        pytest.param(
            staff(1, ADMIN_PERMISSIONS),
            staff(2, superuser=True),
            False,
            id="admin-owner",
        ),
        pytest.param(
            staff(1, superuser=True),
            staff(2, superuser=True),
            False,
            id="owner-owner",
        ),
        pytest.param(
            staff(1, ADMIN_PERMISSIONS),
            staff(1, ADMIN_PERMISSIONS),
            False,
            id="self",
        ),
    ],
)
def test_can_manage_user(admin, user, allowed):
    assert can_manage_user(admin, user) is allowed


async def enable_owner_mfa(session, owner: UserModel) -> None:
    session.add(
        MfaModel(user_id=owner.id, secret_encrypted="x", enabled_at=datetime.now(UTC))
    )
    await session.commit()


async def make_group_admin(session) -> UserModel:
    admin = await make_user(session, email="admin@example.com")
    await change_group_by_admin(session, await make_owner(session), admin, "admin")
    return admin


async def test_deactivate_user_revokes_sessions(session):
    user = await make_user(session)
    tokens = await issue_tokens(session, user.id)

    await deactivate_user_by_admin(session, await make_owner(session), user)

    assert user.is_active is False
    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, tokens.refresh_token)


async def test_activate_user(session):
    user = await make_user(session, is_active=False)

    await activate_user_by_admin(session, await make_owner(session), user)

    assert user.is_active is True


async def test_revoke_sessions_by_admin(session):
    user = await make_user(session)
    tokens = await issue_tokens(session, user.id)

    await revoke_sessions_by_admin(session, await make_owner(session), user)

    with pytest.raises(InvalidTokenError):
        await rotate_refresh_token(session, tokens.refresh_token)


async def test_admin_changes_group(session):
    user = await make_user(session)
    admin = await make_group_admin(session)

    await change_group_by_admin(session, admin, user, "moderator")

    assert user.group.name == "moderator"


async def test_view_only_staff_cannot_invite(session):
    viewer = await make_user(session, email="viewer@example.com")
    await change_group_by_admin(session, await make_owner(session), viewer, "viewer")

    with pytest.raises(PermissionDeniedError):
        await invite_user_by_admin(session, viewer, INVITED, "user")


async def test_change_to_unknown_group(session):
    user = await make_user(session)

    with pytest.raises(UnknownGroupError):
        await change_group_by_admin(session, await make_owner(session), user, "nope")


async def test_only_owner_grants_admin_group(session):
    user = await make_user(session)
    admin = await make_group_admin(session)

    with pytest.raises(PermissionDeniedError):
        await change_group_by_admin(session, admin, user, "admin")
    assert user.group.name == "user"


@pytest.mark.parametrize(
    "action",
    [
        deactivate_user_by_admin,
        activate_user_by_admin,
        revoke_sessions_by_admin,
        reset_mfa_by_admin,
        lambda session, admin, user: change_group_by_admin(
            session, admin, user, "user"
        ),
    ],
    ids=["deactivate", "activate", "revoke", "reset_mfa", "change_group"],
)
async def test_admin_cannot_manage_owner(session, action):
    admin = await make_group_admin(session)
    owner = (
        await session.scalars(select(UserModel).where(UserModel.is_superuser))
    ).one()
    await enable_owner_mfa(session, owner)

    with pytest.raises(PermissionDeniedError):
        await action(session, admin, owner)
    assert owner.is_active is True
    assert await get_mfa_enabled(session, owner.id)


async def test_delete_expired_tokens(session):
    user = await make_user(session)
    past = datetime.now(UTC) - timedelta(minutes=1)
    future = datetime.now(UTC) + timedelta(days=1)
    session.add_all(
        [
            RefreshTokenModel(
                jti="expired", user_id=user.id, expires_at=past, session_started_at=past
            ),
            # Відкликаний, але ще не прострочений: потрібен для виявлення повторного використання
            RefreshTokenModel(
                jti="revoked",
                user_id=user.id,
                expires_at=future,
                session_started_at=past,
                revoked_at=past,
            ),
            EmailTokenModel(
                token_hash="expired",
                purpose=EmailTokenPurpose.VERIFY_EMAIL,
                user_id=user.id,
                expires_at=past,
            ),
        ]
    )
    await session.commit()
    await create_verification_token(session, user)

    assert await delete_expired_tokens(session) == (1, 1)

    assert [t.jti for t in await get_refresh_tokens(session)] == ["revoked"]
    assert await count(session, EmailTokenModel) == 1


INVITED = "invited@example.com"


async def test_invite_creates_user_without_password(session, monkeypatch):
    # Нетипове значення, щоб захардкоджений строк не пройшов тест
    monkeypatch.setattr(settings, "INVITE_TOKEN_EXPIRE_DAYS", 3)
    owner = await make_owner(session)

    user, token = await invite_user_by_admin(
        session, owner, " Invited@Example.COM", "moderator"
    )

    assert user.email == INVITED
    assert user.hashed_password is None
    assert user.is_verified is False
    assert user.is_active is True
    assert user.group.name == "moderator"

    row = (await session.scalars(select(EmailTokenModel))).one()
    assert row.user_id == user.id
    assert row.purpose == EmailTokenPurpose.INVITE
    assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
    expected = datetime.now(UTC) + timedelta(days=3)
    assert expected - timedelta(minutes=1) < row.expires_at <= expected


async def test_invite_existing_email_rejected(session):
    owner = await make_owner(session)
    await make_user(session, email=INVITED)

    with pytest.raises(UserAlreadyExistsError):
        await invite_user_by_admin(session, owner, INVITED, "user")
    assert await count(session, EmailTokenModel) == 0


async def test_only_owner_invites_to_admin_group(session):
    admin = await make_group_admin(session)

    with pytest.raises(PermissionDeniedError):
        await invite_user_by_admin(session, admin, INVITED, "admin")
    assert (
        await session.scalar(select(UserModel).where(UserModel.email == INVITED))
        is None
    )


async def test_resend_invite_invalidates_old_link(session):
    owner = await make_owner(session)
    user, first = await invite_user_by_admin(session, owner, INVITED, "user")

    second = await resend_invite_by_admin(session, owner, user)

    with pytest.raises(InvalidEmailTokenError):
        await accept_invite(session, first, PASSWORD)
    await accept_invite(session, second, PASSWORD)
    assert user.is_verified is True


async def test_resend_accepted_invite_rejected(session):
    owner = await make_owner(session)
    user, token = await invite_user_by_admin(session, owner, INVITED, "user")
    await accept_invite(session, token, PASSWORD)

    with pytest.raises(InviteNotPendingError):
        await resend_invite_by_admin(session, owner, user)


async def test_admin_cannot_resend_invite_to_admin(session):
    admin = await make_group_admin(session)
    owner = (
        await session.scalars(select(UserModel).where(UserModel.is_superuser))
    ).one()
    invited_admin, _ = await invite_user_by_admin(session, owner, INVITED, "admin")

    with pytest.raises(PermissionDeniedError):
        await resend_invite_by_admin(session, admin, invited_admin)


async def test_send_invite_email(monkeypatch):
    # Нетипові значення, щоб захардкоджений текст не пройшов тест
    monkeypatch.setattr(settings, "FRONTEND_URL", "https://wood.example")
    monkeypatch.setattr(settings, "INVITE_TOKEN_EXPIRE_DAYS", 3)
    sender = FakeEmailSender()

    await send_invite_email(sender, EMAIL, "abc123")

    [email] = sender.sent
    assert email.to == EMAIL
    assert "https://wood.example/accept-invite?token=abc123" in email.body
    assert "3 days" in email.body


async def test_resend_invite_to_inactive_rejected(session):
    owner = await make_owner(session)
    user, _ = await invite_user_by_admin(session, owner, INVITED, "user")
    await deactivate_user_by_admin(session, owner, user)

    with pytest.raises(InactiveUserError):
        await resend_invite_by_admin(session, owner, user)
    assert await count(session, EmailTokenModel) == 1


# Журнал дій адміна


async def get_audit(session_factory) -> list[AuditLogModel]:
    """Записи з окремої сесії: видно лише закомічене, як і в справжньому запиті"""
    async with session_factory() as session:
        stmt = select(AuditLogModel).order_by(AuditLogModel.id)
        return list(await session.scalars(stmt))


@pytest.mark.parametrize(
    ("action", "name"),
    [
        (deactivate_user_by_admin, "user.deactivate"),
        (activate_user_by_admin, "user.activate"),
        (revoke_sessions_by_admin, "user.revoke_sessions"),
    ],
    ids=["deactivate", "activate", "revoke"],
)
async def test_admin_action_audited(session, session_factory, action, name):
    user = await make_user(session)
    owner = await make_owner(session)

    await action(session, owner, user)

    [entry] = await get_audit(session_factory)
    assert entry.action == name
    assert entry.actor_id == owner.id
    assert (entry.target_type, entry.target_id) == ("user", str(user.id))


async def test_reset_mfa_audited(session, session_factory):
    user = await make_user_with_mfa(session)
    owner = await make_owner(session)

    await reset_mfa_by_admin(session, owner, user)

    [entry] = await get_audit(session_factory)
    assert entry.action == "user.reset_mfa"


async def test_change_group_audited_with_old_and_new(session, session_factory):
    user = await make_user(session)
    owner = await make_owner(session)

    await change_group_by_admin(session, owner, user, "moderator")

    [entry] = await get_audit(session_factory)
    assert entry.action == "user.change_group"
    assert entry.data == {"old_group": "user", "new_group": "moderator"}


async def test_invite_audited(session, session_factory):
    owner = await make_owner(session)

    user, _ = await invite_user_by_admin(session, owner, INVITED, "user")

    [entry] = await get_audit(session_factory)
    assert (entry.action, entry.target_id) == ("user.invite", str(user.id))
    assert entry.data == {"group": "user"}


async def test_resend_invite_audited(session, session_factory):
    owner = await make_owner(session)
    user, _ = await invite_user_by_admin(session, owner, INVITED, "user")

    await resend_invite_by_admin(session, owner, user)

    entries = await get_audit(session_factory)
    assert entries[-1].action == "user.resend_invite"


async def test_denied_action_not_audited(session, session_factory):
    admin = await make_group_admin(session)
    owner = (
        await session.scalars(select(UserModel).where(UserModel.is_superuser))
    ).one()
    before = len(await get_audit(session_factory))

    with pytest.raises(PermissionDeniedError):
        await deactivate_user_by_admin(session, admin, owner)

    assert len(await get_audit(session_factory)) == before


async def test_failed_invite_not_audited(session, session_factory):
    owner = await make_owner(session)
    await make_user(session, email=INVITED)

    with pytest.raises(UserAlreadyExistsError):
        await invite_user_by_admin(session, owner, INVITED, "user")

    assert await get_audit(session_factory) == []


# Групи й права


async def get_group(session, name: str) -> UserGroupModel:
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == name)
    )
    assert group is not None
    return group


async def test_admin_cannot_grant_staff_group(session):
    """Не лише admin: будь-яка група з admin.access — це вхід в адмінку"""
    user = await make_user(session)
    admin = await make_group_admin(session)

    with pytest.raises(PermissionDeniedError):
        await change_group_by_admin(session, admin, user, "viewer")
    with pytest.raises(PermissionDeniedError):
        await invite_user_by_admin(session, admin, INVITED, "viewer")
    assert user.group.name == "user"


async def test_assignable_groups(session):
    """Власнику — усі групи, іншому адміну — лише групи без admin.access"""
    admin = await make_group_admin(session)
    owner = (
        await session.scalars(select(UserModel).where(UserModel.is_superuser))
    ).one()

    assert await get_assignable_groups(session, owner) == [
        "user",
        "moderator",
        "admin",
        "viewer",
        "no_admin",
    ]
    assert await get_assignable_groups(session, admin) == [
        "user",
        "moderator",
        "no_admin",
    ]


async def test_create_group_audited(session, session_factory):
    owner = await make_owner(session)

    group = await create_group_by_admin(
        session, owner, "secretary", [Permission.ADMIN_ACCESS, Permission.AUDIT_VIEW]
    )

    assert (await get_group(session, "secretary")).permissions == [
        "admin.access",
        "audit.view",
    ]
    [entry] = await get_audit(session_factory)
    assert entry.action == "group.create"
    assert entry.actor_id == owner.id
    assert (entry.target_type, entry.target_id) == ("group", str(group.id))


async def test_create_existing_group(session):
    with pytest.raises(GroupAlreadyExistsError):
        await create_group_by_admin(session, await make_owner(session), "moderator", [])


async def test_change_group_permissions_audited(session, session_factory):
    owner = await make_owner(session)
    group = await get_group(session, "moderator")

    await change_group_permissions_by_admin(
        session, owner, group, [Permission.USERS_VIEW]
    )

    assert (await get_group(session, "moderator")).permissions == ["users.view"]
    [entry] = await get_audit(session_factory)
    assert entry.action == "group.change_permissions"
    assert entry.data["old_permissions"] == []
    assert entry.data["new_permissions"] == ["users.view"]


@pytest.mark.parametrize(
    "action",
    [
        lambda session, admin, group: create_group_by_admin(
            session, admin, "secretary", []
        ),
        lambda session, admin, group: change_group_permissions_by_admin(
            session, admin, group, [Permission.USERS_VIEW]
        ),
        lambda session, admin, group: rename_group_by_admin(
            session, admin, group, "renamed"
        ),
        lambda session, admin, group: delete_group_by_admin(session, admin, group),
    ],
    ids=["create", "change_permissions", "rename", "delete"],
)
async def test_only_owner_manages_groups(session, action):
    """Навіть адмін з усіма правами: інакше він дав би собі чи іншим нові права"""
    admin = await make_group_admin(session)
    group = await get_group(session, "moderator")

    with pytest.raises(PermissionDeniedError):
        await action(session, admin, group)
    assert (await get_group(session, "moderator")).permissions == []


async def test_default_group_gets_no_permissions(session):
    """Інакше права отримав би кожен, хто зареєструвався"""
    group = await get_group(session, "user")

    with pytest.raises(DefaultGroupPermissionsError):
        await change_group_permissions_by_admin(
            session, await make_owner(session), group, [Permission.USERS_VIEW]
        )


async def test_rename_group_audited(session, session_factory):
    owner = await make_owner(session)
    group = await get_group(session, "moderator")

    await rename_group_by_admin(session, owner, group, "helper")

    assert (await get_group(session, "helper")).id == group.id
    [entry] = await get_audit(session_factory)
    assert entry.action == "group.rename"
    assert entry.data == {"name": "helper", "old_name": "moderator"}


async def test_rename_to_existing_name(session):
    group = await get_group(session, "moderator")

    with pytest.raises(GroupAlreadyExistsError):
        await rename_group_by_admin(session, await make_owner(session), group, "viewer")


@pytest.mark.parametrize("name", ["user", "admin"])
async def test_protected_group_not_renamed_or_deleted(session, name):
    """На user і admin спирається код"""
    owner = await make_owner(session)
    group = await get_group(session, name)

    with pytest.raises(ProtectedGroupError):
        await rename_group_by_admin(session, owner, group, "renamed")
    with pytest.raises(ProtectedGroupError):
        await delete_group_by_admin(session, owner, group)


async def test_delete_empty_group_audited(session, session_factory):
    owner = await make_owner(session)
    group = await get_group(session, "moderator")

    await delete_group_by_admin(session, owner, group)

    assert (
        await session.scalar(
            select(UserGroupModel).where(UserGroupModel.name == "moderator")
        )
        is None
    )
    [entry] = await get_audit(session_factory)
    assert entry.action == "group.delete"
    assert entry.target_id == str(group.id)


async def test_group_with_users_not_deleted(session):
    user = await make_user(session)
    owner = await make_owner(session)
    await change_group_by_admin(session, owner, user, "moderator")

    with pytest.raises(GroupNotEmptyError):
        await delete_group_by_admin(
            session, owner, await get_group(session, "moderator")
        )
