import asyncio
import hashlib
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import cast

from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from wood.audit.service import add_audit_entry
from wood.auth.exceptions import (
    DefaultGroupPermissionsError,
    EmailAlreadyVerifiedError,
    EmailNotVerifiedError,
    GroupAlreadyExistsError,
    GroupNotEmptyError,
    InactiveUserError,
    InvalidCredentialsError,
    InvalidEmailTokenError,
    InvalidMfaCodeError,
    InviteNotPendingError,
    MfaNotEnabledError,
    MfaRequiredError,
    MfaSetupRequiredError,
    PasswordNotSetError,
    PermissionDeniedError,
    ProtectedGroupError,
    RegistrationClosedError,
    UnknownGroupError,
    UserAlreadyExistsError,
)
from wood.auth.mfa import (
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    generate_secret,
    hash_recovery_code,
    normalize_code,
    provisioning_uri,
    verify_totp,
)
from wood.auth.models import (
    EmailTokenModel,
    EmailTokenPurpose,
    MfaModel,
    MfaRecoveryCodeModel,
    OAuthAccountModel,
    RefreshTokenModel,
)
from wood.auth.oauth.base import OAuthUserInfo
from wood.auth.passwords import (
    hash_password,
    verify_and_update_password,
    verify_dummy_password,
    verify_password,
)
from wood.auth.permissions import Permission, has_permission
from wood.auth.schemas import MfaChallenge, MfaSetupResponse, TokenPair, UserCreate
from wood.auth.tokens import (
    InvalidTokenError,
    TokenType,
    create_access_token,
    create_mfa_token,
    create_refresh_token,
    decode_token,
)
from wood.core.config import settings
from wood.core.email import EmailSender, render_email
from wood.core.rate_limit import check_rate_limit
from wood.users.models import ADMIN_GROUP, DEFAULT_GROUP, UserGroupModel, UserModel
from wood.users.schemas import normalize_email

logger = logging.getLogger(__name__)

# На ці групи спирається код, тож їх не перейменувати й не видалити
PROTECTED_GROUPS = (DEFAULT_GROUP, ADMIN_GROUP)


async def register_user(session: AsyncSession, data: UserCreate) -> UserModel:
    if not settings.REGISTRATION_OPEN:
        raise RegistrationClosedError

    user = await _create_user(session, data, DEFAULT_GROUP)
    logger.info("User registered", extra={"user_id": user.id})
    return user


async def create_superuser(session: AsyncSession, data: UserCreate) -> UserModel:
    """Власник системи. Викликається лише з CLI, через API суперкористувача не створити

    Email підтверджено одразу: його вводить той, хто має доступ до сервера
    """
    user = await _create_user(
        session, data, ADMIN_GROUP, is_superuser=True, is_verified=True
    )
    logger.info("Superuser created", extra={"user_id": user.id})
    return user


async def get_assignable_groups(session: AsyncSession, admin: UserModel) -> list[str]:
    """Групи, які адмін може дати. Групи персоналу — лише власник"""
    groups = await session.scalars(select(UserGroupModel).order_by(UserGroupModel.id))
    return [g.name for g in groups if admin.is_superuser or not _is_staff_group(g)]


async def change_password(
    session: AsyncSession,
    user: UserModel,
    current_password: str,
    new_password: str,
    *,
    logout_other_devices: bool = True,
) -> TokenPair:
    """Змінює пароль і за замовчуванням завершує всі сесії користувача

    Повертає нову пару токенів, щоб поточний пристрій лишився залогіненим
    """
    if user.hashed_password is None:
        # Перший пароль задається лише через лист (forgot-password).
        # Інакше вкрадений access-токен дав би поставити свій пароль: тимчасовий доступ став би постійним,
        # а власник, який входить через Google, цього навіть не помітив би
        raise PasswordNotSetError
    ok = await asyncio.to_thread(
        verify_password, current_password, user.hashed_password
    )
    if not ok:
        raise InvalidCredentialsError

    user.hashed_password = await asyncio.to_thread(hash_password, new_password)
    if logout_other_devices:
        await _revoke_all_refresh_tokens(session, user.id)
    # issue_tokens комітить і новий пароль, і відкликання, і новий токен разом
    tokens = await issue_tokens(session, user.id)
    logger.info(
        "Password changed",
        extra={"user_id": user.id, "logout_other_devices": logout_other_devices},
    )

    return tokens


async def authenticate(session: AsyncSession, email: str, password: str) -> UserModel:
    email = normalize_email(email)

    stmt = select(UserModel).where(UserModel.email == email)
    user = await session.scalar(stmt)

    if user is None or user.hashed_password is None:
        await asyncio.to_thread(verify_dummy_password, password)
        if user is None:
            _log_login_failed("password", "unknown_email")
        else:
            _log_login_failed("password", "no_password", user_id=user.id)
        raise InvalidCredentialsError

    ok, new_hash = await asyncio.to_thread(
        verify_and_update_password, password, user.hashed_password
    )
    if not ok:
        _log_login_failed("password", "wrong_password", user_id=user.id)
        raise InvalidCredentialsError

    if new_hash is not None:
        user.hashed_password = new_hash
        await session.commit()

    if not user.is_active:
        _log_login_failed("password", "inactive", user_id=user.id)
        raise InactiveUserError

    return user


async def login_or_challenge(
    session: AsyncSession, user: UserModel, method: str
) -> TokenPair | MfaChallenge:
    """Без MFA одразу видає токени. З MFA видає тимчасовий mfa-токен для /auth/mfa/verify"""
    if await get_mfa_enabled(session, user.id):
        return MfaChallenge(mfa_token=create_mfa_token(user.id))
    return await _complete_login(session, user, method)


async def verify_mfa_login(session: AsyncSession, user_id: int, code: str) -> TokenPair:
    """Другий крок входу: код із застосунку або одноразовий код відновлення"""
    user = await session.get(UserModel, user_id)
    if user is None:
        raise InvalidTokenError("Unknown user")
    if not user.is_active:
        raise InactiveUserError

    mfa = await _get_mfa(session, user_id)
    if mfa is None or mfa.secret_encrypted is None:
        raise InvalidTokenError("MFA is not enabled")

    await _verify_mfa_code(session, mfa, code)
    return await _complete_login(session, user, "mfa")


def has_admin_access(user: UserModel) -> bool:
    """Персонал: власник або група з правом входу в адмінку"""
    return has_permission(user, Permission.ADMIN_ACCESS)


async def login_admin(
    session: AsyncSession, email: str, password: str, code: str
) -> UserModel:
    """Вхід в адмінку одним кроком: пароль, права й код MFA

    Токенів не видає: сесію адмінки веде cookie самої адмінки
    """
    user = await authenticate(session, email, password)
    if not has_admin_access(user):
        _log_login_failed("admin", "not_admin", user_id=user.id)
        raise PermissionDeniedError

    mfa = await _get_mfa(session, user.id)
    if mfa is not None and mfa.secret_encrypted is not None:
        await check_mfa_rate_limit(user.id)
        await _verify_mfa_code(session, mfa, normalize_code(code))
    elif settings.STAFF_REQUIRE_MFA:
        _log_login_failed("admin", "mfa_not_enabled", user_id=user.id)
        raise MfaRequiredError

    user.last_login_at = datetime.now(UTC)
    await session.commit()
    _log_login_successful("admin", user_id=user.id)

    return user


async def get_admin_user(session: AsyncSession, user_id: int) -> UserModel | None:
    """Перевірка сесії адмінки на кожен запит: акаунт активний, права й MFA досі є"""
    user = await session.get(UserModel, user_id)
    if user is None or not user.is_active or not has_admin_access(user):
        return None
    if settings.STAFF_REQUIRE_MFA and not await get_mfa_enabled(session, user.id):
        return None
    return user


def can_manage_user(admin: UserModel, user: UserModel) -> bool:
    """Чи може адмін змінювати цього користувача в адмінці.

    Потрібне право users.edit. Власника системи — ні: ним керує лише CLI.
    Інший персонал — лише власник. Звідси ж випливає, що себе змінити не можна
    """
    if user.is_superuser or not has_permission(admin, Permission.USERS_EDIT):
        return False
    return admin.is_superuser or not has_admin_access(user)


async def deactivate_user_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel
) -> None:
    """Блокує акаунт і закриває його сесії"""
    _check_can_manage(admin, user)
    user.is_active = False
    await _revoke_all_refresh_tokens(session, user.id)
    _audit_user_action(session, admin, "user.deactivate", user)
    await session.commit()
    logger.warning(
        "User deactivated by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )


async def activate_user_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel
) -> None:
    _check_can_manage(admin, user)
    user.is_active = True
    _audit_user_action(session, admin, "user.activate", user)
    await session.commit()
    logger.warning(
        "User activated by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )


async def revoke_sessions_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel
) -> None:
    _check_can_manage(admin, user)
    await _revoke_all_refresh_tokens(session, user.id)
    _audit_user_action(session, admin, "user.revoke_sessions", user)
    await session.commit()
    logger.warning(
        "Sessions revoked by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )


async def change_group_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel, group: str
) -> None:
    """Групу персоналу (з admin.access) призначає лише власник системи"""
    _check_can_manage(admin, user)
    new_group = await _get_assignable_group(session, admin, group)

    old_group = user.group.name
    user.group = new_group
    _audit_user_action(
        session,
        admin,
        "user.change_group",
        user,
        old_group=old_group,
        new_group=group,
    )
    await session.commit()
    logger.warning(
        "Group changed by admin",
        extra={
            "user_id": user.id,
            "admin_id": admin.id,
            "old_group": old_group,
            "new_group": group,
        },
    )


async def create_group_by_admin(
    session: AsyncSession, admin: UserModel, name: str, permissions: list[Permission]
) -> UserGroupModel:
    """Нова група: персонал (секретар, менеджер) або звичайні користувачі"""
    _check_can_manage_groups(admin, name, permissions)
    group = UserGroupModel(name=name, permissions=[p.value for p in permissions])
    try:
        # Точка збереження: при помилці відкочується лише вона, а не вся сесія.
        # Інакше адмінка не змогла б показати форму з помилкою. Flush на виході
        # з блоку дає group.id для журналу
        async with session.begin_nested():
            session.add(group)
    except IntegrityError as e:
        raise GroupAlreadyExistsError(name) from e

    _audit_group_action(
        session, admin, "group.create", group, permissions=group.permissions
    )
    await session.commit()
    logger.warning(
        "Group created by admin", extra={"group_id": group.id, "admin_id": admin.id}
    )
    return group


async def change_group_permissions_by_admin(
    session: AsyncSession,
    admin: UserModel,
    group: UserGroupModel,
    permissions: list[Permission],
) -> None:
    """Нові права діють одразу: адмінка й API перевіряють їх у БД на кожен запит"""
    _check_can_manage_groups(admin, group.name, permissions)
    old_permissions = list(group.permissions)
    group.permissions = [p.value for p in permissions]
    _audit_group_action(
        session,
        admin,
        "group.change_permissions",
        group,
        old_permissions=old_permissions,
        new_permissions=group.permissions,
    )
    await session.commit()
    logger.warning(
        "Group permissions changed by admin",
        extra={"group_id": group.id, "admin_id": admin.id},
    )


async def rename_group_by_admin(
    session: AsyncSession, admin: UserModel, group: UserGroupModel, name: str
) -> None:
    """Люди прив'язані до групи через id, тож перейменування їх не зачіпає"""
    _check_owner(admin)
    if group.name in PROTECTED_GROUPS:
        raise ProtectedGroupError

    old_name = group.name
    try:
        # Точка збереження, як у create_group_by_admin: форма з помилкою має показатися
        async with session.begin_nested():
            group.name = name
    except IntegrityError as e:
        raise GroupAlreadyExistsError(name) from e

    _audit_group_action(session, admin, "group.rename", group, old_name=old_name)
    await session.commit()
    logger.warning(
        "Group renamed by admin", extra={"group_id": group.id, "admin_id": admin.id}
    )


async def delete_group_by_admin(
    session: AsyncSession, admin: UserModel, group: UserGroupModel
) -> None:
    """Лише порожню групу: людей спершу переводять в іншу"""
    _check_owner(admin)
    if group.name in PROTECTED_GROUPS:
        raise ProtectedGroupError
    has_users = await session.scalar(
        select(select(UserModel.id).where(UserModel.group_id == group.id).exists())
    )
    if has_users:
        raise GroupNotEmptyError

    # Запис лишиться й після видалення: target_id не має зовнішнього ключа
    _audit_group_action(session, admin, "group.delete", group)
    await session.delete(group)
    await session.commit()
    logger.warning(
        "Group deleted by admin", extra={"group_id": group.id, "admin_id": admin.id}
    )


async def get_linked_providers(session: AsyncSession, user_id: int) -> list[str]:
    stmt = select(OAuthAccountModel.provider).where(
        OAuthAccountModel.user_id == user_id
    )
    return list(await session.scalars(stmt))


async def check_mfa_rate_limit(user_id: int) -> None:
    """Перебір 6-значного коду: хвилинний ліміт зупиняє швидкий перебір, добовий — повільний
    (NIST SP 800-63B: не більше 100 невдалих спроб поспіль)
    """
    await check_rate_limit("5/minute", "mfa_code", str(user_id))
    await check_rate_limit("30/day", "mfa_code", str(user_id))


async def get_or_create_oauth_user(
    session: AsyncSession, info: OAuthUserInfo
) -> UserModel:
    # Спочатку пробуємо найти користувача за його OAuth-даними
    stmt = (
        select(UserModel)
        .join(OAuthAccountModel, OAuthAccountModel.user_id == UserModel.id)
        .where(
            OAuthAccountModel.provider == info.provider,
            OAuthAccountModel.provider_user_id == info.sub,
        )
    )
    user = await session.scalar(stmt)

    if user is not None:
        # Якщо користувач за його OAuth-даними вже існує, перевіряємо чи він активний
        if not user.is_active:
            _log_login_failed(info.provider, "inactive", user_id=user.id)
            raise InactiveUserError
    else:
        # Якщо користувача немає, то створюємо нового користувача
        if not info.email_verified:
            _log_login_failed(info.provider, "email_not_verified")
            raise EmailNotVerifiedError

        # Перевіряємо чи користувач з таким email вже існує у нас
        email = normalize_email(info.email)
        user = await session.scalar(select(UserModel).where(UserModel.email == email))

        if user is None:
            # Якщо не існує, то створюємо нового користувача
            if not settings.REGISTRATION_OPEN:
                _log_login_failed(info.provider, "registration_closed")
                raise RegistrationClosedError

            user_group = await _get_group(session, DEFAULT_GROUP)
            user = UserModel(
                email=email, hashed_password=None, is_verified=True, group=user_group
            )

        else:
            # якщо користувач з таким email вже існує, то перевіряємо чи він активний
            if not user.is_active:
                _log_login_failed(info.provider, "inactive", user_id=user.id)
                raise InactiveUserError
            if not user.is_verified:
                user.is_verified = True

                # Акаунт міг створити хтось інший — забираємо в нього всі способи входу
                user.hashed_password = None
                await _revoke_all_refresh_tokens(session, user.id)
                logger.warning(
                    "Unverified account taken over via OAuth",
                    extra={"user_id": user.id, "provider": info.provider},
                )

        session.add(
            OAuthAccountModel(
                provider=info.provider, provider_user_id=info.sub, user=user
            )
        )

    await session.commit()
    return user


async def issue_tokens(
    session: AsyncSession, user_id: int, session_started_at: datetime | None = None
) -> TokenPair:
    """Видає пару токенів і зберігає jti refresh-токена в БД.

    session_started_at=None означає новий вхід, тобто нову сесію
    """
    if session_started_at is None:
        session_started_at = datetime.now(UTC)
    refresh_token, claims = create_refresh_token(
        user_id, not_after=_session_deadline(session_started_at)
    )
    session.add(
        RefreshTokenModel(
            jti=claims.jti,
            user_id=user_id,
            expires_at=claims.expires_at,
            session_started_at=session_started_at,
        )
    )
    await session.commit()

    # Час входу береться з сесії: після refresh він лишається старим
    access_token = create_access_token(user_id, auth_time=session_started_at)
    return TokenPair(access_token=access_token, refresh_token=refresh_token)


async def rotate_refresh_token(session: AsyncSession, refresh_token: str) -> TokenPair:
    """Обмінює refresh-токен на нову пару токенів, а старий відкликає.

    Якщо прийшов уже відкликаний токен, відкликаємо всі refresh-токени користувача, і свім доведеться увійти знову.
    """
    claims = decode_token(refresh_token, TokenType.REFRESH)
    # FOR UPDATE: два одночасні запити з тим самим токеном виконуються по черзі
    # тож другий побачить, що токен уже відкликано
    stmt = (
        select(RefreshTokenModel)
        .where(RefreshTokenModel.jti == claims.jti)
        .with_for_update()
    )
    stored = await session.scalar(stmt)
    if stored is None or stored.user_id != claims.user_id:
        raise InvalidTokenError("Unknown refresh token")

    if stored.revoked_at is not None:
        await _revoke_all_refresh_tokens(session, stored.user_id)
        await session.commit()
        logger.warning(
            "Refresh token reuse detected, all sessions revoked",
            extra={"user_id": stored.user_id},
        )
        raise InvalidTokenError("Refresh token reuse detected")

    if datetime.now(UTC) >= _session_deadline(stored.session_started_at):
        raise InvalidTokenError("Session expired")

    user = await session.get_one(UserModel, stored.user_id)
    if not user.is_active:
        raise InactiveUserError

    stored.revoked_at = datetime.now(UTC)
    return await issue_tokens(session, stored.user_id, stored.session_started_at)


async def logout_session(session: AsyncSession, refresh_token: str) -> None:
    """Відкликає один refresh-токен, тобто завершує одну сесію.

    Невалідний, прострочений чи вже відкликаний токен мовчки ігноруємо.
    """
    try:
        claims = decode_token(refresh_token, TokenType.REFRESH)
    except InvalidTokenError:
        return

    await session.execute(
        update(RefreshTokenModel)
        .where(
            RefreshTokenModel.jti == claims.jti,
            RefreshTokenModel.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )
    await session.commit()


async def logout_all_sessions(session: AsyncSession, user_id: int) -> None:
    """Відкликає всі refresh-токени користувача, тобто завершує всі сесії"""
    await _revoke_all_refresh_tokens(session, user_id)
    await session.commit()
    logger.info(
        "All sessions revoked",
        extra={"user_id": user_id},
    )


async def delete_expired_tokens(session: AsyncSession) -> tuple[int, int]:
    """Видаляє прострочені refresh- і email-токени. Повертає, скільки кожних видалено.

    Прострочений токен нічого не відкриває: JWT з минулим exp відхиляється ще до пошуку
    в БД, а email-токен перевіряє expires_at. Тож рядок можна видалити, навіть якщо токен
    відкликали чи не використали, і виявлення повторного використання від цього не слабшає
    """
    now = datetime.now(UTC)
    refresh_ids = await session.scalars(
        delete(RefreshTokenModel)
        .where(RefreshTokenModel.expires_at < now)
        .returning(RefreshTokenModel.id)
    )
    refresh_count = len(refresh_ids.all())
    email_ids = await session.scalars(
        delete(EmailTokenModel)
        .where(EmailTokenModel.expires_at < now)
        .returning(EmailTokenModel.id)
    )
    email_count = len(email_ids.all())
    await session.commit()
    logger.info(
        "Expired tokens deleted",
        extra={"refresh_tokens": refresh_count, "email_tokens": email_count},
    )
    return refresh_count, email_count


async def create_verification_token(session: AsyncSession, user: UserModel) -> str:
    """Створює токен для верифікації електронної пошти. Повертає сам токен, у БД лише його хеш"""
    if user.is_verified:
        raise EmailAlreadyVerifiedError
    lifetime = timedelta(hours=settings.VERIFY_EMAIL_TOKEN_EXPIRE_HOURS)
    return await _create_email_token(
        session, user.id, EmailTokenPurpose.VERIFY_EMAIL, lifetime
    )


async def verify_email(session: AsyncSession, token: str) -> None:
    user_id = await _consume_email_token(session, token, EmailTokenPurpose.VERIFY_EMAIL)
    user = await session.get_one(UserModel, user_id)
    user.is_verified = True
    await session.commit()


async def send_verification_email(sender: EmailSender, to: str, token: str) -> None:
    body = render_email(
        "verify_email",
        link=f"{settings.FRONTEND_URL}/verify-email?token={token}",
        hours=settings.VERIFY_EMAIL_TOKEN_EXPIRE_HOURS,
    )
    await sender.send(to, "Confirm your email", body)


async def create_password_reset_token(session: AsyncSession, email: str) -> str | None:
    """Створює токен для скидання паролю.

    Повертає None, якщо активного користувача з таким email немає
    """
    user = await session.scalar(select(UserModel).where(UserModel.email == email))
    if user is None or not user.is_active:
        return None
    lifetime = timedelta(minutes=settings.RESET_PASSWORD_TOKEN_EXPIRE_MINUTES)
    return await _create_email_token(
        session, user.id, EmailTokenPurpose.RESET_PASSWORD, lifetime
    )


async def reset_password(session: AsyncSession, token: str, new_password: str) -> None:
    """Ставить новий пароль і завершує всі сесії"""
    user_id = await _consume_email_token(
        session, token, EmailTokenPurpose.RESET_PASSWORD
    )
    user = await session.get_one(UserModel, user_id)
    user.hashed_password = await asyncio.to_thread(hash_password, new_password)
    # Користувач заодно довів, що пошта належить йому
    user.is_verified = True
    await _revoke_all_refresh_tokens(session, user_id)
    # Інші попередні посилання більше не працюють
    await _invalidate_email_tokens(session, user_id, EmailTokenPurpose.RESET_PASSWORD)
    await session.commit()
    logger.info("Password reset", extra={"user_id": user_id})


async def send_password_reset_email(sender: EmailSender, to: str, token: str) -> None:
    body = render_email(
        "reset_password",
        link=f"{settings.FRONTEND_URL}/reset-password?token={token}",
        minutes=settings.RESET_PASSWORD_TOKEN_EXPIRE_MINUTES,
    )
    await sender.send(to, "Reset password", body)


def is_invite_pending(user: UserModel) -> bool:
    """Запрошений ще не прийняв запрошення: пароля немає, email не підтверджено.

    Прийняти можна паролем (accept-invite, reset) або входом через OAuth —
    кожен із них підтверджує email
    """
    return user.hashed_password is None and not user.is_verified


async def invite_user_by_admin(
    session: AsyncSession, admin: UserModel, email: str, group: str
) -> tuple[UserModel, str]:
    """Створює акаунт без пароля й токен запрошення. Повертає користувача і сам токен

    Не залежить від REGISTRATION_OPEN: запрошує адмін, а не відвідувач.
    Групу персоналу, як і в change_group_by_admin, дає лише власник системи
    """
    if not has_permission(admin, Permission.USERS_EDIT):
        raise PermissionDeniedError
    user_group = await _get_assignable_group(session, admin, group)
    user = UserModel(
        email=normalize_email(email), hashed_password=None, group=user_group
    )
    session.add(user)
    try:
        # flush, а не commit: потрібен user.id для токена, а комітить _create_email_token
        await session.flush()
    except IntegrityError as e:
        await session.rollback()
        raise UserAlreadyExistsError(email) from e

    _audit_user_action(session, admin, "user.invite", user, group=group)
    token = await _create_invite_token(session, user.id)
    logger.warning(
        "User invited by admin",
        extra={"user_id": user.id, "admin_id": admin.id, "group": group},
    )
    return user, token


async def resend_invite_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel
) -> str:
    """Новий токен запрошення. Старі посилання перестають діяти

    Деактивованому не надсилаємо: accept_invite його однаково не прийме
    """
    _check_can_manage(admin, user)
    if not is_invite_pending(user):
        raise InviteNotPendingError
    if not user.is_active:
        raise InactiveUserError

    await _invalidate_email_tokens(session, user.id, EmailTokenPurpose.INVITE)
    _audit_user_action(session, admin, "user.resend_invite", user)
    token = await _create_invite_token(session, user.id)
    logger.warning(
        "Invite resent by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )
    return token


async def accept_invite(session: AsyncSession, token: str, password: str) -> None:
    """Ставить пароль і підтверджує email: посилання прийшло на пошту

    Автоматичного входу немає, як і після reset
    """
    user_id = await _consume_email_token(session, token, EmailTokenPurpose.INVITE)
    user = await session.get_one(UserModel, user_id)
    # Прийняте іншим шляхом (OAuth, reset) чи скасоване деактивацією запрошення
    # не дає задати пароль за старим посиланням
    if not is_invite_pending(user) or not user.is_active:
        raise InvalidEmailTokenError

    user.hashed_password = await asyncio.to_thread(hash_password, password)
    user.is_verified = True
    await _invalidate_email_tokens(session, user_id, EmailTokenPurpose.INVITE)
    await session.commit()
    logger.info("Invite accepted", extra={"user_id": user_id})


async def send_invite_email(sender: EmailSender, to: str, token: str) -> None:
    body = render_email(
        "invite",
        app_name=settings.APP_NAME,
        link=f"{settings.FRONTEND_URL}/accept-invite?token={token}",
        days=settings.INVITE_TOKEN_EXPIRE_DAYS,
    )
    await sender.send(to, f"Invitation to {settings.APP_NAME}", body)


async def get_mfa_enabled(session: AsyncSession, user_id: int) -> bool:
    enabled_at = await session.scalar(
        select(MfaModel.enabled_at).where(MfaModel.user_id == user_id)
    )
    return enabled_at is not None


async def start_mfa_setup(session: AsyncSession, user: UserModel) -> MfaSetupResponse:
    """Створює новий секрет: перше налаштування або перенесення на інший пристрій.

    Новий секрет запрацює лише після confirm_mfa, до того робочий не змінюється:
    кинуте на півдорозі перенесення не ламає старий застосунок
    """
    if not user.is_verified:
        raise EmailNotVerifiedError
    mfa = await _get_mfa(session, user.id)
    if mfa is None:
        mfa = MfaModel(user_id=user.id)
        session.add(mfa)
    secret = generate_secret()
    mfa.pending_secret_encrypted = encrypt_secret(secret)
    await session.commit()
    return MfaSetupResponse(
        secret=secret, otpauth_uri=provisioning_uri(secret, user.email)
    )


async def confirm_mfa(
    session: AsyncSession, user: UserModel, code: str
) -> list[str] | None:
    """Робить новий секрет робочим, якщо код з нового застосунку правильний.

    Повертає коди відновлення при першому ввімкненні. При перенесенні на інший
    пристрій повертає None: старі коди відновлення не прив'язані до телефону й лишаються
    """
    mfa = await _get_mfa(session, user.id)
    if mfa is None or mfa.pending_secret_encrypted is None:
        raise MfaSetupRequiredError

    # last_used_step не передаємо: він стосується кодів старого секрету
    # Нам також важливо отримати step, щоб код не можна було використати двічі
    step = verify_totp(decrypt_secret(mfa.pending_secret_encrypted), code, None)
    if step is None:
        logger.warning("MFA code rejected", extra={"user_id": user.id})
        raise InvalidMfaCodeError

    mfa.secret_encrypted = mfa.pending_secret_encrypted
    mfa.pending_secret_encrypted = None
    mfa.last_used_step = step

    codes = None

    first_time = mfa.enabled_at is None
    if first_time:
        mfa.enabled_at = datetime.now(UTC)
        codes = await _replace_recovery_codes(session, user.id)
        await _revoke_all_refresh_tokens(session, user.id)
    await session.commit()

    if first_time:
        logger.info("MFA enabled", extra={"user_id": user.id})
    else:
        logger.warning("MFA device changed", extra={"user_id": user.id})
    return codes


async def disable_mfa(session: AsyncSession, user: UserModel) -> None:
    """Вимикає MFA"""
    await _remove_mfa(session, user.id)
    await session.commit()
    logger.warning("MFA disabled", extra={"user_id": user.id})


async def reset_mfa_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel
) -> None:
    """Скидає MFA користувачу, який втратив і телефон, і коди відновлення.

    Викликає адмін, коли переконався, що звертається власник акаунта
    """
    _check_can_manage(admin, user)
    await _remove_mfa(session, user.id)
    await _revoke_all_refresh_tokens(session, user.id)
    _audit_user_action(session, admin, "user.reset_mfa", user)
    await session.commit()
    logger.warning(
        "MFA reset by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )


async def send_mfa_reset_email(sender: EmailSender, to: str) -> None:
    body = render_email("mfa_reset")
    await sender.send(to, "Two-factor authentication reset by support", body)


async def count_unused_recovery_codes(session: AsyncSession, user_id: int) -> int:
    return (
        await session.scalars(
            select(func.count()).where(
                MfaRecoveryCodeModel.user_id == user_id,
                MfaRecoveryCodeModel.used_at.is_(None),
            )
        )
    ).one()


async def regenerate_recovery_codes(
    session: AsyncSession, user: UserModel
) -> list[str]:
    """Видає нові коди відновлення, старі перестають працювати"""
    mfa = await _get_mfa(session, user.id)
    if mfa is None or mfa.enabled_at is None:
        raise MfaNotEnabledError
    codes = await _replace_recovery_codes(session, user.id)
    await session.commit()
    logger.info("MFA recovery codes regenerated", extra={"user_id": user.id})
    return codes


async def send_mfa_enabled_email(sender: EmailSender, to: str) -> None:
    body = render_email("mfa_enabled")
    await sender.send(to, "Two-factor authentication enabled", body)


async def send_mfa_changed_email(sender: EmailSender, to: str) -> None:
    body = render_email("mfa_changed")
    await sender.send(to, "Two-factor authentication moved to a new device", body)


async def send_mfa_disabled_email(sender: EmailSender, to: str) -> None:
    body = render_email("mfa_disabled")
    await sender.send(to, "Two-factor authentication disabled", body)


def _log_login_successful(method: str, user_id: int) -> None:
    logger.info("Login succeeded", extra={"method": method, "user_id": user_id})


def _log_login_failed(method: str, reason: str, user_id: int | None = None) -> None:
    """method - "password" або назва OAuth-провайдера"""
    logger.warning(
        "Login failed", extra={"method": method, "reason": reason, "user_id": user_id}
    )


async def _create_user(
    session: AsyncSession,
    data: UserCreate,
    group: str,
    *,
    is_superuser: bool = False,
    is_verified: bool = False,
) -> UserModel:
    hashed = await asyncio.to_thread(hash_password, data.password)
    user_group = await _get_group(session, group)

    user = UserModel(
        email=data.email,
        hashed_password=hashed,
        group=user_group,
        is_superuser=is_superuser,
        is_verified=is_verified,
    )
    session.add(user)
    try:
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise UserAlreadyExistsError(data.email) from e

    return user


async def _revoke_all_refresh_tokens(session: AsyncSession, user_id: int) -> None:
    await session.execute(
        update(RefreshTokenModel)
        .where(
            RefreshTokenModel.user_id == user_id,
            RefreshTokenModel.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )


async def _get_mfa(session: AsyncSession, user_id: int) -> MfaModel | None:
    return await session.scalar(
        select(MfaModel).where(MfaModel.user_id == user_id).with_for_update()
    )


async def _replace_recovery_codes(session: AsyncSession, user_id: int) -> list[str]:
    """Видаляє старі коди відновлення й додає нові. Не комітить"""
    await session.execute(
        delete(MfaRecoveryCodeModel).where(MfaRecoveryCodeModel.user_id == user_id)
    )
    codes = generate_recovery_codes()
    session.add_all(
        MfaRecoveryCodeModel(user_id=user_id, code_hash=hash_recovery_code(c))
        for c in codes
    )
    return codes


def _session_deadline(session_started_at: datetime) -> datetime:
    """Момент, після якого сесію не можна продовжити"""
    return session_started_at + timedelta(days=settings.REFRESH_SESSION_MAX_DAYS)


def _hash_email_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


async def _create_email_token(
    session: AsyncSession,
    user_id: int,
    purpose: EmailTokenPurpose,
    lifetime: timedelta,
) -> str:
    token = secrets.token_urlsafe(32)
    session.add(
        EmailTokenModel(
            token_hash=_hash_email_token(token),
            purpose=purpose,
            user_id=user_id,
            expires_at=datetime.now(UTC) + lifetime,
        )
    )
    await session.commit()
    return token


async def _create_invite_token(session: AsyncSession, user_id: int) -> str:
    lifetime = timedelta(days=settings.INVITE_TOKEN_EXPIRE_DAYS)
    return await _create_email_token(
        session, user_id, EmailTokenPurpose.INVITE, lifetime
    )


async def _invalidate_email_tokens(
    session: AsyncSession, user_id: int, purpose: EmailTokenPurpose
) -> None:
    """Позначає невикористані токени користувача з цим purpose як використані. Не комітить"""
    await session.execute(
        update(EmailTokenModel)
        .where(
            EmailTokenModel.user_id == user_id,
            EmailTokenModel.purpose == purpose,
            EmailTokenModel.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
    )


async def _consume_email_token(
    session: AsyncSession, token: str, purpose: EmailTokenPurpose
) -> int:
    """Позначає токен як використаний і повертає user_id. Не комітить"""

    # FOR UPDATE: два одночасні кліки на посилання не використають токен двічі
    stmt = (
        select(EmailTokenModel)
        .where(
            EmailTokenModel.token_hash == _hash_email_token(token),
            EmailTokenModel.purpose == purpose,
        )
        .with_for_update()
    )
    stored = await session.scalar(stmt)
    now = datetime.now(UTC)
    if stored is None or stored.used_at is not None or stored.expires_at <= now:
        raise InvalidEmailTokenError
    stored.used_at = now
    return stored.user_id


async def _complete_login(
    session: AsyncSession, user: UserModel, method: str
) -> TokenPair:
    user.last_login_at = datetime.now(UTC)
    # issue_tokens робить commit
    tokens = await issue_tokens(session, user.id)
    _log_login_successful(method, user.id)
    return tokens


async def _remove_mfa(session: AsyncSession, user_id: int) -> None:
    """Видаляє секрет і коди відновлення. Без commit"""
    mfa = await _get_mfa(session, user_id)
    if mfa is None or mfa.enabled_at is None:
        raise MfaNotEnabledError
    await session.delete(mfa)
    await session.execute(
        delete(MfaRecoveryCodeModel).where(MfaRecoveryCodeModel.user_id == user_id)
    )


async def _verify_mfa_code(session: AsyncSession, mfa: MfaModel, code: str) -> None:
    """Код із застосунку або невикористаний код відновлення. Без commit

    Викликається лише для увімкненої MFA, тож секрет є
    """
    user_id = mfa.user_id
    secret = decrypt_secret(cast(str, mfa.secret_encrypted))
    step = verify_totp(secret, code, mfa.last_used_step)
    if step is not None:
        mfa.last_used_step = step
        return

    recovery = await session.scalar(
        select(MfaRecoveryCodeModel).where(
            MfaRecoveryCodeModel.user_id == user_id,
            MfaRecoveryCodeModel.code_hash == hash_recovery_code(code),
            MfaRecoveryCodeModel.used_at.is_(None),
        )
    )
    if recovery is None:
        _log_login_failed("mfa", "wrong_code", user_id=user_id)
        raise InvalidMfaCodeError
    recovery.used_at = datetime.now(UTC)
    logger.warning("MFA recovery code used", extra={"user_id": user_id})


def _audit_user_action(
    session: AsyncSession, admin: UserModel, action: str, user: UserModel, **data
) -> None:
    """Запис у журнал про дію адміна над користувачем. Не комітить"""
    add_audit_entry(
        session,
        action,
        actor_id=admin.id,
        target_type="user",
        target_id=user.id,
        data=data,
    )


def _check_can_manage(admin: UserModel, user: UserModel) -> None:
    if not can_manage_user(admin, user):
        raise PermissionDeniedError


async def _get_group(session: AsyncSession, name: str) -> UserGroupModel:
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == name)
    )
    if group is None:
        raise UnknownGroupError(name)
    return group


def _is_staff_group(group: UserGroupModel) -> bool:
    return Permission.ADMIN_ACCESS in group.permissions


async def _get_assignable_group(
    session: AsyncSession, admin: UserModel, name: str
) -> UserGroupModel:
    """Група, яку адмін може дати. Групу персоналу — лише власник: це вхід в адмінку"""
    group = await _get_group(session, name)
    if _is_staff_group(group) and not admin.is_superuser:
        raise PermissionDeniedError
    return group


def _check_owner(admin: UserModel) -> None:
    """Групами керує лише власник: права групи — це доступ до адмінки й API"""
    if not admin.is_superuser:
        raise PermissionDeniedError


def _check_can_manage_groups(
    admin: UserModel, name: str, permissions: list[Permission]
) -> None:
    _check_owner(admin)
    if name == DEFAULT_GROUP and permissions:
        raise DefaultGroupPermissionsError


def _audit_group_action(
    session: AsyncSession, admin: UserModel, action: str, group: UserGroupModel, **data
) -> None:
    add_audit_entry(
        session,
        action,
        actor_id=admin.id,
        target_type="group",
        target_id=group.id,
        data={"name": group.name, **data},
    )
