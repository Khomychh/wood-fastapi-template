import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from wood.audit.service import add_audit_entry
from wood.core.images import process_image
from wood.core.storage import FileStorage
from wood.users.exceptions import (
    AvatarNotSetError,
    DefaultGroupPermissionsError,
    GroupAlreadyExistsError,
    GroupNotEmptyError,
    PermissionDeniedError,
    ProtectedGroupError,
    UnknownGroupError,
)
from wood.users.models import (
    ADMIN_GROUP,
    DEFAULT_GROUP,
    UserGroupModel,
    UserModel,
    UserProfileModel,
)
from wood.users.permissions import Permission, can_manage_user

logger = logging.getLogger(__name__)

AVATARS_FOLDER = "avatars"
AVATAR_SIZE = 512

# На ці групи спирається код, тож їх не перейменувати й не видалити
PROTECTED_GROUPS = (DEFAULT_GROUP, ADMIN_GROUP)


async def get_avatar_key(session: AsyncSession, user_id: int) -> str | None:
    return await session.scalar(
        select(UserProfileModel.avatar_key).where(UserProfileModel.user_id == user_id)
    )


async def set_avatar(
    session: AsyncSession, storage: FileStorage, user: UserModel, data: bytes
) -> str:
    image = await process_image(data, AVATAR_SIZE)
    new_key = await storage.save(AVATARS_FOLDER, image, ".webp")

    profile = await _get_profile(session, user.id)
    if profile is None:
        profile = UserProfileModel(user_id=user.id)
        session.add(profile)
    old_key = profile.avatar_key
    profile.avatar_key = new_key

    try:
        await session.commit()
    except Exception:
        await storage.delete(new_key)
        raise

    if old_key:
        await storage.delete(old_key)
    return new_key


async def delete_avatar(
    session: AsyncSession, storage: FileStorage, user: UserModel
) -> None:
    old_key = await clear_avatar(session, user.id)
    if old_key is None:
        return
    await session.commit()
    await storage.delete(old_key)


async def remove_avatar_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel, storage: FileStorage
) -> None:
    check_can_manage(admin, user)
    old_key = await clear_avatar(session, user.id)
    if old_key is None:
        raise AvatarNotSetError
    audit_user_action(session, admin, "user.remove_avatar", user)
    await session.commit()
    await storage.delete(old_key)
    logger.warning(
        "Avatar removed by admin", extra={"user_id": user.id, "admin_id": admin.id}
    )


async def clear_avatar(session: AsyncSession, user_id: int) -> str | None:
    """Без commit і без видалення файлу. Повертає старий ключ"""
    profile = await _get_profile(session, user_id)
    if profile is None or profile.avatar_key is None:
        return None
    old_key = profile.avatar_key
    profile.avatar_key = None
    return old_key


async def get_assignable_groups(session: AsyncSession, admin: UserModel) -> list[str]:
    """Групи, які адмін може дати. Групи персоналу — лише власник"""
    groups = await session.scalars(select(UserGroupModel).order_by(UserGroupModel.id))
    return [g.name for g in groups if admin.is_superuser or not _is_staff_group(g)]


async def change_group_by_admin(
    session: AsyncSession, admin: UserModel, user: UserModel, group: str
) -> None:
    """Групу персоналу (з admin.access) призначає лише власник системи"""
    check_can_manage(admin, user)
    new_group = await get_assignable_group(session, admin, group)

    old_group = user.group.name
    user.group = new_group
    audit_user_action(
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


def check_can_manage(admin: UserModel, user: UserModel) -> None:
    if not can_manage_user(admin, user):
        raise PermissionDeniedError


def audit_user_action(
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


async def get_group(session: AsyncSession, name: str) -> UserGroupModel:
    group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == name)
    )
    if group is None:
        raise UnknownGroupError(name)
    return group


async def get_assignable_group(
    session: AsyncSession, admin: UserModel, name: str
) -> UserGroupModel:
    """Група, яку адмін може дати. Групу персоналу — лише власник: це вхід в адмінку"""
    group = await get_group(session, name)
    if _is_staff_group(group) and not admin.is_superuser:
        raise PermissionDeniedError
    return group


def _is_staff_group(group: UserGroupModel) -> bool:
    return Permission.ADMIN_ACCESS in group.permissions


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


async def _get_profile(session: AsyncSession, user_id: int) -> UserProfileModel | None:
    return await session.scalar(
        select(UserProfileModel).where(UserProfileModel.user_id == user_id)
    )
