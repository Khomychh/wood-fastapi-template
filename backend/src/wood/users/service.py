import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from wood.audit.service import add_audit_entry
from wood.core.images import process_image
from wood.core.storage import FileStorage
from wood.users.exceptions import AvatarNotSetError, PermissionDeniedError
from wood.users.models import UserModel, UserProfileModel
from wood.users.permissions import can_manage_user

logger = logging.getLogger(__name__)

AVATARS_FOLDER = "avatars"
AVATAR_SIZE = 512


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
    if not can_manage_user(admin, user):
        raise PermissionDeniedError
    old_key = await clear_avatar(session, user.id)
    if old_key is None:
        raise AvatarNotSetError
    add_audit_entry(
        session,
        "user.remove_avatar",
        actor_id=admin.id,
        target_type="user",
        target_id=user.id,
    )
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


async def _get_profile(session: AsyncSession, user_id: int) -> UserProfileModel | None:
    return await session.scalar(
        select(UserProfileModel).where(UserProfileModel.user_id == user_id)
    )
