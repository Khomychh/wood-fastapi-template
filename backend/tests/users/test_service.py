import pytest
from sqlalchemy import select

from tests.helpers import make_admin, make_user
from wood.audit.models import AuditLogModel
from wood.core.storage import LocalFileStorage
from wood.users.exceptions import AvatarNotSetError, PermissionDeniedError
from wood.users.models import UserModel, UserProfileModel
from wood.users.service import get_avatar_key, remove_avatar_by_admin


@pytest.fixture
def storage(tmp_path) -> LocalFileStorage:
    return LocalFileStorage(tmp_path)


async def give_avatar(session, storage, user: UserModel) -> str:
    key = await storage.save("avatars", b"data", ".webp")
    session.add(UserProfileModel(user_id=user.id, avatar_key=key))
    await session.commit()
    return key


async def test_remove_avatar_by_admin(session, session_factory, storage):
    owner = await make_admin(session)
    user = await make_user(session, email="player@example.com")
    key = await give_avatar(session, storage, user)

    await remove_avatar_by_admin(session, owner, user, storage)

    assert await get_avatar_key(session, user.id) is None
    with pytest.raises(FileNotFoundError):
        await storage.read(key)
    async with session_factory() as other:
        [entry] = await other.scalars(select(AuditLogModel))
    assert entry.action == "user.remove_avatar"
    assert (entry.target_type, entry.target_id) == ("user", str(user.id))


async def test_remove_missing_avatar_by_admin(session, storage):
    owner = await make_admin(session)
    user = await make_user(session, email="player@example.com")

    with pytest.raises(AvatarNotSetError):
        await remove_avatar_by_admin(session, owner, user, storage)


async def test_admin_cannot_remove_owner_avatar(session, storage):
    owner = await make_user(session, email="owner@example.com")
    owner.is_superuser = True
    key = await give_avatar(session, storage, owner)
    admin = await make_admin(session, superuser=False, group="admin")

    with pytest.raises(PermissionDeniedError):
        await remove_avatar_by_admin(session, admin, owner, storage)
    assert await get_avatar_key(session, owner.id) == key
