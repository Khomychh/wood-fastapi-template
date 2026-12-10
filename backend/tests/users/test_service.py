import pytest
from sqlalchemy import select

from tests.helpers import (
    get_audit,
    make_admin,
    make_group_admin,
    make_owner,
    make_user,
)
from wood.audit.models import AuditLogModel
from wood.core.storage import LocalFileStorage
from wood.users.exceptions import (
    AvatarNotSetError,
    DefaultGroupPermissionsError,
    GroupAlreadyExistsError,
    GroupNotEmptyError,
    PermissionDeniedError,
    ProtectedGroupError,
    UnknownGroupError,
)
from wood.users.models import UserGroupModel, UserModel, UserProfileModel
from wood.users.permissions import Permission
from wood.users.service import (
    change_group_by_admin,
    change_group_permissions_by_admin,
    create_group_by_admin,
    delete_group_by_admin,
    get_assignable_groups,
    get_avatar_key,
    get_group,
    remove_avatar_by_admin,
    rename_group_by_admin,
)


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


# Групи


async def test_admin_changes_group(session):
    user = await make_user(session)
    admin = await make_group_admin(session)

    await change_group_by_admin(session, admin, user, "moderator")

    assert user.group.name == "moderator"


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


async def test_change_group_audited_with_old_and_new(session, session_factory):
    user = await make_user(session)
    owner = await make_owner(session)

    await change_group_by_admin(session, owner, user, "moderator")

    [entry] = await get_audit(session_factory)
    assert entry.action == "user.change_group"
    assert entry.data == {"old_group": "user", "new_group": "moderator"}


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
