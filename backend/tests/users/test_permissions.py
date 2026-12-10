import pytest

from wood.users.models import UserGroupModel, UserModel
from wood.users.permissions import Permission, can_manage_user, has_permission


@pytest.mark.parametrize(
    ("permissions", "superuser", "allowed"),
    [
        ([], False, False),
        (["audit.view"], False, False),
        (["users.view"], False, True),
        ([], True, True),
    ],
    ids=["no-permissions", "other-permission", "has-permission", "owner"],
)
def test_has_permission(permissions, superuser, allowed):
    user = UserModel(
        is_superuser=superuser,
        group=UserGroupModel(name="user", permissions=permissions),
    )
    assert has_permission(user, Permission.USERS_VIEW) is allowed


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
