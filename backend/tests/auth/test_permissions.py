import pytest

from wood.auth.permissions import Permission, has_permission
from wood.users.models import UserGroupModel, UserModel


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
