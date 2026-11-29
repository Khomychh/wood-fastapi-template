import pytest

from wood.auth.dependencies import require_groups
from wood.core.errors import ApiError
from wood.users.models import UserGroupEnum, UserGroupModel, UserModel

ADMIN = UserGroupEnum.ADMIN
MODERATOR = UserGroupEnum.MODERATOR
USER = UserGroupEnum.USER


def user_in(group: UserGroupEnum, *, is_superuser: bool = False) -> UserModel:
    """Користувач у пам'яті, без db"""
    return UserModel(
        group=UserGroupModel(name=group),
        is_superuser=is_superuser,
    )


async def test_user_outside_groups_forbidden():
    with pytest.raises(ApiError) as exc:
        await require_groups(ADMIN)(user_in(USER))
    assert exc.value.status_code == 403
    assert exc.value.code == "permission_denied"


async def test_user_in_group_allowed():
    user = user_in(ADMIN)
    assert await require_groups(ADMIN)(user) is user


async def test_any_of_listed_groups_allowed():
    user = user_in(MODERATOR)
    assert await require_groups(ADMIN, MODERATOR)(user) is user


async def test_superuser_allowed_without_group():
    user = user_in(USER, is_superuser=True)
    assert await require_groups(ADMIN)(user) is user
