from datetime import UTC, datetime, timedelta

import pytest

from wood.auth.dependencies import (
    RECENT_LOGIN_MAX_AGE,
    require_groups,
    require_recent_login,
)
from wood.auth.tokens import TokenClaims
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


def logged_in(ago: timedelta | None) -> TokenClaims:
    """Claims access-токена, вхід був ago тому (None — час входу невідомий)"""
    now = datetime.now(UTC)
    return TokenClaims(
        user_id=1,
        jti="x",
        expires_at=now + timedelta(minutes=5),
        auth_time=None if ago is None else now - ago,
    )


async def test_recent_login_allowed():
    user = UserModel()
    claims = logged_in(RECENT_LOGIN_MAX_AGE - timedelta(minutes=1))
    assert await require_recent_login(user, claims) is user


@pytest.mark.parametrize(
    "ago",
    [RECENT_LOGIN_MAX_AGE + timedelta(minutes=1), None],
    ids=["old", "unknown"],
)
async def test_old_or_unknown_login_requires_reauthentication(ago):
    with pytest.raises(ApiError) as exc:
        await require_recent_login(UserModel(), logged_in(ago))
    assert exc.value.status_code == 403
    assert exc.value.code == "reauthentication_required"
