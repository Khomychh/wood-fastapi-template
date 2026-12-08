from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from tests.helpers import make_user
from wood.auth.dependencies import (
    RECENT_LOGIN_MAX_AGE,
    require_groups,
    require_recent_login,
)
from wood.auth.models import MfaModel
from wood.auth.tokens import TokenClaims
from wood.core.config import settings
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


@pytest.fixture
def no_staff_mfa(monkeypatch):
    """Перевіряємо лише групи: MFA для персоналу вимкнена, БД не потрібна"""
    monkeypatch.setattr(settings, "STAFF_REQUIRE_MFA", False)


async def test_user_outside_groups_forbidden():
    with pytest.raises(ApiError) as exc:
        await require_groups(ADMIN)(user_in(USER), None)
    assert exc.value.status_code == 403
    assert exc.value.code == "permission_denied"


async def test_user_in_group_allowed(no_staff_mfa):
    user = user_in(ADMIN)
    assert await require_groups(ADMIN)(user, None) is user


async def test_any_of_listed_groups_allowed(no_staff_mfa):
    user = user_in(MODERATOR)
    assert await require_groups(ADMIN, MODERATOR)(user, None) is user


async def test_superuser_allowed_without_group(no_staff_mfa):
    user = user_in(USER, is_superuser=True)
    assert await require_groups(ADMIN)(user, None) is user


async def make_admin(session, *, mfa: bool) -> UserModel:
    user = await make_user(session)
    user.group = await session.scalar(
        select(UserGroupModel).where(UserGroupModel.name == ADMIN)
    )
    if mfa:
        session.add(
            MfaModel(
                user_id=user.id, secret_encrypted="x", enabled_at=datetime.now(UTC)
            )
        )
    await session.commit()
    return user


async def test_staff_without_mfa_forbidden(session):
    user = await make_admin(session, mfa=False)
    with pytest.raises(ApiError) as exc:
        await require_groups(ADMIN)(user, session)
    assert exc.value.status_code == 403
    assert exc.value.code == "mfa_required"


async def test_staff_with_mfa_allowed(session):
    user = await make_admin(session, mfa=True)
    assert await require_groups(ADMIN)(user, session) is user


async def test_superuser_without_mfa_forbidden(session):
    user = await make_user(session)
    user.is_superuser = True
    await session.commit()
    with pytest.raises(ApiError) as exc:
        await require_groups(ADMIN)(user, session)
    assert exc.value.code == "mfa_required"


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
