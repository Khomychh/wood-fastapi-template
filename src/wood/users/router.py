from fastapi import APIRouter, Depends, status

from wood.auth.dependencies import CURRENT_USER_RESPONSES, CurrentUser
from wood.auth.exceptions import InvalidCredentialsError, PasswordNotSetError
from wood.auth.schemas import PasswordChangeRequest, TokenPair
from wood.auth.service import change_password
from wood.core.dependencies import SessionDep, rate_limit
from wood.core.errors import ApiError
from wood.users.schemas import UserRead

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserRead, responses=CURRENT_USER_RESPONSES)
async def read_me(user: CurrentUser):
    return user


# noinspection PyTypeChecker
@router.post(
    "/me/password",
    response_model=TokenPair,
    # Захист від перебору поточного пароля з украденим access-токеном
    dependencies=[Depends(rate_limit("5/minute"))],
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_400_BAD_REQUEST: {
            "description": "Current password is incorrect or password not set"
        },
    },
)
async def update_password(
    session: SessionDep, user: CurrentUser, data: PasswordChangeRequest
) -> TokenPair:
    try:
        return await change_password(
            session,
            user,
            data.current_password,
            data.new_password,
            logout_other_devices=data.logout_other_devices,
        )
    except InvalidCredentialsError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_current_password",
            detail="Current password is incorrect",
        ) from e
    except PasswordNotSetError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="password_not_set",
            detail="Password not set, use password reset to set one",
        ) from e
