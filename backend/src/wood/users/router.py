from fastapi import APIRouter, Depends, Response, status

from wood.auth.dependencies import (
    CURRENT_USER_RESPONSES,
    CurrentUser,
    NativeClient,
    deliver_tokens,
)
from wood.auth.exceptions import InvalidCredentialsError, PasswordNotSetError
from wood.auth.schemas import AccessToken, PasswordChangeRequest, TokenPair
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
    response_model=TokenPair | AccessToken,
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
    session: SessionDep,
    user: CurrentUser,
    data: PasswordChangeRequest,
    response: Response,
    native: NativeClient,
) -> TokenPair | AccessToken:
    try:
        tokens = await change_password(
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
    # Поточний refresh-токен щойно відкликано разом з іншими, тож браузеру треба нова cookie
    return deliver_tokens(response, tokens, native)
