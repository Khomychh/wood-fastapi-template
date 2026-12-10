from fastapi import APIRouter, Depends, Response, UploadFile, status

from wood.auth.dependencies import (
    CURRENT_USER_RESPONSES,
    CurrentUser,
    NativeClient,
    deliver_tokens,
)
from wood.auth.exceptions import InvalidCredentialsError, PasswordNotSetError
from wood.auth.schemas import AccessToken, PasswordChangeRequest, TokenPair
from wood.auth.service import change_password
from wood.core.config import settings
from wood.core.dependencies import FileStorageDep, SessionDep, rate_limit
from wood.core.errors import ApiError
from wood.core.images import InvalidImageError
from wood.core.storage import public_url
from wood.users.schemas import AvatarRead, UserMe
from wood.users.service import delete_avatar, get_avatar_key, set_avatar

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserMe, responses=CURRENT_USER_RESPONSES)
async def read_me(user: CurrentUser, session: SessionDep) -> UserMe:
    avatar_key = await get_avatar_key(session, user.id)
    me = UserMe.model_validate(user)
    me.avatar_url = public_url(avatar_key) if avatar_key else None
    return me


@router.put(
    "/me/avatar",
    response_model=AvatarRead,
    dependencies=[Depends(rate_limit("10/minute"))],
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_422_UNPROCESSABLE_CONTENT: {
            "description": "Not an allowed image or too large"
        },
    },
)
async def upload_avatar(
    user: CurrentUser, session: SessionDep, storage: FileStorageDep, file: UploadFile
) -> AvatarRead:
    data = await file.read(settings.IMAGE_MAX_BYTES + 1)
    try:
        key = await set_avatar(session, storage, user, data)
    except InvalidImageError as e:
        raise ApiError(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="invalid_image",
            detail="File is not an allowed image or is too large",
        ) from e
    return AvatarRead(avatar_url=public_url(key))


@router.delete(
    "/me/avatar",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=CURRENT_USER_RESPONSES,
)
async def remove_avatar(
    user: CurrentUser, session: SessionDep, storage: FileStorageDep
) -> None:
    await delete_avatar(session, storage, user)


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
