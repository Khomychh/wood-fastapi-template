from fastapi import APIRouter, HTTPException, status

from wood.api.deps import CURRENT_USER_RESPONSES, CurrentUser, SessionDep
from wood.schemas.users import PasswordChangeRequest, UserRead
from wood.services.exceptions import InvalidCredentialsError
from wood.services.users import change_password

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserRead, responses=CURRENT_USER_RESPONSES)
async def read_me(user: CurrentUser):
    return user


# noinspection PyTypeChecker
@router.post(
    "/me/password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_400_BAD_REQUEST: {"description": "Current password is incorrect"},
    },
)
async def update_password(
    session: SessionDep, user: CurrentUser, data: PasswordChangeRequest
) -> None:
    try:
        await change_password(session, user, data.current_password, data.new_password)
    except InvalidCredentialsError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        ) from e
