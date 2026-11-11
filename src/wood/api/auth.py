from typing import Any

from fastapi import APIRouter, HTTPException, status

from wood.api.deps import SessionDep
from wood.schemas.users import UserCreate, UserRead
from wood.services.exceptions import UserAlreadyExistsError
from wood.services.users import register_user

router = APIRouter(prefix="/auth", tags=["auth"])

REGISTER_RESPONSES: dict[int | str, dict[str, Any]] = {
    409: {"description": "User with this email already exists"},
}


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    response_model=UserRead,
    responses=REGISTER_RESPONSES,
)
async def register(session: SessionDep, data: UserCreate):
    try:
        user = await register_user(session, data)
    except UserAlreadyExistsError as e:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User with this email already exists",
        ) from e

    return user
