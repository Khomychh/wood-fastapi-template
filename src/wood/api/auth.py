from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from wood.api.deps import SessionDep
from wood.schemas.auth import TokenPair
from wood.schemas.users import UserCreate, UserRead
from wood.security.tokens import issue_tokens
from wood.services.auth import authenticate
from wood.services.exceptions import (
    InactiveUserError,
    InvalidCredentialsError,
    UserAlreadyExistsError,
)
from wood.services.users import register_user

router = APIRouter(prefix="/auth", tags=["auth"])

REGISTER_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_409_CONFLICT: {"description": "User with this email already exists"},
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


LOGIN_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_401_UNAUTHORIZED: {"description": "Invalid email or password"},
    status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
}


@router.post("/login", response_model=TokenPair, responses=LOGIN_RESPONSES)
async def login(
    session: SessionDep, form: Annotated[OAuth2PasswordRequestForm, Depends()]
):
    try:
        user = await authenticate(session, form.username, form.password)
    except InvalidCredentialsError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e
    except InactiveUserError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is inactive",
        ) from e

    return issue_tokens(user.id)
