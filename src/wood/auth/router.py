from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from wood.auth.dependencies import OAuthProviderDep
from wood.auth.exceptions import (
    EmailNotVerifiedError,
    InactiveUserError,
    InvalidCredentialsError,
    UserAlreadyExistsError,
)
from wood.auth.oauth.base import OAuthError
from wood.auth.schemas import OAuthLoginRequest, RefreshRequest, TokenPair, UserCreate
from wood.auth.service import (
    authenticate,
    get_or_create_oauth_user,
    issue_tokens,
    register_user,
)
from wood.auth.tokens import (
    InvalidTokenError,
    TokenType,
    decode_token,
)
from wood.core.dependencies import SessionDep
from wood.users.models import UserModel
from wood.users.schemas import UserRead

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

    return await issue_tokens(session, user.id)


REFRESH_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_401_UNAUTHORIZED: {"description": "Invalid refresh token"},
    status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
}


@router.post("/refresh", response_model=TokenPair, responses=REFRESH_RESPONSES)
async def refresh(session: SessionDep, data: RefreshRequest):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid refresh token",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        claims = decode_token(data.refresh_token, TokenType.REFRESH)
    except InvalidTokenError as e:
        raise credentials_exception from e

    user = await session.get(UserModel, claims.user_id)
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is inactive",
        )

    return await issue_tokens(session, user.id)


OAUTH_RESPONSES: dict[int | str, dict[str, Any]] = {
    status.HTTP_401_UNAUTHORIZED: {"description": "Invalid OAuth token"},
    status.HTTP_403_FORBIDDEN: {
        "description": "Email is not verified or user is inactive"
    },
    status.HTTP_404_NOT_FOUND: {"description": "Unknown OAuth provider"},
}


@router.post("/oauth/{provider}", response_model=TokenPair, responses=OAUTH_RESPONSES)
async def oauth_login(
    session: SessionDep,
    oauth_provider: OAuthProviderDep,
    data: OAuthLoginRequest,
):
    try:
        info = await oauth_provider.get_user_info(data.token)
        user = await get_or_create_oauth_user(session, info)
    except OAuthError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid OAuth token",
        ) from e
    except EmailNotVerifiedError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email is not verified",
        ) from e
    except InactiveUserError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is inactive",
        ) from e

    return await issue_tokens(session, user.id)
