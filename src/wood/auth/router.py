import logging
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, status
from fastapi.security import OAuth2PasswordRequestForm

from wood.auth.dependencies import CURRENT_USER_RESPONSES, CurrentUser, OAuthProviderDep
from wood.auth.exceptions import (
    EmailAlreadyVerifiedError,
    EmailNotVerifiedError,
    InactiveUserError,
    InvalidCredentialsError,
    InvalidEmailTokenError,
    UserAlreadyExistsError,
)
from wood.auth.oauth.base import OAuthError
from wood.auth.schemas import (
    EmailTokenRequest,
    ForgotPasswordRequest,
    OAuthLoginRequest,
    RefreshRequest,
    ResetPasswordRequest,
    TokenPair,
    UserCreate,
)
from wood.auth.service import (
    authenticate,
    create_password_reset_token,
    create_verification_token,
    get_or_create_oauth_user,
    issue_tokens,
    logout_all_sessions,
    logout_session,
    register_user,
    reset_password,
    rotate_refresh_token,
    send_password_reset_email,
    send_verification_email,
    verify_email,
)
from wood.auth.tokens import InvalidTokenError
from wood.core.dependencies import EmailSenderDep, SessionDep, rate_limit
from wood.core.errors import ApiError
from wood.core.rate_limit import check_rate_limit
from wood.users.schemas import UserRead, normalize_email

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])


# noinspection PyTypeChecker
@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("10/hour"))],
    response_model=UserRead,
    responses={
        status.HTTP_409_CONFLICT: {
            "description": "User with this email already exists"
        },
    },
)
async def register(
    session: SessionDep,
    data: UserCreate,
    sender: EmailSenderDep,
    background_tasks: BackgroundTasks,
):
    try:
        user = await register_user(session, data)
    except UserAlreadyExistsError as e:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="user_already_exists",
            detail="User with this email already exists",
        ) from e

    token = await create_verification_token(session, user)
    background_tasks.add_task(send_verification_email, sender, user.email, token)
    return user


# noinspection PyTypeChecker
@router.post(
    "/login",
    dependencies=[Depends(rate_limit("10/minute"))],
    response_model=TokenPair,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid email or password"},
        status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
    },
)
async def login(
    session: SessionDep, form: Annotated[OAuth2PasswordRequestForm, Depends()]
):
    # Перебір пароля одного акаунта з багатьох IP
    await check_rate_limit("5/minute", "login", normalize_email(form.username))

    try:
        user = await authenticate(session, form.username, form.password)
    except InvalidCredentialsError as e:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_credentials",
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e
    except InactiveUserError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        ) from e

    return await issue_tokens(session, user.id)


# noinspection PyTypeChecker
@router.post(
    "/refresh",
    response_model=TokenPair,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid refresh token"},
        status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
    },
)
async def refresh(session: SessionDep, data: RefreshRequest):
    try:
        return await rotate_refresh_token(session, data.refresh_token)
    except InvalidTokenError as e:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_refresh_token",
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e
    except InactiveUserError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        ) from e


# noinspection PyTypeChecker
@router.post(
    "/oauth/{provider}",
    dependencies=[Depends(rate_limit("10/minute"))],
    response_model=TokenPair,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid authorization code"},
        status.HTTP_403_FORBIDDEN: {
            "description": "Email is not verified or user is inactive"
        },
        status.HTTP_404_NOT_FOUND: {"description": "Unknown OAuth provider"},
    },
)
async def oauth_login(
    session: SessionDep,
    oauth_provider: OAuthProviderDep,
    data: OAuthLoginRequest,
):
    try:
        info = await oauth_provider.exchange_code(
            code=data.code,
            code_verifier=data.code_verifier,
            redirect_uri=data.redirect_uri,
        )
        user = await get_or_create_oauth_user(session, info)
    except OAuthError as e:
        logger.warning(
            "Login failed",
            extra={
                "method": oauth_provider.name,
                "reason": "oauth_error",
                "error": str(e),
            },
        )
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_authorization_code",
            detail="Invalid authorization code",
        ) from e
    except EmailNotVerifiedError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="email_not_verified",
            detail="Email is not verified",
        ) from e
    except InactiveUserError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        ) from e

    return await issue_tokens(session, user.id)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(session: SessionDep, data: RefreshRequest) -> None:
    await logout_session(session, data.refresh_token)


@router.post(
    "/logout-all",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=CURRENT_USER_RESPONSES,
)
async def logout_all(session: SessionDep, user: CurrentUser) -> None:
    await logout_all_sessions(session, user.id)


# noinspection PyTypeChecker
@router.post(
    "/verify-email",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired token"},
    },
)
async def confirm_email(session: SessionDep, data: EmailTokenRequest) -> None:
    try:
        await verify_email(session, data.token)
    except InvalidEmailTokenError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_email_token",
            detail="Invalid or expired token",
        ) from e


# noinspection PyTypeChecker
@router.post(
    "/verify-email/resend",
    dependencies=[Depends(rate_limit("5/hour"))],
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_409_CONFLICT: {"description": "Email is already verified"},
    },
)
async def resend_verification_email(
    session: SessionDep,
    user: CurrentUser,
    sender: EmailSenderDep,
    background_tasks: BackgroundTasks,
) -> None:
    try:
        token = await create_verification_token(session, user)
    except EmailAlreadyVerifiedError as e:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="email_already_verified",
            detail="Email is already verified",
        ) from e
    background_tasks.add_task(send_verification_email, sender, user.email, token)


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(rate_limit("10/hour"))],
)
async def forgot_password(
    session: SessionDep,
    data: ForgotPasswordRequest,
    sender: EmailSenderDep,
    background_tasks: BackgroundTasks,
) -> None:
    # Листи на одну адресу з багатьох IP
    await check_rate_limit("3/hour", "forgot_password", data.email)

    # Завжди 202, щоб відповідь не видавала чий акаунт
    token = await create_password_reset_token(session, data.email)
    if token is not None:
        background_tasks.add_task(send_password_reset_email, sender, data.email, token)


# noinspection PyTypeChecker
@router.post(
    "/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired token"},
    },
)
async def confirm_password_reset(
    session: SessionDep,
    data: ResetPasswordRequest,
) -> None:
    try:
        await reset_password(session, data.token, data.new_password)
    except InvalidEmailTokenError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_email_token",
            detail="Invalid or expired token",
        ) from e
