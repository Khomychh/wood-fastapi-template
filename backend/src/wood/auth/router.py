import logging
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, Response, status
from fastapi.security import OAuth2PasswordRequestForm

from wood.auth.dependencies import (
    CURRENT_USER_RESPONSES,
    CurrentUser,
    NativeClient,
    OAuthProviderDep,
    RecentlyAuthenticatedUser,
    delete_refresh_cookie,
    deliver_tokens,
)
from wood.auth.exceptions import (
    EmailAlreadyVerifiedError,
    EmailNotVerifiedError,
    InactiveUserError,
    InvalidCredentialsError,
    InvalidEmailTokenError,
    InvalidMfaCodeError,
    MfaNotEnabledError,
    MfaSetupRequiredError,
    RegistrationClosedError,
    UserAlreadyExistsError,
)
from wood.auth.oauth.base import OAuthError
from wood.auth.schemas import (
    AcceptInviteRequest,
    AccessToken,
    EmailTokenRequest,
    ForgotPasswordRequest,
    MfaChallenge,
    MfaCodeRequest,
    MfaConfirmResponse,
    MfaSetupResponse,
    MfaStatus,
    MfaVerifyRequest,
    OAuthLoginRequest,
    RecoveryCodesResponse,
    RefreshRequest,
    ResetPasswordRequest,
    TokenPair,
    UserCreate,
)
from wood.auth.service import (
    accept_invite,
    authenticate,
    check_mfa_rate_limit,
    confirm_mfa,
    count_unused_recovery_codes,
    create_password_reset_token,
    create_verification_token,
    disable_mfa,
    get_mfa_enabled,
    get_or_create_oauth_user,
    login_or_challenge,
    logout_all_sessions,
    logout_session,
    regenerate_recovery_codes,
    register_user,
    reset_password,
    rotate_refresh_token,
    send_mfa_changed_email,
    send_mfa_disabled_email,
    send_mfa_enabled_email,
    send_password_reset_email,
    send_verification_email,
    start_mfa_setup,
    verify_email,
    verify_mfa_login,
)
from wood.auth.tokens import InvalidTokenError, TokenType, decode_token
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
        status.HTTP_403_FORBIDDEN: {"description": "Registration is closed"},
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
    except RegistrationClosedError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="registration_closed",
            detail="Registration is closed",
        ) from e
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
    response_model=TokenPair | AccessToken | MfaChallenge,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid email or password"},
        status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
    },
)
async def login(
    session: SessionDep,
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    response: Response,
    native: NativeClient,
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

    result = await login_or_challenge(session, user, "password")
    if isinstance(result, MfaChallenge):
        return result
    return deliver_tokens(response, result, native)


# noinspection PyTypeChecker
@router.post(
    "/refresh",
    response_model=TokenPair | AccessToken,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid refresh token"},
        status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
    },
)
async def refresh(
    session: SessionDep,
    response: Response,
    data: RefreshRequest | None = None,
    # Без cookie — порожній рядок: він не розбереться як токен, тож теж 401
    refresh_token: Annotated[str, Cookie()] = "",
):
    # Токен у тілі — нативний застосунок, у cookie — браузер. Відповідь іде туди ж, звідки
    # прийшов токен: cookie ніколи не обмінюється на токен у тілі, інакше чужий скрипт
    # на сторінці отримав би refresh-токен
    native = data is not None
    try:
        tokens = await rotate_refresh_token(
            session, data.refresh_token if native else refresh_token
        )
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
    return deliver_tokens(response, tokens, native)


# noinspection PyTypeChecker
@router.post(
    "/oauth/{provider}",
    dependencies=[Depends(rate_limit("10/minute"))],
    response_model=TokenPair | AccessToken | MfaChallenge,
    responses={
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid authorization code"},
        status.HTTP_403_FORBIDDEN: {
            "description": "Email is not verified, user is inactive "
            "or registration is closed"
        },
        status.HTTP_404_NOT_FOUND: {"description": "Unknown OAuth provider"},
    },
)
async def oauth_login(
    session: SessionDep,
    oauth_provider: OAuthProviderDep,
    data: OAuthLoginRequest,
    response: Response,
    native: NativeClient,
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
    except RegistrationClosedError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="registration_closed",
            detail="Registration is closed",
        ) from e

    result = await login_or_challenge(session, user, oauth_provider.name)
    if isinstance(result, MfaChallenge):
        return result
    return deliver_tokens(response, result, native)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    session: SessionDep,
    response: Response,
    data: RefreshRequest | None = None,
    refresh_token: Annotated[str, Cookie()] = "",
) -> None:
    # Нативний застосунок надсилає токен у тілі, браузер — у cookie.
    # Невалідний чи порожній токен сервіс мовчки ігнорує
    await logout_session(
        session, data.refresh_token if data is not None else refresh_token
    )
    delete_refresh_cookie(response)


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


# noinspection PyTypeChecker
@router.post(
    "/accept-invite",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid or expired token"},
    },
)
async def accept_invitation(session: SessionDep, data: AcceptInviteRequest) -> None:
    try:
        await accept_invite(session, data.token, data.password)
    except InvalidEmailTokenError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_email_token",
            detail="Invalid or expired token",
        ) from e


@router.get("/mfa", response_model=MfaStatus, responses=CURRENT_USER_RESPONSES)
async def mfa_status(session: SessionDep, user: CurrentUser) -> MfaStatus:
    return MfaStatus(
        enabled=await get_mfa_enabled(session, user.id),
        recovery_codes_left=await count_unused_recovery_codes(session, user.id),
    )


@router.post(
    "/mfa/setup",
    response_model=MfaSetupResponse,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_403_FORBIDDEN: {
            "description": "User is inactive, email is not verified "
            "or user must sign in again"
        },
    },
)
async def setup_mfa(
    session: SessionDep,
    user: RecentlyAuthenticatedUser,
) -> MfaSetupResponse:
    """Перше налаштування або перенесення MFA на інший пристрій."""
    try:
        return await start_mfa_setup(session, user)
    except EmailNotVerifiedError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="email_not_verified",
            detail="Email is not verified",
        ) from e


@router.post(
    "/mfa/confirm",
    response_model=MfaConfirmResponse,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid code"},
        status.HTTP_409_CONFLICT: {"description": "MFA setup not started"},
    },
)
async def confirm_mfa_setup(
    session: SessionDep,
    user: CurrentUser,
    data: MfaCodeRequest,
    sender: EmailSenderDep,
    background_tasks: BackgroundTasks,
) -> MfaConfirmResponse:
    """Підтверджує новий секрет кодом з нового застосунку.

    Коди відновлення повертаються лише при першому ввімкненні
    """
    await check_mfa_rate_limit(user.id)
    try:
        codes = await confirm_mfa(session, user, data.code)
    except MfaSetupRequiredError as e:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="mfa_setup_required",
            detail="Start MFA setup first",
        ) from e
    except InvalidMfaCodeError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_mfa_code",
            detail="Invalid code",
        ) from e

    if codes is not None:
        background_tasks.add_task(send_mfa_enabled_email, sender, user.email)
    else:
        background_tasks.add_task(send_mfa_changed_email, sender, user.email)
    return MfaConfirmResponse(recovery_codes=codes)


# noinspection PyTypeChecker
@router.post(
    "/mfa/verify",
    response_model=TokenPair | AccessToken,
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "Invalid code"},
        status.HTTP_401_UNAUTHORIZED: {"description": "Invalid or expired MFA token"},
        status.HTTP_403_FORBIDDEN: {"description": "User is inactive"},
    },
)
async def verify_mfa(
    session: SessionDep,
    data: MfaVerifyRequest,
    response: Response,
    native: NativeClient,
) -> TokenPair | AccessToken:
    try:
        claims = decode_token(data.mfa_token, TokenType.MFA)
        await check_mfa_rate_limit(claims.user_id)
        tokens = await verify_mfa_login(session, claims.user_id, data.code)
    except InvalidTokenError as e:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_mfa_token",
            detail="Invalid or expired MFA token",
        ) from e
    except InactiveUserError as e:
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="user_inactive",
            detail="User is inactive",
        ) from e
    except InvalidMfaCodeError as e:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_mfa_code",
            detail="Invalid code",
        ) from e
    return deliver_tokens(response, tokens, native)


@router.post(
    "/mfa/disable",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_403_FORBIDDEN: {
            "description": "User is inactive or must sign in again"
        },
        status.HTTP_409_CONFLICT: {"description": "MFA is not enabled"},
    },
)
async def disable_mfa_endpoint(
    session: SessionDep,
    user: RecentlyAuthenticatedUser,
    sender: EmailSenderDep,
    background_tasks: BackgroundTasks,
) -> None:
    try:
        await disable_mfa(session, user)
    except MfaNotEnabledError as e:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="mfa_not_enabled",
            detail="MFA is not enabled",
        ) from e
    background_tasks.add_task(send_mfa_disabled_email, sender, user.email)


@router.post(
    "/mfa/recovery-codes",
    response_model=RecoveryCodesResponse,
    responses={
        **CURRENT_USER_RESPONSES,
        status.HTTP_403_FORBIDDEN: {
            "description": "User is inactive or must sign in again"
        },
        status.HTTP_409_CONFLICT: {"description": "MFA is not enabled"},
    },
)
async def new_recovery_codes(
    session: SessionDep, user: RecentlyAuthenticatedUser
) -> RecoveryCodesResponse:
    """Нові коди відновлення, старі перестають працювати. Потрібен нещодавній вхід"""
    try:
        codes = await regenerate_recovery_codes(session, user)
    except MfaNotEnabledError as e:
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="mfa_not_enabled",
            detail="MFA is not enabled",
        ) from e
    return RecoveryCodesResponse(recovery_codes=codes)
