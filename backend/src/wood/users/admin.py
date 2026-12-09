from collections.abc import Iterable
from html import escape
from typing import Any

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request
from starlette_admin import BooleanField, StringField
from starlette_admin.actions import ActionSelection, action, row_action
from starlette_admin.contrib.sqla import ModelView
from starlette_admin.exceptions import ActionFailed

from wood.auth.exceptions import (
    InactiveUserError,
    InviteNotPendingError,
    MfaNotEnabledError,
    PermissionDeniedError,
    UserAlreadyExistsError,
)
from wood.auth.schemas import InviteRequest
from wood.auth.service import (
    activate_user_by_admin,
    can_manage_user,
    change_group_by_admin,
    deactivate_user_by_admin,
    get_linked_providers,
    get_mfa_enabled,
    invite_user_by_admin,
    is_invite_pending,
    resend_invite_by_admin,
    reset_mfa_by_admin,
    revoke_sessions_by_admin,
    send_invite_email,
    send_mfa_reset_email,
)
from wood.core.email import EmailSender
from wood.users.models import UserGroupEnum, UserModel


class GroupField(StringField):
    async def parse_obj(self, request: Request, obj: UserModel) -> Any:
        return obj.group.name


class MfaField(BooleanField):
    async def parse_obj(self, request: Request, obj: UserModel) -> Any:
        return await get_mfa_enabled(request.state.session, obj.id)


class OAuthField(StringField):
    async def parse_obj(self, request: Request, obj: UserModel) -> Any:
        providers = await get_linked_providers(request.state.session, obj.id)
        return ", ".join(providers) or "-"


def _group_select(selected: str, groups: Iterable[UserGroupEnum]) -> str:
    options = "".join(
        f'<option value="{g}"{" selected" if g == selected else ""}>{escape(g)}</option>'
        for g in groups
    )
    return f'<select class="form-select" name="group">{options}</select>'


def _assignable_groups(request: Request) -> list[UserGroupEnum]:
    """Групи, які поточний адмін може дати. Групу admin дає лише власник:
    іншим адмінам цей варіант однаково не спрацює, тож його не показуємо"""
    return [
        g
        for g in UserGroupEnum
        if g != UserGroupEnum.ADMIN or request.state.staff_user.is_superuser
    ]


def group_form(request: Request, obj: UserModel) -> str:
    return f"<form>{_group_select(obj.group.name, _assignable_groups(request))}</form>"


def invite_form(request: Request) -> str:
    return (
        "<form>"
        '<input type="email" class="form-control mb-2" name="email" placeholder="Email" required>'
        f"{_group_select(UserGroupEnum.USER, _assignable_groups(request))}"
        "</form>"
    )


class UserView(ModelView):
    """Користувачі: лише перегляд і дії через сервіси auth.

    Ні форми створення (користувачі приходять через реєстрацію, OAuth, CLI чи запрошення),
    ні видалення (замість нього деактивація), ні форми редагування: кожна зміна йде
    через сервіс, який перевіряє права й пише лог
    """

    fields = (
        "id",
        "email",
        GroupField("group", read_only=True),
        "is_active",
        "is_verified",
        "is_superuser",
        MfaField("mfa", label="MFA", read_only=True, exclude_from_list=True),
        OAuthField("oauth", label="OAuth", read_only=True, exclude_from_list=True),
        "last_login_at",
        "created_at",
    )
    searchable_fields = ("email",)
    sortable_fields = ("id", "email", "last_login_at", "created_at")
    fields_default_sort = (("id", True),)
    exporters = ()
    importers = ()

    def __init__(self, email_sender: EmailSender) -> None:
        super().__init__(
            UserModel, icon="fa fa-users", display_name="Users", key="users"
        )
        self.email_sender = email_sender

    def can_create(self, request: Request) -> bool:
        return False

    def can_edit(self, request: Request) -> bool:
        return False

    def can_delete(self, request: Request) -> bool:
        return False

    def can_export(self, request: Request) -> bool:
        return False

    def can_import(self, request: Request) -> bool:
        return False

    async def repr(self, obj: UserModel, request: Request) -> str:
        return obj.email

    async def is_row_action_allowed_for_obj(
        self, request: Request, name: str, obj: UserModel
    ) -> bool:
        # Ховаємо кнопки, які все одно не спрацюють; саму перевірку робить сервіс
        if name == "view":
            return True
        if not can_manage_user(request.state.staff_user, obj):
            return False
        if name == "deactivate":
            return obj.is_active
        if name == "activate":
            return not obj.is_active
        if name == "resend_invite":
            return obj.is_active and is_invite_pending(obj)
        return True

    async def _run(
        self, request: Request, pk: Any, service, *args
    ) -> tuple[UserModel, Any]:
        """Знаходить користувача й викликає сервіс. Повертає користувача й результат сервісу"""
        session: AsyncSession = request.state.session
        user = await self.find_by_pk(request, pk)
        if user is None:
            raise ActionFailed("User not found")
        try:
            result = await service(session, request.state.staff_user, user, *args)
        except PermissionDeniedError as e:
            raise ActionFailed("Not enough permissions") from e
        return user, result

    @action(
        name="invite",
        text="Invite user",
        confirmation="The person gets an email with a link to set their own password",
        submit_btn_text="Send invitation",
        form=invite_form,
        icon_class="fa fa-envelope",
        # Кнопка над списком: дія не над вибраними рядками, а створює нового користувача
        allow_empty_selection=True,
        dedicated_button=True,
    )
    async def invite_action(self, request: Request, selection: ActionSelection) -> None:
        form = await request.form()
        try:
            data = InviteRequest.model_validate(
                {"email": form.get("email"), "group": form.get("group")}
            )
        except ValidationError as e:
            raise ActionFailed("Enter a valid email and group") from e
        try:
            user, token = await invite_user_by_admin(
                request.state.session, request.state.staff_user, data.email, data.group
            )
        except PermissionDeniedError as e:
            raise ActionFailed("Not enough permissions") from e
        except UserAlreadyExistsError as e:
            raise ActionFailed("User with this email already exists") from e
        await send_invite_email(self.email_sender, user.email, token)

    @row_action(
        name="deactivate",
        text="Deactivate",
        confirmation="Block this account and end all its sessions?",
        icon_class="fa fa-ban",
    )
    async def deactivate_row_action(self, request: Request, pk: Any) -> None:
        await self._run(request, pk, deactivate_user_by_admin)

    @row_action(name="activate", text="Activate", icon_class="fa fa-check")
    async def activate_row_action(self, request: Request, pk: Any) -> None:
        await self._run(request, pk, activate_user_by_admin)

    @row_action(
        name="revoke_sessions",
        text="End all sessions",
        confirmation="Log this user out on all devices?",
        icon_class="fa fa-right-from-bracket",
    )
    async def revoke_sessions_row_action(self, request: Request, pk: Any) -> None:
        await self._run(request, pk, revoke_sessions_by_admin)

    @row_action(
        name="change_group",
        text="Change group",
        confirmation="Choose a group",
        form=group_form,
        icon_class="fa fa-user-tag",
    )
    async def change_group_row_action(self, request: Request, pk: Any) -> None:
        value = (await request.form()).get("group")
        try:
            group = UserGroupEnum(value)
        except ValueError as e:
            raise ActionFailed("Unknown group") from e
        await self._run(request, pk, change_group_by_admin, group)

    @row_action(
        name="reset_mfa",
        text="Reset MFA",
        confirmation="Only after you have confirmed this is the account owner. Reset MFA and end all sessions?",
        icon_class="fa fa-key",
    )
    async def reset_mfa_row_action(self, request: Request, pk: Any) -> None:
        try:
            user, _ = await self._run(request, pk, reset_mfa_by_admin)
        except MfaNotEnabledError as e:
            raise ActionFailed("MFA is not enabled") from e
        await send_mfa_reset_email(self.email_sender, user.email)

    @row_action(
        name="resend_invite",
        text="Resend invitation",
        confirmation="Send a new invitation link? Old links stop working",
        icon_class="fa fa-envelope",
    )
    async def resend_invite_row_action(self, request: Request, pk: Any) -> None:
        try:
            user, token = await self._run(request, pk, resend_invite_by_admin)
        except InviteNotPendingError as e:
            raise ActionFailed("Invitation already accepted") from e
        except InactiveUserError as e:
            raise ActionFailed("User is inactive") from e
        await send_invite_email(self.email_sender, user.email, token)
