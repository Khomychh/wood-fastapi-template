from typing import Any

from starlette.requests import Request
from starlette_admin import StringField
from starlette_admin.contrib.sqla import ModelView

from wood.audit.models import AuditLogModel
from wood.users.permissions import Permission, has_permission


class ActorField(StringField):
    async def parse_obj(self, request: Request, obj: AuditLogModel) -> Any:
        return obj.actor.email if obj.actor is not None else "-"


class AuditLogView(ModelView):
    """Журнал дій: лише перегляд. Записи додають сервіси, адмінка їх не змінює"""

    fields = (
        "id",
        "created_at",
        ActorField("actor", read_only=True),
        "action",
        "target_type",
        "target_id",
        "data",
    )
    searchable_fields = ("action", "target_id")
    sortable_fields = ("id", "created_at", "action")
    fields_default_sort = (("id", True),)
    exporters = ()
    importers = ()

    def __init__(self) -> None:
        super().__init__(
            AuditLogModel,
            icon="fa fa-clock-rotate-left",
            display_name="Audit log",
            key="audit",
        )

    def is_accessible(self, request: Request) -> bool:
        return has_permission(request.state.staff_user, Permission.AUDIT_VIEW)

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
