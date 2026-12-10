from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from wood.audit.models import AuditLogModel


def add_audit_entry(
    session: AsyncSession,
    action: str,
    *,
    actor_id: int | None,
    target_type: str | None = None,
    target_id: int | str | None = None,
    data: dict[str, Any] | None = None,
) -> None:
    """Додає запис у сесію, але не комітить.

    Комітить сервіс, який робить саму зміну: запис і зміна потрапляють у БД
    разом або не потрапляють зовсім
    """
    session.add(
        AuditLogModel(
            action=action,
            actor_id=actor_id,
            target_type=target_type,
            target_id=None if target_id is None else str(target_id),
            data=data or {},
        )
    )
