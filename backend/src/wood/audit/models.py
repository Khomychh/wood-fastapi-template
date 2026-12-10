from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, ForeignKey, Index, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from wood.core.db import Base
from wood.users.models import UserModel


class AuditLogModel(Base):
    """Хто, що й над чим зробив"""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_target", "target_type", "target_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # None — дію зробила не людина (команда на сервері) або акаунт згодом видалили
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    # "<що>.<дія>": user.deactivate. Рядок, а не ENUM: проєкти додають свої дії без міграцій
    action: Mapped[str] = mapped_column(String(100))
    # Над чим дія. Без зовнішнього ключа: це може бути будь-яка сутність будь-якого домену
    target_type: Mapped[str | None] = mapped_column(String(50))
    target_id: Mapped[str | None] = mapped_column(String(50))
    # Подробиці: стара й нова група тощо
    data: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, server_default="{}"
    )

    actor: Mapped[UserModel | None] = relationship(lazy="joined")

    def __repr__(self) -> str:
        return f"<AuditLogModel(id={self.id}, action={self.action})>"
