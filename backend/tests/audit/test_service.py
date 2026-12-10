from sqlalchemy import select

from tests.helpers import count, make_user
from wood.audit.models import AuditLogModel
from wood.audit.service import add_audit_entry


async def test_entry_saved_with_commit(session):
    actor = await make_user(session)

    add_audit_entry(
        session,
        "book.delete",
        actor_id=actor.id,
        target_type="book",
        target_id=7,
        data={"title": "x"},
    )
    await session.commit()

    entry = (await session.scalars(select(AuditLogModel))).one()
    assert entry.actor_id == actor.id
    assert entry.action == "book.delete"
    assert (entry.target_type, entry.target_id) == ("book", "7")
    assert entry.data == {"title": "x"}
    assert entry.created_at is not None


async def test_entry_rolled_back_with_change(session):
    add_audit_entry(session, "book.delete", actor_id=None)

    await session.rollback()

    assert await count(session, AuditLogModel) == 0
