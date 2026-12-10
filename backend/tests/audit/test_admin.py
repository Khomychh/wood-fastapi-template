import pytest

from tests.helpers import admin_login, enable_mfa, make_admin, make_user, totp_code
from wood.audit.service import add_audit_entry


@pytest.fixture
async def logged_in(session, admin_client):
    admin = await make_admin(session)
    await admin_login(admin_client, totp_code(await enable_mfa(session, admin)))
    return admin


async def test_list_shows_entries(session, admin_client, logged_in):
    # Інший автор, а не той, хто увійшов: його email і так є в шапці адмінки
    actor = await make_user(session, email="actor@example.com")
    add_audit_entry(session, "book.delete", actor_id=actor.id)
    await session.commit()

    r = await admin_client.get("/admin/audit/list")

    assert r.status_code == 200
    assert "book.delete" in r.text
    assert "actor@example.com" in r.text


@pytest.mark.parametrize("path", ["/admin/audit/create", "/admin/audit/edit?pk=1"])
async def test_read_only(admin_client, logged_in, path):
    r = await admin_client.get(path)
    assert r.status_code == 403


async def test_no_delete(session, admin_client, logged_in):
    add_audit_entry(session, "book.delete", actor_id=logged_in.id)
    await session.commit()

    r = await admin_client.post(
        "/admin/_api/audit/row-action",
        params={"name": "delete", "pk": 1},
        headers={"X-CSRFToken": admin_client.cookies["starlette_admin_csrftoken"]},
    )

    assert r.status_code == 400
