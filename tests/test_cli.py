from tests.helpers import EMAIL, count
from wood.cli import create_superuser_command
from wood.users.models import UserModel


async def test_rejects_weak_password(session, session_factory, monkeypatch):
    monkeypatch.setattr("wood.cli.getpass.getpass", lambda prompt: "short")

    assert await create_superuser_command(EMAIL, session_factory) == 1
    assert await count(session, UserModel) == 0
