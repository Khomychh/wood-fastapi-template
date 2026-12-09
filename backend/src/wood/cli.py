import argparse
import asyncio
import getpass
import sys

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from wood.auth.exceptions import UserAlreadyExistsError
from wood.auth.schemas import UserCreate
from wood.auth.service import create_superuser
from wood.core.db import SessionLocal, engine
from wood.core.logging import setup_logging


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wood")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create_superuser", help="create a superuser")
    create.add_argument("--email", required=True)
    args = parser.parse_args(argv)

    setup_logging()
    return asyncio.run(_run(create_superuser_command(args.email, SessionLocal)))


async def create_superuser_command(
    email: str, session_factory: async_sessionmaker[AsyncSession]
) -> int:
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        print("Passwords do not match", file=sys.stderr)
        return 1
    try:
        data = UserCreate(email=email, password=password)
    except ValidationError as e:
        for error in e.errors():
            print(f"{error['loc'][0]}: {error['msg']}", file=sys.stderr)
        return 1

    async with session_factory() as session:
        try:
            user = await create_superuser(session, data)
        except UserAlreadyExistsError:
            print("User with this email already exists", file=sys.stderr)
            return 1
    print(f"Superuser created, id={user.id}")
    return 0


async def _run(command) -> int:
    try:
        return await command
    finally:
        # Інакше з'єднання закриваються вже після закриття event loop і сиплять помилками
        await engine.dispose()
