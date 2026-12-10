from collections.abc import AsyncIterator
from http.cookiejar import CookieJar, DefaultCookiePolicy

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import insert, make_url, text, update
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from tests.helpers import (
    EMAIL,
    GROUPS,
    PASSWORD,
    FakeEmailSender,
    bearer,
    login,
    totp_code,
)
from wood.admin.app import create_admin
from wood.core.config import settings
from wood.core.db import Base, get_session
from wood.core.email import get_email_sender
from wood.core.rate_limit import storage as rate_limit_storage
from wood.main import app
from wood.models import UserGroupModel
from wood.users.models import UserModel

_main_url = make_url(settings.DATABASE_URL)
TEST_DATABASE_URL = _main_url.set(database=f"{_main_url.database}_test")
assert TEST_DATABASE_URL.database.endswith("_test")


def pytest_configure(config):
    config.addinivalue_line("markers", "db: тест використовує базу даних")


def pytest_collection_modifyitems(items):
    """Тести, яким потрібна БД, автоматично отримують маркер db.

    Швидкі тести без БД: uv run pytest -m "not db"
    """
    for item in items:
        # fixturenames містить і непрямі залежності: client, registered тощо
        if "session_factory" in item.fixturenames:
            item.add_marker(pytest.mark.db)


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def engine() -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield engine

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest_asyncio.fixture
async def session_factory(engine) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    # Групи кожен тест отримує свіжі: тести створюють групи й міняють їм права
    async with engine.begin() as conn:
        await conn.execute(insert(UserGroupModel), GROUPS)
    yield async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        tables = ", ".join(t.name for t in Base.metadata.tables.values())
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))


@pytest_asyncio.fixture
async def session(session_factory) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        yield session


@pytest_asyncio.fixture
async def client(session_factory, email_sender) -> AsyncIterator[AsyncClient]:
    async def override_get_session() -> AsyncIterator[AsyncSession]:
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_session] = override_get_session
    # Жоден тест API не надсилає справжніх листів
    app.dependency_overrides[get_email_sender] = lambda: email_sender
    transport = ASGITransport(app=app)
    # /api — як у фронтенду: тести пишуть "/auth/login", а запит іде на /api/auth/login.
    # https — бо cookie з refresh-токеном має прапорець Secure
    # Клієнт не запам'ятовує cookie: кожен тест передає refresh-токен явно
    no_cookies = CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))
    async with AsyncClient(
        transport=transport, base_url="https://test/api", cookies=no_cookies
    ) as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
async def admin_client(session_factory, email_sender) -> AsyncIterator[AsyncClient]:
    """Окремий застосунок лише з адмінкою, з тестовою БД і фейковою поштою"""
    admin_app = FastAPI()
    create_admin(session_factory, email_sender).mount_to(admin_app)
    # https: cookie сесії адмінки має прапорець Secure
    transport = ASGITransport(app=admin_app)
    async with AsyncClient(transport=transport, base_url="https://test") as client:
        yield client


@pytest.fixture
async def registered(client):
    r = await client.post("/auth/register", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 201
    return r.json()


@pytest.fixture
async def auth_headers(client, registered) -> dict[str, str]:
    return bearer((await login(client))["access_token"])


@pytest.fixture
async def verified_headers(session, registered, auth_headers) -> dict[str, str]:
    """Як auth_headers, але email підтверджено: без цього MFA не налаштувати"""
    await session.execute(
        update(UserModel)
        .where(UserModel.id == registered["id"])
        .values(is_verified=True)
    )
    await session.commit()
    return auth_headers


@pytest.fixture
async def enabled_mfa(client, verified_headers) -> dict:
    """Увімкнена MFA. Повертає секрет, коди відновлення й код, яким її підтвердили"""
    r = await client.post("/auth/mfa/setup", headers=verified_headers)
    secret = r.json()["secret"]
    code = totp_code(secret)
    r = await client.post(
        "/auth/mfa/confirm", json={"code": code}, headers=verified_headers
    )
    assert r.status_code == 200
    return {
        "secret": secret,
        "recovery_codes": r.json()["recovery_codes"],
        "used_code": code,
    }


@pytest.fixture
def email_sender() -> FakeEmailSender:
    return FakeEmailSender()


@pytest_asyncio.fixture(autouse=True)
async def reset_rate_limits() -> None:
    """Усі запити в тестах ідуть з однієї IP, тож кожен тест починає з нуля"""
    await rate_limit_storage.reset()
