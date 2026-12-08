import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient

from wood.core.dependencies import rate_limit
from wood.core.rate_limit import RateLimitExceededError, rate_limit_exceeded_handler

# Окремий застосунок: перевіряємо сам механізм, а не ліміти реальних endpoint'ів
app = FastAPI()
# noinspection PyTypeChecker
app.add_exception_handler(RateLimitExceededError, rate_limit_exceeded_handler)


@app.get("/a", dependencies=[Depends(rate_limit("1/minute"))])
async def route_a() -> None:
    pass


@app.get("/b/{item}", dependencies=[Depends(rate_limit("1/minute"))])
async def route_b(item: str) -> None:
    pass


@pytest.fixture
async def app_client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def test_rate_limit_counts_per_endpoint(app_client):
    assert (await app_client.get("/b/1")).status_code == 200

    # Інший шлях того самого endpoint'а — той самий лічильник,
    # інакше ліміт обходиться зміною шляху
    assert (await app_client.get("/b/2")).status_code == 429

    # Інший endpoint з тим самим лімітом — свій лічильник
    assert (await app_client.get("/a")).status_code == 200
