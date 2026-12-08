from httpx import ASGITransport, AsyncClient

from wood.main import app


async def test_responses_are_not_cached():
    # Свій клієнт, бо fixture client потребує БД, а цей тест — ні
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
    assert r.headers["Cache-Control"] == "no-store"
