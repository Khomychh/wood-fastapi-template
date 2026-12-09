from httpx import ASGITransport, AsyncClient

from wood.main import app


async def test_responses_are_not_cached():
    # Свій клієнт, бо fixture client потребує БД, а цей тест — ні
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/health")
    assert r.headers["Cache-Control"] == "no-store"


def test_operation_ids_are_readable_and_unique():
    operation_ids = [
        operation["operationId"]
        for path in app.openapi()["paths"].values()
        for operation in path.values()
    ]
    assert "auth-login" in operation_ids
    assert len(operation_ids) == len(set(operation_ids))
