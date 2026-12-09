import pytest
from fastapi import FastAPI, HTTPException, status
from fastapi.exceptions import RequestValidationError
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from wood.core.errors import (
    ApiError,
    http_exception_handler,
    validation_exception_handler,
)

# Окремий застосунок: перевіряємо формат помилок, а не реальні endpoint'и
app = FastAPI()
# noinspection PyTypeChecker
app.add_exception_handler(StarletteHTTPException, http_exception_handler)
# noinspection PyTypeChecker
app.add_exception_handler(RequestValidationError, validation_exception_handler)


@app.get("/api-error")
async def raise_api_error() -> None:
    raise ApiError(
        status.HTTP_401_UNAUTHORIZED,
        code="invalid_token",
        detail="Invalid token",
        headers={"WWW-Authenticate": "Bearer"},
    )


@app.get("/teapot")
async def raise_plain_http_exception() -> None:
    # Звичайна HTTPException без коду і зі статусом, якого немає в словнику
    raise HTTPException(status.HTTP_418_IM_A_TEAPOT)


class Body(BaseModel):
    password: str = Field(min_length=8)


@app.post("/validate")
async def validate(body: Body) -> None:
    pass


@pytest.fixture
async def app_client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def test_api_error_has_code(app_client):
    r = await app_client.get("/api-error")
    assert r.status_code == 401
    assert r.json() == {"detail": "Invalid token", "code": "invalid_token"}
    assert r.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize(
    ("method", "url", "status_code", "code"),
    [
        pytest.param("GET", "/missing", 404, "not_found", id="not-found"),
        pytest.param("POST", "/api-error", 405, "method_not_allowed", id="method"),
        pytest.param("GET", "/teapot", 418, "http_error", id="fallback"),
    ],
)
async def test_framework_error_gets_default_code(
    app_client, method, url, status_code, code
):
    r = await app_client.request(method, url)
    assert r.status_code == status_code
    assert r.json()["code"] == code


async def test_validation_error_has_code_and_hides_input(app_client):
    r = await app_client.post("/validate", json={"password": "secret"})
    assert r.status_code == 422
    body = r.json()
    assert body["code"] == "validation_error"
    [error] = body["detail"]
    assert error["type"] == "string_too_short"
    assert "input" not in error
    assert "secret" not in r.text
