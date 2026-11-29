from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from wood.auth.router import router as auth_router
from wood.core.errors import http_exception_handler, validation_exception_handler
from wood.core.logging import setup_logging
from wood.core.rate_limit import RateLimitExceededError, rate_limit_exceeded_handler
from wood.users.router import router as users_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    yield


app = FastAPI(
    title="Wood API",
    lifespan=lifespan,
)
# noinspection PyTypeChecker
app.add_exception_handler(RateLimitExceededError, rate_limit_exceeded_handler)
# noinspection PyTypeChecker
app.add_exception_handler(StarletteHTTPException, http_exception_handler)
# noinspection PyTypeChecker
app.add_exception_handler(RequestValidationError, validation_exception_handler)

app.include_router(auth_router)
app.include_router(users_router)


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
