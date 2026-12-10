from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.routing import APIRoute
from starlette.exceptions import HTTPException as StarletteHTTPException

from wood.admin.app import create_admin
from wood.auth.router import router as auth_router
from wood.core.config import API_PREFIX, settings
from wood.core.db import SessionLocal
from wood.core.email import get_email_sender
from wood.core.errors import http_exception_handler, validation_exception_handler
from wood.core.logging import setup_logging
from wood.core.rate_limit import RateLimitExceededError, rate_limit_exceeded_handler
from wood.core.storage import PublicFiles
from wood.users.router import router as users_router
from wood.users.service import AVATARS_FOLDER

AVATARS_DIR = settings.STORAGE_DIR / AVATARS_FOLDER


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    setup_logging()
    # StaticFiles падає, якщо теки ще немає
    AVATARS_DIR.mkdir(parents=True, exist_ok=True)
    yield


def generate_operation_id(route: APIRoute) -> str:
    """operationId = "<тег>-<назва функції>": з нього генератор робить імена в клієнті фронтенду."""
    if route.tags:
        return f"{route.tags[0]}-{route.name}"
    return route.name


app = FastAPI(
    title="Wood API",
    lifespan=lifespan,
    generate_unique_id_function=generate_operation_id,
    # Через параметр, а не add_exception_handler: Starlette там чекає обробник
    # саме для Exception і не приймає вужчий, хоч він і правильний
    exception_handlers={
        RateLimitExceededError: rate_limit_exceeded_handler,
        StarletteHTTPException: http_exception_handler,
        RequestValidationError: validation_exception_handler,
    },
)

# Фронтенд на іншому домені. credentials — щоб браузер надсилав і приймав cookie з refresh-токеном
# noinspection PyTypeChecker
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.FRONTEND_URL],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Retry-After"],  # Щоб фронтенд бачив, скільки чекати після 429
)


@app.middleware("http")
async def no_store_by_default(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-store")
    return response


api_router = APIRouter(prefix=API_PREFIX)
api_router.include_router(auth_router)
api_router.include_router(users_router)
app.include_router(api_router)

app.mount(
    f"/media/{AVATARS_FOLDER}",
    PublicFiles(directory=AVATARS_DIR, check_dir=False),
    name="avatars",
)


if settings.ADMIN_ENABLED:
    create_admin(SessionLocal, get_email_sender()).mount_to(app)


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
