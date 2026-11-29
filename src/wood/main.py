from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from wood.auth.router import router as auth_router
from wood.core.logging import setup_logging
from wood.users.router import router as users_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    setup_logging()
    yield


app = FastAPI(title="Wood API", lifespan=lifespan)

app.include_router(auth_router)
app.include_router(users_router)


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
