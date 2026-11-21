from fastapi import FastAPI

from wood.auth.router import router as auth_router
from wood.users.router import router as users_router

app = FastAPI(title="Wood API")

app.include_router(auth_router)
app.include_router(users_router)


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
