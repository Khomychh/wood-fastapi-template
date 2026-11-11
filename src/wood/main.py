from fastapi import FastAPI

from wood.api.auth import router as auth_router

app = FastAPI(title="Wood API")

app.include_router(auth_router)


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
