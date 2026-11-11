from fastapi import FastAPI

app = FastAPI(title="Wood API")


@app.get("/")
def root():
    return {"message": "Hello from Wood API"}


@app.get("/health")
def health():
    return {"status": "OK"}
