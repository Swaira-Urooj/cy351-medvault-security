from pathlib import Path

import psycopg
from fastapi import FastAPI, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.appointments import directory_router
from app.appointments import router as appointments_router
from app.auth import router as auth_router
from app.db import connect_db


app = FastAPI(title="MedVault API")
app.include_router(auth_router)
app.include_router(appointments_router)
app.include_router(directory_router)

frontend = Path(__file__).with_name("frontend")
app.mount("/assets", StaticFiles(directory=frontend / "assets"), name="assets")


@app.get("/", include_in_schema=False)
def portal() -> FileResponse:
    return FileResponse(frontend / "index.html", headers={"Cache-Control": "no-cache"})


@app.exception_handler(psycopg.OperationalError)
async def database_unavailable(_request: Request, _error: psycopg.OperationalError) -> JSONResponse:
    return JSONResponse(status_code=503, content={"detail": "Database unavailable"})


@app.get("/health", responses={503: {"description": "Database unavailable"}})
def health(response: Response) -> dict[str, str]:
    try:
        with connect_db() as connection:
            connection.execute("SELECT 1")
    except psycopg.Error:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "unavailable"}

    return {"status": "ok"}
