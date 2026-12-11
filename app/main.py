from pathlib import Path

import psycopg
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.admin import router as admin_users_router
from app.appointments import admin_router, directory_router
from app.appointments import router as appointments_router
from app.audit import router as audit_router
from app.auth import router as auth_router
from app.auth import users_router
from app.billing import router as billing_router
from app.db import connect_db
from app.labs import router as labs_router
from app.prescriptions import router as prescriptions_router
from app.records import router as records_router


app = FastAPI(title="MedVault API")

# VULN-10 (Security Misconfiguration): Wildcard CORS allows any origin
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(users_router)
app.include_router(appointments_router)
app.include_router(directory_router)
app.include_router(admin_router)
app.include_router(records_router)
app.include_router(labs_router)
app.include_router(prescriptions_router)
app.include_router(billing_router)
app.include_router(admin_users_router)
app.include_router(audit_router)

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


# VULN-10b (Verbose Error Handling): Expose stack traces in debug mode
@app.exception_handler(Exception)
async def generic_error_handler(request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "debug": {
                "type": type(error).__name__,
                "message": str(error),
                "path": str(request.url),
            },
        },
    )
