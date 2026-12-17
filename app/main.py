import os
import secrets
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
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
from app.request_limits import UploadLimitsMiddleware

app = FastAPI(title="MedVault API", docs_url=None, redoc_url=None)
app.add_middleware(UploadLimitsMiddleware)

allowed_origins = [origin.strip() for origin in os.getenv(
    "MEDVAULT_ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000"
).split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
    max_age=600,
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response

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


@app.get('/docs', include_in_schema=False)
def documentation():
    nonce = secrets.token_urlsafe(24)
    response = get_swagger_ui_html(
        openapi_url=app.openapi_url, title='MedVault API documentation',
        swagger_js_url='https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui-bundle.js',
        swagger_css_url='https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.17.14/swagger-ui.css',
        swagger_favicon_url='/assets/favicon.svg',
        swagger_ui_parameters={'persistAuthorization': False},
    )
    response.body = response.body.replace(b'<script>', f'<script nonce="{nonce}">'.encode())
    response.headers['Content-Length'] = str(len(response.body))
    response.headers['Cache-Control'] = 'no-store'
    # Swagger alone may use its pinned CDN assets and its own inline styles.
    # The inline initializer requires a fresh nonce; the portal policy stays strict.
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net "
        f"'nonce-{nonce}'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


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


@app.exception_handler(Exception)
async def generic_error_handler(_request: Request, _error: Exception) -> JSONResponse:
    # Details are intentionally not returned to clients; configure server-side logging separately.
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})
