import hashlib
import hmac
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from app.db import connect_db, record_audit_event

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
users_router = APIRouter(prefix="/api/v1/users", tags=["users"])
bearer_scheme = HTTPBearer(auto_error=False)
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
TOKEN_LIFETIME = timedelta(minutes=30)
TOKEN_ISSUER = "medvault"
TOKEN_AUDIENCE = "medvault-api"
ROLES = ("patient", "doctor", "lab_staff", "admin")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    display_name: str = Field(default="New User", min_length=1, max_length=100)


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str | None = Field(default=None, min_length=1, max_length=100)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class User(BaseModel):
    id: UUID
    email: str
    role: Literal["patient", "doctor", "lab_staff", "admin"]
    display_name: str | None = None


def signing_key() -> str:
    key = os.environ.get("MEDVAULT_JWT_SECRET", "")
    if len(key.encode("utf-8")) < 32:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Authentication is not configured")
    return key


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    # Support one-time migration of the Phase 2 MD5 demo/user hashes.
    if re.fullmatch(r"[0-9a-fA-F]{32}", stored_hash or ""):
        candidate = hashlib.md5(password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(stored_hash.lower(), candidate)
    try:
        return password_hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password", headers={"WWW-Authenticate": "Bearer"})


def _normalise_email(email: str) -> str:
    value = email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Enter a valid email address")
    return value


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(details: RegisterRequest, response: Response) -> dict:
    email = _normalise_email(details.email)
    try:
        with connect_db() as connection:
            account = connection.execute(
                "INSERT INTO users (email, password_hash, role, display_name) VALUES (%s, %s, 'patient', %s) RETURNING id, email, role, display_name",
                (email, hash_password(details.password), details.display_name.strip()),
            ).fetchone()
    except Exception as exc:
        # Do not disclose database details; unique email conflicts are handled generically.
        if getattr(exc, "sqlstate", None) == "23505":
            raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered") from None
        raise
    response.headers["Cache-Control"] = "no-store"
    return dict(account)


@router.post("/login", response_model=TokenResponse)
def login(credentials: LoginRequest, response: Response, key: Annotated[str, Depends(signing_key)]) -> TokenResponse:
    email = _normalise_email(credentials.email)
    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, email, password_hash, role, display_name FROM users WHERE email = %s",
            (email,),
        ).fetchone()
        # Same response for unknown account and incorrect password.
        if account is None or not verify_password(account["password_hash"], credentials.password):
            raise unauthorized()
        if account["role"] not in ROLES:
            raise unauthorized()
        # Upgrade old MD5 hashes after a successful login.
        if re.fullmatch(r"[0-9a-fA-F]{32}", account["password_hash"] or "") or password_hasher.check_needs_rehash(account["password_hash"]):
            connection.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(credentials.password), account["id"]))
        record_audit_event(connection, account["id"], "auth.login", "session")

    now = datetime.now(UTC)
    token = jwt.encode(
        {"sub": str(account["id"]), "iss": TOKEN_ISSUER, "aud": TOKEN_AUDIENCE,
         "iat": now, "exp": now + TOKEN_LIFETIME, "jti": os.urandom(16).hex()},
        key, algorithm="HS256",
    )
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=token, expires_in=int(TOKEN_LIFETIME.total_seconds()))


def _decode_token(token: str, key: str) -> dict:
    return jwt.decode(
        token, key, algorithms=["HS256"], issuer=TOKEN_ISSUER, audience=TOKEN_AUDIENCE,
        options={"require": ["sub", "iss", "aud", "iat", "exp", "jti"]},
        leeway=timedelta(seconds=30),
    )


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    key: Annotated[str, Depends(signing_key)],
) -> User:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = _decode_token(credentials.credentials, key)
        user_id = UUID(claims["sub"])
        jti = claims["jti"]
    except (jwt.InvalidTokenError, ValueError, KeyError, TypeError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"}) from None
    with connect_db() as connection:
        revoked = connection.execute("SELECT 1 FROM revoked_tokens WHERE jti = %s AND expires_at > NOW()", (jti,)).fetchone()
        account = connection.execute("SELECT id, email, role, display_name FROM users WHERE id = %s", (user_id,)).fetchone()
    if revoked or account is None or account["role"] not in ROLES:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"})
    return User.model_validate(account)


CurrentUser = Annotated[User, Depends(current_user)]


def current_admin(user: CurrentUser) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrator role required")
    return user


@router.get("/me")
def me(user: CurrentUser, response: Response) -> dict:
    response.headers["Cache-Control"] = "no-store"
    return user.model_dump(mode="json")


@router.get("/users")
def list_users(_admin: Annotated[User, Depends(current_admin)], response: Response) -> list[dict]:
    with connect_db() as connection:
        rows = connection.execute("SELECT id, email, role, display_name FROM users ORDER BY email").fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.post("/logout")
def logout(
    user: CurrentUser,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    key: Annotated[str, Depends(signing_key)],
) -> dict:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Authentication required")
    claims = _decode_token(credentials.credentials, key)
    expiry = datetime.fromtimestamp(claims["exp"], UTC)
    with connect_db() as connection:
        connection.execute("DELETE FROM revoked_tokens WHERE expires_at <= NOW()")
        connection.execute("INSERT INTO revoked_tokens (jti, user_id, expires_at) VALUES (%s, %s, %s) ON CONFLICT (jti) DO NOTHING", (claims["jti"], user.id, expiry))
        record_audit_event(connection, user.id, "auth.logout", "session")
    return {"detail": "Logged out"}


@users_router.get("/me")
def get_profile(user: CurrentUser, response: Response) -> dict:
    response.headers["Cache-Control"] = "no-store"
    return user.model_dump(mode="json")


@users_router.patch("/me")
def update_profile(body: ProfileUpdate, user: CurrentUser, response: Response) -> dict:
    if body.display_name is None or not body.display_name.strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "A display name is required")
    with connect_db() as connection:
        account = connection.execute(
            "UPDATE users SET display_name = %s WHERE id = %s RETURNING id, email, role, display_name",
            (body.display_name.strip(), user.id),
        ).fetchone()
        record_audit_event(connection, user.id, "users.profile_updated", f"user:{user.id}")
    response.headers["Cache-Control"] = "no-store"
    return dict(account)
