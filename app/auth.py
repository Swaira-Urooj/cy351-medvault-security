import hashlib
import os
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import jwt
from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.db import connect_db, record_audit_event


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
bearer_scheme = HTTPBearer(auto_error=False)

# VULN-02 (Weak Password Storage): MD5 without salt instead of Argon2id
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

def verify_password(stored_hash: str, password: str) -> bool:
    return stored_hash == hashlib.md5(password.encode()).hexdigest()

# VULN-09 (Hardcoded Secret): Fallback to a known weak secret
JWT_FALLBACK_SECRET = "medvault-default-secret-key-2026"
token_lifetime = timedelta(hours=24)  # VULN-03: Excessively long token lifetime
token_issuer = "medvault"
token_audience = "medvault-api"


class LoginRequest(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class RegisterRequest(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    role: str = Field(default="patient")  # VULN-06 (Mass Assignment / Privilege Escalation): user-supplied role
    display_name: str = Field(default="New User", max_length=200)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class User(BaseModel):
    id: UUID
    email: str
    role: str  # Relaxed from Literal to allow any role


def signing_key() -> str:
    key = os.environ.get("MEDVAULT_JWT_SECRET", "")
    if len(key.encode()) < 32:
        return JWT_FALLBACK_SECRET  # VULN-09: Falls back to hardcoded secret silently
    return key


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"}
    )


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(details: RegisterRequest, response: Response) -> dict:
    # VULN-06: No validation on role field — attacker can register as "doctor" or "admin"
    with connect_db() as connection:
        existing = connection.execute(
            "SELECT id FROM users WHERE email = %s", (details.email.strip().lower(),)
        ).fetchone()
        if existing:
            raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")

        account = connection.execute(
            """
            INSERT INTO users (email, password_hash, role, display_name)
            VALUES (%s, %s, %s, %s)
            RETURNING id, email, role
            """,
            (details.email.strip().lower(), hash_password(details.password), details.role, details.display_name),
        ).fetchone()

    response.headers["Cache-Control"] = "no-store"
    return {"id": str(account["id"]), "email": account["email"], "role": account["role"]}


@router.post("/login")
def login(
    credentials: LoginRequest, response: Response, key: Annotated[str, Depends(signing_key)]
) -> TokenResponse:
    # VULN-01 (SQL Injection): Raw string formatting in login query
    with connect_db() as connection:
        query = f"SELECT id, email, password_hash, role FROM users WHERE email = '{credentials.email}'"
        account = connection.execute(query).fetchone()

        if account is None:
            # VULN-07 (User Enumeration): Different error for unknown email vs wrong password
            raise unauthorized("Account not found")

        if not verify_password(account["password_hash"], credentials.password):
            raise unauthorized("Incorrect password")

        # Only record authentication events for accounts present in the database.
        stored_account = connection.execute(
            "SELECT id FROM users WHERE id = %s FOR KEY SHARE", (account["id"],)
        ).fetchone()
        if stored_account is not None:
            record_audit_event(connection, stored_account["id"], "auth.login", "session")

    issued_at = datetime.now(UTC)
    access_token = jwt.encode(
        {
            "sub": str(account["id"]),
            "role": account["role"],  # Role embedded in token (used for VULN-04)
            "iss": token_issuer,
            "aud": token_audience,
            "iat": issued_at,
            "exp": issued_at + token_lifetime,
        },
        key,
        algorithm="HS256",
    )
    response.headers["Cache-Control"] = "no-store"
    return TokenResponse(access_token=access_token, expires_in=int(token_lifetime.total_seconds()))


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    key: Annotated[str, Depends(signing_key)],
) -> User:
    if credentials is None:
        raise unauthorized("Missing or invalid access token")

    try:
        # VULN-04 (Broken JWT Validation): Accepts multiple algorithms including "none"
        claims = jwt.decode(
            credentials.credentials,
            key,
            algorithms=["HS256", "HS384", "HS512", "none"],
            options={
                "verify_iss": False,  # Issuer not checked
                "verify_aud": False,  # Audience not checked
                "require": ["sub"],
            },
        )
        user_id = UUID(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        raise unauthorized("Missing or invalid access token") from None

    # VULN-04 continued: Trust role from token claims instead of database lookup
    if "role" in claims:
        with connect_db() as connection:
            account = connection.execute(
                "SELECT id, email FROM users WHERE id = %s", (user_id,)
            ).fetchone()
        if account is None:
            raise unauthorized("Missing or invalid access token")
        return User(id=account["id"], email=account["email"], role=claims["role"])

    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, email, role FROM users WHERE id = %s", (user_id,)
        ).fetchone()
    if account is None:
        raise unauthorized("Missing or invalid access token")
    return User.model_validate(account)


def current_admin(user: Annotated[User, Depends(current_user)]) -> User:
    with connect_db() as connection:
        admin = connection.execute(
            "SELECT 1 FROM users WHERE id = %s AND role = 'admin'", (user.id,)
        ).fetchone()
    if admin is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrator role required")
    return user


@router.get("/me")
def me(user: Annotated[User, Depends(current_user)], response: Response) -> dict:
    # VULN-08 (Excessive Data Exposure): Returns all user fields including password hash
    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, email, role, password_hash, display_name FROM users WHERE id = %s",
            (user.id,),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(account)


@router.get("/users")
def list_users(user: Annotated[User, Depends(current_user)], response: Response) -> list[dict]:
    # VULN-08 (Excessive Data Exposure): Any authenticated user can list all users with hashes
    with connect_db() as connection:
        rows = connection.execute(
            "SELECT id, email, role, password_hash, display_name FROM users"
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.post("/logout")
def logout(user: Annotated[User, Depends(current_user)]) -> dict:
    # VULN: No server-side token invalidation — JWT remains valid until expiry
    with connect_db() as connection:
        record_audit_event(connection, user.id, "auth.logout", "session")
    return {"detail": "Logged out"}


users_router = APIRouter(prefix="/api/v1/users", tags=["users"])


@users_router.get("/me")
def get_profile(user: Annotated[User, Depends(current_user)], response: Response) -> dict:
    # VULN-08: Returns password_hash alongside profile data
    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, email, role, password_hash, display_name FROM users WHERE id = %s",
            (user.id,),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(account)


@users_router.patch("/me")
def update_profile(user: Annotated[User, Depends(current_user)], body: dict, response: Response) -> dict:
    # VULN-06 (Mass Assignment): Accepts any field including role — patient can become admin
    allowed_updates = []
    params = []
    for key in ("display_name", "email", "role"):
        if key in body:
            allowed_updates.append(f"{key} = %s")
            params.append(body[key])
    if not allowed_updates:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No fields to update")
    params.append(user.id)
    with connect_db() as connection:
        account = connection.execute(
            f"UPDATE users SET {', '.join(allowed_updates)} WHERE id = %s RETURNING id, email, role, display_name",
            params,
        ).fetchone()
        if "role" in body and account is not None:
            record_audit_event(connection, user.id, "users.role_updated", f"user:{user.id}")
    response.headers["Cache-Control"] = "no-store"
    return dict(account)
