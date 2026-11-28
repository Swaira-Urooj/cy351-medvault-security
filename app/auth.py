import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.db import connect_db


router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
bearer_scheme = HTTPBearer(auto_error=False)
password_hasher = PasswordHasher()
dummy_password_hash = password_hasher.hash(secrets.token_urlsafe(24))
token_lifetime = timedelta(minutes=15)
token_issuer = "medvault"
token_audience = "medvault-api"


class LoginRequest(BaseModel):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class User(BaseModel):
    id: UUID
    email: str
    role: Literal["patient", "doctor"]


def signing_key() -> str:
    key = os.environ.get("MEDVAULT_JWT_SECRET", "")
    if len(key.encode()) < 32:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Authentication unavailable")
    return key


def unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"}
    )


@router.post("/login")
def login(
    credentials: LoginRequest, response: Response, key: Annotated[str, Depends(signing_key)]
) -> TokenResponse:
    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, password_hash FROM users WHERE email = %s",
            (credentials.email.strip().lower(),),
        ).fetchone()

    stored_hash = account["password_hash"] if account is not None else dummy_password_hash
    try:
        password_hasher.verify(stored_hash, credentials.password)
    except (VerificationError, InvalidHashError):
        raise unauthorized("Invalid email or password") from None
    if account is None:
        raise unauthorized("Invalid email or password")

    issued_at = datetime.now(UTC)
    access_token = jwt.encode(
        {
            "sub": str(account["id"]),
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
        claims = jwt.decode(
            credentials.credentials,
            key,
            algorithms=["HS256"],
            issuer=token_issuer,
            audience=token_audience,
            options={"require": ["sub", "iss", "aud", "iat", "exp"]},
        )
        user_id = UUID(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        raise unauthorized("Missing or invalid access token") from None

    with connect_db() as connection:
        account = connection.execute(
            "SELECT id, email, role FROM users WHERE id = %s", (user_id,)
        ).fetchone()
    if account is None:
        raise unauthorized("Missing or invalid access token")
    return User.model_validate(account)


@router.get("/me")
def me(user: Annotated[User, Depends(current_user)], response: Response) -> User:
    response.headers["Cache-Control"] = "no-store"
    return user
