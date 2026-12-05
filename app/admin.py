from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

from app.auth import User, current_user
from app.db import connect_db, record_audit_event


router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class RoleUpdate(BaseModel):
    role: str


@router.get("/users")
def admin_list_users(user: AuthenticatedUser, response: Response) -> list[dict]:
    # VULN-05 (Broken Function-Level Authorization): No admin check — any user can list all accounts
    # VULN-08 (Excessive Data Exposure): Returns password hashes
    with connect_db() as connection:
        rows = connection.execute(
            "SELECT id, email, role, password_hash, display_name FROM users ORDER BY email"
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.patch("/users/{user_id}/role")
def admin_change_role(
    user_id: UUID, body: RoleUpdate, user: AuthenticatedUser, response: Response
) -> dict:
    # VULN-05: No admin check — any authenticated user can change any user's role
    with connect_db() as connection:
        account = connection.execute(
            "UPDATE users SET role = %s WHERE id = %s RETURNING id, email, role, display_name",
            (body.role, user_id),
        ).fetchone()
        if account is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
        record_audit_event(connection, user.id, "users.role_updated", f"user:{user_id}")
    response.headers["Cache-Control"] = "no-store"
    return dict(account)
