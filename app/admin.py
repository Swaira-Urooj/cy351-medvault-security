from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict

from app.auth import User, current_admin
from app.db import connect_db, record_audit_event

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
AdminUser = Annotated[User, Depends(current_admin)]


class RoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["patient", "doctor", "lab_staff", "admin"]


@router.get("/users")
def admin_list_users(_admin: AdminUser, response: Response) -> list[dict]:
    with connect_db() as connection:
        rows = connection.execute("SELECT id, email, role, display_name FROM users ORDER BY email").fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.patch("/users/{user_id}/role")
def admin_change_role(user_id: UUID, body: RoleUpdate, admin: AdminUser, response: Response) -> dict:
    with connect_db() as connection:
        account = connection.execute(
            "UPDATE users SET role = %s, token_version=token_version+1 WHERE id = %s RETURNING id, email, role, display_name",
            (body.role, user_id),
        ).fetchone()
        if account is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
        record_audit_event(connection, admin.id, "users.role_updated", f"user:{user_id}")
    response.headers["Cache-Control"] = "no-store"
    return dict(account)
