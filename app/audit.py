from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from app.auth import User, current_admin
from app.db import connect_db


router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("/logs")
def get_audit_logs(
    _admin: Annotated[User, Depends(current_admin)],
    response: Response,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> list[dict]:
    with connect_db() as connection:
        rows = connection.execute(
            """
            SELECT l.id, l.user_id, l.action, l.resource, l.detail, l.ip_address, l.created_at,
                   COALESCE(u.display_name, u.email) AS user_name
            FROM audit_logs l
            LEFT JOIN users u ON u.id = l.user_id
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT %s
            """,
            (limit,),
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]
