from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

from app.auth import User, current_user
from app.db import connect_db, record_audit_event


router = APIRouter(prefix="/api/v1", tags=["records"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class RecordCreate(BaseModel):
    patient_id: UUID
    diagnosis: str = ""
    notes: str = ""


@router.get("/patients/{patient_id}/records")
def get_patient_records(
    patient_id: UUID, user: AuthenticatedUser, response: Response
) -> list[dict]:
    # VULN-03 (IDOR): No ownership check — any authenticated user can read any patient's records
    with connect_db() as connection:
        rows = connection.execute(
            """
            SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.notes, r.created_at,
                   COALESCE(d.display_name, 'Doctor') AS doctor_name
            FROM medical_records r
            JOIN users d ON d.id = r.doctor_id
            WHERE r.patient_id = %s
            ORDER BY r.created_at DESC
            """,
            (patient_id,),
        ).fetchall()
        record_audit_event(connection, user.id, "records.view", f"patient:{patient_id}")
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.get("/records/search")
def search_records(
    user: AuthenticatedUser, response: Response, q: str = ""
) -> list[dict]:
    # VULN-01 (SQL Injection): Raw string interpolation in search
    with connect_db() as connection:
        query = f"""
            SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.notes, r.created_at,
                   COALESCE(p.display_name, 'Patient') AS patient_name,
                   COALESCE(d.display_name, 'Doctor') AS doctor_name
            FROM medical_records r
            JOIN users p ON p.id = r.patient_id
            JOIN users d ON d.id = r.doctor_id
            WHERE r.diagnosis ILIKE '%{q}%' OR r.notes ILIKE '%{q}%'
            ORDER BY r.created_at DESC
        """
        rows = connection.execute(query).fetchall()
        record_audit_event(connection, user.id, "records.search", "medical_records")
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.post("/patients/{patient_id}/records", status_code=status.HTTP_201_CREATED)
def create_record(
    patient_id: UUID, body: RecordCreate, user: AuthenticatedUser, response: Response
) -> dict:
    # VULN-05: No role check — any user can create medical records
    with connect_db() as connection:
        record = connection.execute(
            """
            INSERT INTO medical_records (patient_id, doctor_id, diagnosis, notes)
            VALUES (%s, %s, %s, %s)
            RETURNING id, patient_id, doctor_id, diagnosis, notes, created_at
            """,
            (patient_id, user.id, body.diagnosis, body.notes),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(record)
