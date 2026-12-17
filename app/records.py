from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from app.auth import User, current_user
from app.db import connect_db, record_audit_event
from app.clinical_access import has_care_relationship

router = APIRouter(prefix="/api/v1", tags=["records"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class RecordCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    diagnosis: str = Field(default="", max_length=2000)
    notes: str = Field(default="", max_length=5000)


def _can_read(user: User, patient_id: UUID, connection) -> bool:
    if user.role == "admin" or (user.role == "patient" and user.id == patient_id):
        return True
    if user.role == "doctor":
        return has_care_relationship(connection, patient_id, user.id)
    return False


@router.get("/patients/{patient_id}/records")
def get_patient_records(patient_id: UUID, user: AuthenticatedUser, response: Response) -> list[dict]:
    with connect_db() as connection:
        if not _can_read(user, patient_id, connection):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient records not found")
        rows = connection.execute("""SELECT r.id, r.patient_id, r.doctor_id, r.diagnosis, r.notes, r.created_at,
            COALESCE(d.display_name, 'Doctor') AS doctor_name FROM medical_records r
            JOIN users d ON d.id=r.doctor_id WHERE r.patient_id=%s ORDER BY r.created_at DESC""", (patient_id,)).fetchall()
        record_audit_event(connection, user.id, "records.view", f"patient:{patient_id}")
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.get("/records/search")
def search_records(user: AuthenticatedUser, response: Response, q: str = "") -> list[dict]:
    if user.role not in ("doctor", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only doctors and administrators can search records")
    pattern = f"%{q[:100]}%"
    with connect_db() as connection:
        if user.role == "admin":
            rows = connection.execute("""SELECT r.id,r.patient_id,r.doctor_id,r.diagnosis,r.notes,r.created_at,
                COALESCE(p.display_name,'Patient') AS patient_name, COALESCE(d.display_name,'Doctor') AS doctor_name
                FROM medical_records r JOIN users p ON p.id=r.patient_id JOIN users d ON d.id=r.doctor_id
                WHERE r.diagnosis ILIKE %s OR r.notes ILIKE %s ORDER BY r.created_at DESC""", (pattern, pattern)).fetchall()
        else:
            rows = connection.execute("""SELECT r.id,r.patient_id,r.doctor_id,r.diagnosis,r.notes,r.created_at,
                COALESCE(p.display_name,'Patient') AS patient_name, COALESCE(d.display_name,'Doctor') AS doctor_name
                FROM medical_records r JOIN users p ON p.id=r.patient_id JOIN users d ON d.id=r.doctor_id
                WHERE EXISTS (SELECT 1 FROM appointments a WHERE a.patient_id=r.patient_id
                    AND a.doctor_id=%s AND a.status='CONFIRMED')
                AND (r.diagnosis ILIKE %s OR r.notes ILIKE %s) ORDER BY r.created_at DESC""", (user.id, pattern, pattern)).fetchall()
        record_audit_event(connection, user.id, "records.search", "medical_records")
    response.headers["Cache-Control"] = "no-store"
    return [dict(row) for row in rows]


@router.post("/patients/{patient_id}/records", status_code=status.HTTP_201_CREATED)
def create_record(patient_id: UUID, body: RecordCreate, user: AuthenticatedUser, response: Response) -> dict:
    if user.role != "doctor":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only doctors can create medical records")
    with connect_db() as connection:
        if not has_care_relationship(connection, patient_id, user.id):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You are not assigned to this patient")
        record = connection.execute("""INSERT INTO medical_records (patient_id, doctor_id, diagnosis, notes)
            VALUES (%s,%s,%s,%s) RETURNING id,patient_id,doctor_id,diagnosis,notes,created_at""",
            (patient_id, user.id, body.diagnosis, body.notes)).fetchone()
        record_audit_event(connection, user.id, "records.created", f"record:{record['id']}")
    response.headers["Cache-Control"] = "no-store"
    return dict(record)
