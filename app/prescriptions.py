from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from app.auth import User, current_user
from app.db import connect_db, record_audit_event

router = APIRouter(prefix="/api/v1/prescriptions", tags=["prescriptions"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class PrescriptionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    patient_id: UUID
    medication: str = Field(min_length=1, max_length=200)
    dosage: str = Field(default="", max_length=200)
    instructions: str = Field(default="", max_length=2000)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_prescription(body: PrescriptionCreate, user: AuthenticatedUser, response: Response) -> dict:
    if user.role != "doctor":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only doctors can issue prescriptions")
    with connect_db() as connection:
        related = connection.execute("SELECT 1 FROM appointments WHERE patient_id=%s AND doctor_id=%s", (body.patient_id, user.id)).fetchone()
        if related is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You are not assigned to this patient")
        rx = connection.execute("""INSERT INTO prescriptions (patient_id,doctor_id,medication,dosage,instructions)
            VALUES (%s,%s,%s,%s,%s) RETURNING id,patient_id,doctor_id,medication,dosage,instructions,status,created_at""",
            (body.patient_id, user.id, body.medication.strip(), body.dosage.strip(), body.instructions.strip())).fetchone()
        record_audit_event(connection, user.id, "prescriptions.created", f"prescription:{rx['id']}")
    response.headers["Cache-Control"] = "no-store"
    return dict(rx)


@router.post("/{prescription_id}/dispense")
def dispense_prescription(prescription_id: UUID, user: AuthenticatedUser, response: Response) -> dict:
    if user.role not in ("lab_staff", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only authorised dispensing staff can dispense prescriptions")
    with connect_db() as connection:
        rx = connection.execute("""UPDATE prescriptions SET status='DISPENSED',dispensed_by=%s,dispensed_at=NOW()
            WHERE id=%s AND status='PENDING' RETURNING id,patient_id,doctor_id,medication,dosage,instructions,status,dispensed_by,dispensed_at""",
            (user.id, prescription_id)).fetchone()
        if rx is None:
            exists = connection.execute("SELECT 1 FROM prescriptions WHERE id=%s", (prescription_id,)).fetchone()
            if exists is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Prescription not found")
            raise HTTPException(status.HTTP_409_CONFLICT, "Prescription is already dispensed")
        record_audit_event(connection, user.id, "prescriptions.dispensed", f"prescription:{prescription_id}")
    response.headers["Cache-Control"] = "no-store"
    return dict(rx)
