from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel

from app.auth import User, current_user
from app.db import connect_db


router = APIRouter(prefix="/api/v1/prescriptions", tags=["prescriptions"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class PrescriptionCreate(BaseModel):
    patient_id: UUID
    medication: str
    dosage: str = ""
    instructions: str = ""


@router.post("", status_code=status.HTTP_201_CREATED)
def create_prescription(
    body: PrescriptionCreate, user: AuthenticatedUser, response: Response
) -> dict:
    # VULN-05: No role check — any user can issue prescriptions (should be doctor only)
    with connect_db() as connection:
        rx = connection.execute(
            """
            INSERT INTO prescriptions (patient_id, doctor_id, medication, dosage, instructions)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id, patient_id, doctor_id, medication, dosage, instructions, status, created_at
            """,
            (body.patient_id, user.id, body.medication, body.dosage, body.instructions),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(rx)


@router.post("/{prescription_id}/dispense")
def dispense_prescription(
    prescription_id: UUID, user: AuthenticatedUser, response: Response
) -> dict:
    # VULN-05: No role check — any user can dispense (should be lab_staff/pharmacist only)
    # VULN-03 (IDOR): No ownership verification
    with connect_db() as connection:
        rx = connection.execute(
            "SELECT status FROM prescriptions WHERE id = %s FOR UPDATE",
            (prescription_id,),
        ).fetchone()
        if rx is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Prescription not found")
        if rx["status"] == "DISPENSED":
            raise HTTPException(status.HTTP_409_CONFLICT, "Already dispensed")

        updated = connection.execute(
            """
            UPDATE prescriptions SET status = 'DISPENSED', dispensed_by = %s, dispensed_at = NOW()
            WHERE id = %s
            RETURNING id, patient_id, doctor_id, medication, dosage, instructions, status, dispensed_by, dispensed_at
            """,
            (user.id, prescription_id),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(updated)
