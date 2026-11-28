from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import AwareDatetime, BaseModel, ConfigDict

from app.auth import User, current_user
from app.db import connect_db


router = APIRouter(prefix="/api/v1/appointments", tags=["appointments"])
directory_router = APIRouter(prefix="/api/v1/doctors", tags=["appointments"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class AppointmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    doctor_id: UUID
    scheduled_at: AwareDatetime


class Appointment(BaseModel):
    id: UUID
    patient_id: UUID
    doctor_id: UUID
    scheduled_at: AwareDatetime
    status: Literal["REQUESTED", "CONFIRMED"]


class AppointmentSummary(Appointment):
    patient_name: str
    doctor_name: str


class DoctorOption(BaseModel):
    id: UUID
    name: str


@directory_router.get("")
def list_doctors(user: AuthenticatedUser, response: Response) -> list[DoctorOption]:
    if user.role != "patient":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only patients can browse the doctor directory")

    with connect_db() as connection:
        rows = connection.execute(
            """
            SELECT id, COALESCE(display_name, 'Doctor ' || LEFT(id::text, 8)) AS name
            FROM users WHERE role = 'doctor' ORDER BY name, id
            """
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [DoctorOption.model_validate(row) for row in rows]


@router.get("")
def list_appointments(user: AuthenticatedUser, response: Response) -> list[AppointmentSummary]:
    with connect_db() as connection:
        rows = connection.execute(
            """
            SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status,
                   COALESCE(p.display_name, 'Patient') AS patient_name,
                   COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
            FROM appointments AS a
            JOIN users AS p ON p.id = a.patient_id
            JOIN users AS d ON d.id = a.doctor_id
            WHERE (%s = 'patient' AND a.patient_id = %s) OR (%s = 'doctor' AND a.doctor_id = %s)
            ORDER BY a.scheduled_at, a.id
            """,
            (user.role, user.id, user.role, user.id),
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def request_appointment(
    details: AppointmentRequest, user: AuthenticatedUser, response: Response
) -> Appointment:
    if user.role != "patient":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only patients can request appointments")
    if details.scheduled_at <= datetime.now(UTC):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Appointment time must be in the future")

    with connect_db() as connection:
        appointment = connection.execute(
            """
            INSERT INTO appointments (patient_id, doctor_id, scheduled_at)
            SELECT %s, id, %s FROM users WHERE id = %s AND role = 'doctor'
            RETURNING id, patient_id, doctor_id, scheduled_at, status
            """,
            (user.id, details.scheduled_at, details.doctor_id),
        ).fetchone()
    if appointment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Doctor not found")

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(appointment)


@router.get("/{appointment_id}")
def get_appointment(
    appointment_id: UUID, user: AuthenticatedUser, response: Response
) -> Appointment:
    with connect_db() as connection:
        appointment = connection.execute(
            """
            SELECT id, patient_id, doctor_id, scheduled_at, status
            FROM appointments
            WHERE id = %s AND %s = CASE WHEN %s = 'patient' THEN patient_id ELSE doctor_id END
            """,
            (appointment_id, user.id, user.role),
        ).fetchone()
    if appointment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(appointment)


@router.post("/{appointment_id}/confirm")
def confirm_appointment(
    appointment_id: UUID, user: AuthenticatedUser, response: Response
) -> Appointment:
    if user.role != "doctor":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only doctors can confirm appointments")

    with connect_db() as connection:
        appointment = connection.execute(
            """
            SELECT status FROM appointments
            WHERE id = %s AND doctor_id = %s
            FOR UPDATE
            """,
            (appointment_id, user.id),
        ).fetchone()
        if appointment is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")
        if appointment["status"] != "REQUESTED":
            raise HTTPException(status.HTTP_409_CONFLICT, "Appointment has already been confirmed")

        confirmed = connection.execute(
            """
            UPDATE appointments SET status = 'CONFIRMED' WHERE id = %s
            RETURNING id, patient_id, doctor_id, scheduled_at, status
            """,
            (appointment_id,),
        ).fetchone()

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(confirmed)
