from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import AwareDatetime, BaseModel, ConfigDict

from app.auth import User, current_user
from app.db import connect_db


router = APIRouter(prefix="/api/v1/appointments", tags=["appointments"])
directory_router = APIRouter(prefix="/api/v1/doctors", tags=["appointments"])
admin_router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class AppointmentRequest(BaseModel):
    # VULN-06 (Mass Assignment): Removed extra="forbid" — attacker can inject status, patient_id, etc.
    doctor_id: UUID
    scheduled_at: AwareDatetime
    notes: str = ""  # New field for XSS attack surface


class Appointment(BaseModel):
    id: UUID
    patient_id: UUID
    doctor_id: UUID
    scheduled_at: AwareDatetime
    status: Literal["REQUESTED", "CONFIRMED", "CANCELLED"]
    notes: str = ""


class AppointmentSummary(Appointment):
    patient_name: str
    doctor_name: str


class DoctorOption(BaseModel):
    id: UUID
    name: str


@directory_router.get("")
def list_doctors(user: AuthenticatedUser, response: Response) -> list[DoctorOption]:
    # VULN-03b: No role check — any authenticated user can list doctors (minor, but removed the guard)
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
            SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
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

    # VULN-06 (Mass Assignment): notes field stored without sanitization (enables Stored XSS)
    with connect_db() as connection:
        appointment = connection.execute(
            """
            INSERT INTO appointments (patient_id, doctor_id, scheduled_at, notes)
            SELECT %s, id, %s, %s FROM users WHERE id = %s AND role = 'doctor'
            RETURNING id, patient_id, doctor_id, scheduled_at, status, notes
            """,
            (user.id, details.scheduled_at, details.notes, details.doctor_id),
        ).fetchone()
    if appointment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Doctor not found")

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(appointment)


@router.get("/search")
def search_appointments(
    user: AuthenticatedUser, response: Response, q: str = ""
) -> list[AppointmentSummary]:
    # VULN-01b (SQL Injection): Raw string interpolation in search query
    with connect_db() as connection:
        query = f"""
            SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
                   COALESCE(p.display_name, 'Patient') AS patient_name,
                   COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
            FROM appointments AS a
            JOIN users AS p ON p.id = a.patient_id
            JOIN users AS d ON d.id = a.doctor_id
            WHERE (p.display_name ILIKE '%{q}%' OR d.display_name ILIKE '%{q}%' OR a.notes ILIKE '%{q}%')
            ORDER BY a.scheduled_at
        """
        rows = connection.execute(query).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]


@router.get("/{appointment_id}")
def get_appointment(
    appointment_id: UUID, user: AuthenticatedUser, response: Response
) -> Appointment:
    # VULN-03 (IDOR): No ownership check — any authenticated user can view any appointment
    with connect_db() as connection:
        appointment = connection.execute(
            """
            SELECT id, patient_id, doctor_id, scheduled_at, status, notes
            FROM appointments WHERE id = %s
            """,
            (appointment_id,),
        ).fetchone()
    if appointment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(appointment)


@router.post("/{appointment_id}/confirm")
def confirm_appointment(
    appointment_id: UUID, user: AuthenticatedUser, response: Response
) -> Appointment:
    # VULN-05 (Broken Function-Level Authorization): No role check — any user can confirm
    with connect_db() as connection:
        appointment = connection.execute(
            """
            SELECT status FROM appointments WHERE id = %s
            FOR UPDATE
            """,
            (appointment_id,),
        ).fetchone()
        if appointment is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")
        if appointment["status"] != "REQUESTED":
            raise HTTPException(status.HTTP_409_CONFLICT, "Appointment has already been confirmed")

        confirmed = connection.execute(
            """
            UPDATE appointments SET status = 'CONFIRMED' WHERE id = %s
            RETURNING id, patient_id, doctor_id, scheduled_at, status, notes
            """,
            (appointment_id,),
        ).fetchone()

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(confirmed)


@router.post("/{appointment_id}/cancel")
def cancel_appointment(
    appointment_id: UUID, user: AuthenticatedUser, response: Response
) -> Appointment:
    # VULN-03/05: No ownership or role check for cancellation either
    with connect_db() as connection:
        appointment = connection.execute(
            "SELECT status FROM appointments WHERE id = %s FOR UPDATE",
            (appointment_id,),
        ).fetchone()
        if appointment is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")

        cancelled = connection.execute(
            """
            UPDATE appointments SET status = 'CANCELLED' WHERE id = %s
            RETURNING id, patient_id, doctor_id, scheduled_at, status, notes
            """,
            (appointment_id,),
        ).fetchone()

    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(cancelled)


@admin_router.get("/appointments")
def admin_list_all_appointments(
    user: AuthenticatedUser, response: Response
) -> list[AppointmentSummary]:
    # VULN-05 (Broken Function-Level Authorization): No admin role check
    with connect_db() as connection:
        rows = connection.execute(
            """
            SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
                   COALESCE(p.display_name, 'Patient') AS patient_name,
                   COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
            FROM appointments AS a
            JOIN users AS p ON p.id = a.patient_id
            JOIN users AS d ON d.id = a.doctor_id
            ORDER BY a.scheduled_at
            """
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]
