from typing import Annotated, Literal
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from app.auth import User, current_admin, current_user
from app.db import connect_db, record_audit_event

router = APIRouter(prefix="/api/v1/appointments", tags=["appointments"])
directory_router = APIRouter(prefix="/api/v1/doctors", tags=["appointments"])
admin_router = APIRouter(prefix="/api/v1/admin", tags=["admin"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class AppointmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    doctor_id: UUID
    scheduled_at: AwareDatetime
    notes: str = Field(default="", max_length=1000)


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


def _scope(user: User) -> tuple[str, UUID]:
    # Column name comes only from this fixed allowlist, never from request data.
    if user.role == "patient":
        return "patient_id", user.id
    if user.role == "doctor":
        return "doctor_id", user.id
    raise HTTPException(status.HTTP_403_FORBIDDEN, "Appointment access is not permitted")


@directory_router.get("")
def list_doctors(_user: AuthenticatedUser, response: Response) -> list[DoctorOption]:
    with connect_db() as connection:
        rows = connection.execute("SELECT id, COALESCE(display_name, 'Doctor ' || LEFT(id::text, 8)) AS name FROM users WHERE role = 'doctor' ORDER BY name, id").fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [DoctorOption.model_validate(row) for row in rows]


@router.get("")
def list_appointments(user: AuthenticatedUser, response: Response) -> list[AppointmentSummary]:
    owner_column, owner_id = _scope(user)
    query = """SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
        COALESCE(p.display_name, 'Patient') AS patient_name,
        COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
        FROM appointments a JOIN users p ON p.id=a.patient_id JOIN users d ON d.id=a.doctor_id
        WHERE a.""" + owner_column + " = %s ORDER BY a.scheduled_at, a.id"
    with connect_db() as connection:
        rows = connection.execute(query, (owner_id,)).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def request_appointment(details: AppointmentRequest, user: AuthenticatedUser, response: Response) -> Appointment:
    if user.role != "patient":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only patients can request appointments")
    if details.scheduled_at <= datetime.now(UTC):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Appointment time must be in the future")
    with connect_db() as connection:
        appointment = connection.execute("""INSERT INTO appointments (patient_id, doctor_id, scheduled_at, notes)
            SELECT %s, id, %s, %s FROM users WHERE id = %s AND role = 'doctor'
            RETURNING id, patient_id, doctor_id, scheduled_at, status, notes""",
            (user.id, details.scheduled_at, details.notes, details.doctor_id)).fetchone()
        if appointment is not None:
            record_audit_event(connection, user.id, "appointments.requested", f"appointment:{appointment['id']}")
    if appointment is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Doctor not found")
    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(appointment)


@router.get("/search")
def search_appointments(user: AuthenticatedUser, response: Response, q: str = "") -> list[AppointmentSummary]:
    owner_column, owner_id = _scope(user)
    pattern = f"%{q[:100]}%"
    query = """SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
        COALESCE(p.display_name, 'Patient') AS patient_name,
        COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
        FROM appointments a JOIN users p ON p.id=a.patient_id JOIN users d ON d.id=a.doctor_id
        WHERE a.""" + owner_column + " = %s AND (p.display_name ILIKE %s OR d.display_name ILIKE %s OR a.notes ILIKE %s) ORDER BY a.scheduled_at"
    with connect_db() as connection:
        rows = connection.execute(query, (owner_id, pattern, pattern, pattern)).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]


@router.get("/{appointment_id}")
def get_appointment(appointment_id: UUID, user: AuthenticatedUser, response: Response) -> Appointment:
    owner_column, owner_id = _scope(user)
    query = "SELECT id, patient_id, doctor_id, scheduled_at, status, notes FROM appointments a WHERE a.id = %s AND a." + owner_column + " = %s"
    with connect_db() as connection:
        row = connection.execute(query, (appointment_id, owner_id)).fetchone()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")
    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(row)


@router.post("/{appointment_id}/confirm")
def confirm_appointment(appointment_id: UUID, user: AuthenticatedUser, response: Response) -> Appointment:
    if user.role != "doctor":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the assigned doctor can confirm appointments")
    with connect_db() as connection:
        row = connection.execute("UPDATE appointments SET status='CONFIRMED' WHERE id=%s AND doctor_id=%s AND status='REQUESTED' RETURNING id, patient_id, doctor_id, scheduled_at, status, notes", (appointment_id, user.id)).fetchone()
        if row is None:
            exists = connection.execute("SELECT 1 FROM appointments WHERE id=%s AND doctor_id=%s", (appointment_id, user.id)).fetchone()
            if exists is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")
            raise HTTPException(status.HTTP_409_CONFLICT, "Appointment cannot be confirmed")
        record_audit_event(connection, user.id, "appointments.confirmed", f"appointment:{appointment_id}")
    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(row)


@router.post("/{appointment_id}/cancel")
def cancel_appointment(appointment_id: UUID, user: AuthenticatedUser, response: Response) -> Appointment:
    if user.role not in ("patient", "doctor"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cancellation is not permitted")
    owner_column = "patient_id" if user.role == "patient" else "doctor_id"
    query = "UPDATE appointments SET status='CANCELLED' WHERE id=%s AND " + owner_column + "=%s AND status IN ('REQUESTED','CONFIRMED') RETURNING id, patient_id, doctor_id, scheduled_at, status, notes"
    with connect_db() as connection:
        row = connection.execute(query, (appointment_id, user.id)).fetchone()
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found or cannot be cancelled")
        record_audit_event(connection, user.id, "appointments.cancelled", f"appointment:{appointment_id}")
    response.headers["Cache-Control"] = "no-store"
    return Appointment.model_validate(row)


@admin_router.get("/appointments")
def admin_list_all_appointments(_admin: Annotated[User, Depends(current_admin)], response: Response) -> list[AppointmentSummary]:
    with connect_db() as connection:
        rows = connection.execute("""SELECT a.id, a.patient_id, a.doctor_id, a.scheduled_at, a.status, a.notes,
            COALESCE(p.display_name, 'Patient') AS patient_name,
            COALESCE(d.display_name, 'Doctor ' || LEFT(d.id::text, 8)) AS doctor_name
            FROM appointments a JOIN users p ON p.id=a.patient_id JOIN users d ON d.id=a.doctor_id ORDER BY a.scheduled_at""").fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [AppointmentSummary.model_validate(row) for row in rows]
