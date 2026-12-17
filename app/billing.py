from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field

from app.auth import User, current_admin, current_user
from app.db import connect_db, record_audit_event


router = APIRouter(prefix="/api/v1/invoices", tags=["billing"])
AuthenticatedUser = Annotated[User, Depends(current_user)]


class VoucherApply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    voucher_code: str = Field(min_length=1, max_length=64)


@router.post("/appointments/{appointment_id}")
def issue_invoice(
    appointment_id: UUID, admin: Annotated[User, Depends(current_admin)], response: Response
) -> dict:
    with connect_db() as connection:
        appointment = connection.execute(
            "SELECT patient_id, status FROM appointments WHERE id = %s FOR UPDATE",
            (appointment_id,),
        ).fetchone()
        if appointment is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Appointment not found")

        invoice = connection.execute(
            """
            SELECT id, appointment_id, patient_id, amount, discount, voucher_code, status
            FROM invoices WHERE appointment_id = %s
            """,
            (appointment_id,),
        ).fetchone()
        if invoice is None:
            if appointment["status"] != "CONFIRMED":
                raise HTTPException(status.HTTP_409_CONFLICT, "Appointment must be confirmed")
            invoice = connection.execute(
                """
                INSERT INTO invoices (appointment_id, patient_id, amount)
                VALUES (%s, %s, 100.00)
                RETURNING id, appointment_id, patient_id, amount, discount, voucher_code, status
                """,
                (appointment_id, appointment["patient_id"]),
            ).fetchone()
            record_audit_event(connection, admin.id, "invoices.issued", f"invoice:{invoice['id']}")

    response.headers["Cache-Control"] = "no-store"
    return dict(invoice)


@router.get("")
def list_invoices(user: AuthenticatedUser, response: Response) -> list[dict]:
    if user.role not in ("patient", "admin"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invoice access is not permitted")
    with connect_db() as connection:
        # Administrators review clinic billing; patients remain self-scoped.
        scope = "" if user.role == "admin" else " WHERE patient_id = %s"
        invoices = connection.execute(
            """
            SELECT id, appointment_id, patient_id, amount, discount, voucher_code, status
            FROM invoices
            """ + scope + " ORDER BY created_at DESC, id DESC",
            () if user.role == "admin" else (user.id,),
        ).fetchall()
    response.headers["Cache-Control"] = "no-store"
    return [dict(invoice) for invoice in invoices]


@router.post("/{invoice_id}/apply-voucher")
def apply_voucher(
    invoice_id: UUID, body: VoucherApply, user: AuthenticatedUser, response: Response
) -> dict:
    if user.role != "patient":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only patients can apply vouchers")
    code = body.voucher_code.strip().upper()
    with connect_db() as connection:
        invoice = connection.execute(
            """
            SELECT id, patient_id, amount, discount, voucher_code, status FROM invoices
            WHERE id = %s AND patient_id = %s FOR UPDATE
            """,
            (invoice_id, user.id),
        ).fetchone()
        if invoice is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Invoice not found")
        if invoice["status"] == "PAID":
            raise HTTPException(status.HTTP_409_CONFLICT, "Invoice already paid")

        if invoice["voucher_code"] is None:
            voucher = connection.execute(
                "SELECT discount_percent FROM vouchers WHERE code = %s", (code,)
            ).fetchone()
            if voucher is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Invalid voucher code")
            discount = invoice["amount"] * voucher["discount_percent"] / 100
            invoice = connection.execute(
                """
                UPDATE invoices SET discount = %s, voucher_code = %s
                WHERE id = %s
                RETURNING id, patient_id, amount, discount, voucher_code, status
                """,
                (discount, code, invoice_id),
            ).fetchone()
            record_audit_event(connection, user.id, "invoices.voucher_applied", f"invoice:{invoice_id}")
        elif invoice["voucher_code"] != code:
            raise HTTPException(status.HTTP_409_CONFLICT, "Invoice already has a voucher")

    response.headers["Cache-Control"] = "no-store"
    return dict(invoice)
