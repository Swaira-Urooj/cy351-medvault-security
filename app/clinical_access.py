"""A confirmed booking establishes care; cancellation removes that relationship.

Any remaining confirmed booking retains access, including historical bookings.
This small demo has no separate care-team or encounter-completion model.
"""

CARE_RELATIONSHIP = """SELECT 1 FROM appointments
    WHERE patient_id=%s AND doctor_id=%s AND status='CONFIRMED'"""


def has_care_relationship(connection, patient_id, doctor_id) -> bool:
    return connection.execute(CARE_RELATIONSHIP, (patient_id, doctor_id)).fetchone() is not None
