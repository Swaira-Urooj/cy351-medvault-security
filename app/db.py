from uuid import UUID

import psycopg
from psycopg.rows import DictRow, dict_row


def connect_db() -> psycopg.Connection[DictRow]:
    return psycopg.connect(connect_timeout=2, row_factory=dict_row)


def record_audit_event(
    connection: psycopg.Connection[DictRow],
    user_id: UUID,
    action: str,
    resource: str,
) -> None:
    connection.execute(
        "INSERT INTO audit_logs (user_id, action, resource) VALUES (%s, %s, %s)",
        (user_id, action, resource),
    )
