import psycopg
from psycopg.rows import DictRow, dict_row


def connect_db() -> psycopg.Connection[DictRow]:
    return psycopg.connect(connect_timeout=2, row_factory=dict_row)
