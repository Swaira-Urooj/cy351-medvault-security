"""Read-only preflight. Invalid clinical/account values need operator decisions."""

from app.db import connect_db


def legacy_issues(connection) -> list[str]:
    issues = []
    for table, column, allowed in (
        ('users', 'role', ['patient', 'doctor', 'lab_staff', 'admin']),
        ('appointments', 'status', ['REQUESTED', 'CONFIRMED', 'CANCELLED']),
        ('prescriptions', 'status', ['PENDING', 'DISPENSED']),
        ('invoices', 'status', ['UNPAID', 'PAID']),
    ):
        exists = connection.execute('SELECT to_regclass(%s) AS name', (table,)).fetchone()
        if exists['name'] is None:
            continue
        # Identifiers above are constants, not command-line or request values.
        rows = connection.execute(f'SELECT id, {column} AS value FROM {table} WHERE {column} IS NULL OR NOT ({column} = ANY(%s))', (allowed,)).fetchall()
        issues.extend(f'{table} id={row["id"]}: invalid {column}={row["value"]!r}' for row in rows)
    # Existing financial inconsistencies require review, never silent correction.
    for table, identifier, condition in (
        ('invoices', 'id', 'amount < 0 OR discount < 0 OR discount > amount'),
        ('vouchers', 'code', 'discount_percent < 0 OR discount_percent > 100'),
    ):
        exists = connection.execute('SELECT to_regclass(%s) AS name', (table,)).fetchone()
        if exists['name'] is None:
            continue
        rows = connection.execute(f'SELECT {identifier} AS id FROM {table} WHERE {condition}').fetchall()
        issues.extend(f'{table} id={row["id"]}: invalid financial values' for row in rows)
    return issues


def check_legacy_data(connection):
    issues = legacy_issues(connection)
    if issues:
        raise RuntimeError('Migration blocked; no schema changes committed. Review/correct these values using a trusted database operator:\n' + '\n'.join(issues))


def main():
    with connect_db() as connection:
        issues = legacy_issues(connection)
        for issue in issues:
            print(issue)
        exists = connection.execute("SELECT to_regclass('users') AS name").fetchone()
        if exists['name'] is not None:
            for row in connection.execute("SELECT id,email,role FROM users WHERE role <> 'patient' ORDER BY email").fetchall():
                print(f'Review privileged identity: id={row["id"]} email={row["email"]} role={row["role"]}')
    print('Preflight FAILED; correct listed values before initialization.' if issues else
          'Preflight passed. Valid role names do not establish trust; existing accounts will require review/password reset.')
    return 1 if issues else 0


if __name__ == '__main__':
    raise SystemExit(main())
