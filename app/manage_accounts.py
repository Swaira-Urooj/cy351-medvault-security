"""Local operator account review/reset; never exposed over HTTP."""

import argparse
import getpass
from uuid import UUID

from app.auth import ROLES, hash_password
from app.db import connect_db, record_audit_event


def reset_reviewed_account(connection, user_id, role, password):
    if role not in ROLES or not 12 <= len(password) <= 128:
        raise ValueError('Use an allowed role and a new password of 12–128 characters.')
    account = connection.execute('''UPDATE users SET password_hash=%s,role=%s,
        login_enabled=TRUE,token_version=token_version+1 WHERE id=%s RETURNING id''',
        (hash_password(password), role, user_id)).fetchone()
    if account is None:
        raise ValueError('Account not found')
    connection.execute('DELETE FROM revoked_tokens WHERE user_id=%s', (user_id,))
    record_audit_event(connection, user_id, 'operator.account_reviewed_reset', f'user:{user_id}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--user-id', type=UUID)
    parser.add_argument('--role', choices=ROLES)
    args = parser.parse_args()
    if args.user_id is None:
        with connect_db() as connection:
            for row in connection.execute('SELECT id,email,role,login_enabled FROM users ORDER BY email').fetchall():
                print(dict(row))
        return
    if args.role is None:
        parser.error('--role is required when reviewing an account')
    password = getpass.getpass('New password (12–128 characters): ')
    if password != getpass.getpass('Repeat new password: '):
        parser.error('Passwords do not match')
    with connect_db() as connection:
        reset_reviewed_account(connection, args.user_id, args.role, password)
    print('Reviewed account enabled with new credentials; previous tokens invalidated.')


if __name__ == '__main__':
    main()
