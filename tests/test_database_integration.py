"""Opt-in PostgreSQL verification, using only databases created by this suite.

Run with MEDVAULT_INTEGRATION=1 in the isolated verification Compose project.
The connection user must be able to CREATE DATABASE. No existing database is
migrated, reset or dropped by this suite.
"""

import contextlib
import io
import os
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import uuid4

import psycopg
from psycopg import sql
from fastapi import HTTPException, Response

from app import auth, appointments, billing, init_db, migration_checks
from app.db import connect_db


@unittest.skipUnless(os.getenv('MEDVAULT_INTEGRATION') == '1', 'opt-in isolated PostgreSQL tests')
class DatabaseIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.database = 'medvault_verify_' + uuid4().hex
        with psycopg.connect(dbname='postgres', autocommit=True) as connection:
            connection.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(self.database)))
        self.environment = patch.dict(os.environ, {'PGDATABASE': self.database})
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.addCleanup(self.drop_database)

    def drop_database(self):
        # Name comes exclusively from setUp; the suite never accepts a target DB.
        with psycopg.connect(dbname='postgres', autocommit=True) as connection:
            connection.execute(sql.SQL('DROP DATABASE {} WITH (FORCE)').format(sql.Identifier(self.database)))

    def initialise(self):
        with contextlib.redirect_stdout(io.StringIO()):
            init_db.main()

    def test_clean_schema_idempotency_and_financial_constraints(self):
        self.initialise()
        self.initialise()
        with connect_db() as connection:
            users = connection.execute('SELECT * FROM users').fetchall()
        self.assertEqual(len(users), 6)
        self.assertTrue(all(user['login_enabled'] and user['password_hash'].startswith('$argon2id$') for user in users))
        for query in (
            "UPDATE users SET role='invalid'",
            "UPDATE vouchers SET discount_percent=101",
        ):
            with self.subTest(query=query), self.assertRaises(psycopg.errors.CheckViolation):
                with connect_db() as connection:
                    connection.execute(query)
        patient = next(user['id'] for user in users if user['role'] == 'patient')
        doctor = next(user['id'] for user in users if user['role'] == 'doctor')
        for query, params in (
            ("INSERT INTO prescriptions(patient_id,doctor_id,medication,status) VALUES(%s,%s,'demo','INVALID')", (patient,doctor)),
            ("INSERT INTO invoices(patient_id,status) VALUES(%s,'INVALID')", (patient,)),
        ):
            with self.subTest(query=query), self.assertRaises(psycopg.errors.CheckViolation):
                with connect_db() as connection:
                    connection.execute(query, params)
        for amount, discount in ((-1, 0), (100, 101), (100, -1)):
            with self.subTest(amount=amount, discount=discount), self.assertRaises(psycopg.errors.CheckViolation):
                with connect_db() as connection:
                    connection.execute('INSERT INTO invoices(patient_id,amount,discount) VALUES(%s,%s,%s)', (patient,amount,discount))

    def test_legacy_migration_quarantines_accounts_and_preserves_data(self):
        with connect_db() as connection:
            connection.execute('''CREATE TABLE users (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL, role TEXT NOT NULL, display_name TEXT)''')
            old = connection.execute("INSERT INTO users(email,password_hash,role) VALUES('old@example.test',%s,'admin') RETURNING id", ('0'*32,)).fetchone()
        self.initialise()
        self.initialise()
        with connect_db() as connection:
            rows = connection.execute('SELECT id,email,login_enabled,password_hash FROM users').fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['id'], old['id'])
        self.assertFalse(rows[0]['login_enabled'])
        self.assertEqual(rows[0]['password_hash'], '0'*32)

    def test_full_vulnerable_schema_upgrade(self):
        legacy = os.getenv('MEDVAULT_LEGACY_SOURCE')
        if not legacy:
            self.skipTest('set MEDVAULT_LEGACY_SOURCE to a read-only vulnerable snapshot')
        subprocess.run(['python', '-m', 'app.init_db'], cwd=legacy, check=True, capture_output=True)
        self.initialise()
        with connect_db() as connection:
            rows = connection.execute('SELECT login_enabled FROM users').fetchall()
            migration_checks.check_legacy_data(connection)
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(not row['login_enabled'] for row in rows))

    def test_invalid_legacy_data_blocks_schema_changes(self):
        with connect_db() as connection:
            connection.execute('CREATE TABLE users(id UUID PRIMARY KEY,role TEXT)')
            connection.execute("INSERT INTO users VALUES(%s,'invalid')", (uuid4(),))
        with self.assertRaisesRegex(RuntimeError, 'Migration blocked'):
            self.initialise()
        with connect_db() as connection:
            self.assertIsNone(connection.execute("SELECT to_regclass('appointments') AS name").fetchone()['name'])

    def test_billing_workflow_and_concurrent_voucher_are_idempotent(self):
        self.initialise()
        with connect_db() as connection:
            rows = connection.execute('SELECT id,email,role,display_name FROM users').fetchall()
        patient = auth.User.model_validate(next(row for row in rows if row['email']=='patient1@example.test'))
        doctor = auth.User.model_validate(next(row for row in rows if row['role']=='doctor'))
        admin = auth.User.model_validate(next(row for row in rows if row['role']=='admin'))
        booked = appointments.request_appointment(appointments.AppointmentRequest(doctor_id=doctor.id,
            scheduled_at=datetime.now(UTC)+timedelta(days=1)), patient, Response())
        appointments.confirm_appointment(booked.id, doctor, Response())
        with ThreadPoolExecutor(max_workers=4) as executor:
            invoices = list(executor.map(lambda _: billing.issue_invoice(booked.id, admin, Response()), range(4)))
        self.assertEqual(len({row['id'] for row in invoices}), 1)
        invoice_id = invoices[0]['id']
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(lambda _: billing.apply_voucher(invoice_id,
                billing.VoucherApply(voucher_code='WELCOME10'), patient, Response()), range(4)))
        self.assertTrue(all(row['discount']==10 for row in results))
        self.assertEqual(len(billing.list_invoices(admin, Response())), 1)
        self.assertEqual(len(billing.list_invoices(patient, Response())), 1)
        other = auth.User.model_validate(next(row for row in rows if row['email']=='patient2@example.test'))
        self.assertEqual(billing.list_invoices(other, Response()), [])


if __name__ == '__main__':
    unittest.main()
