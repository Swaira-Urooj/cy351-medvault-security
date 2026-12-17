"""Regressions for the final source review; database work is mocked here."""

import asyncio
import io
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException, Response, UploadFile
from starlette.datastructures import Headers
from pydantic import ValidationError

from app import appointments, auth, billing, labs
from test_security import connection_mock


class CompletionTests(unittest.TestCase):
    def test_invoice_list_admin_global_patient_scoped(self):
        for role in ('admin', 'patient'):
            connection = connection_mock()
            connection.execute.return_value.fetchall.return_value = []
            user = auth.User(id=uuid4(), email='review@example.test', role=role)
            with patch.object(billing, 'connect_db', return_value=connection):
                billing.list_invoices(user, Response())
            query, params = connection.execute.call_args.args
            self.assertEqual('WHERE patient_id = %s' in query, role == 'patient')
            self.assertEqual(params, (user.id,) if role == 'patient' else ())

    def test_non_billing_roles_cannot_list_invoices(self):
        for role in ('doctor', 'lab_staff'):
            with patch.object(billing, 'connect_db') as connect:
                with self.assertRaises(HTTPException) as result:
                    billing.list_invoices(auth.User(id=uuid4(), email='review@example.test', role=role), Response())
            self.assertEqual(result.exception.status_code, 403)
            connect.assert_not_called()

    def test_past_booking_rejected_before_database(self):
        user = auth.User(id=uuid4(), email='patient@example.test', role='patient')
        request = appointments.AppointmentRequest(doctor_id=uuid4(), scheduled_at=datetime.now(UTC)-timedelta(days=1))
        with patch.object(appointments, 'connect_db') as connect:
            with self.assertRaises(HTTPException) as result:
                appointments.request_appointment(request, user, Response())
        self.assertEqual(result.exception.status_code, 422)
        connect.assert_not_called()

    def test_future_booking_still_succeeds(self):
        user = auth.User(id=uuid4(), email='patient@example.test', role='patient')
        request = appointments.AppointmentRequest(doctor_id=uuid4(), scheduled_at=datetime.now(UTC)+timedelta(days=1))
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {
            'id': uuid4(), 'patient_id': user.id, 'doctor_id': request.doctor_id,
            'scheduled_at': request.scheduled_at, 'status': 'REQUESTED', 'notes': ''}
        with patch.object(appointments, 'connect_db', return_value=connection):
            result = appointments.request_appointment(request, user, Response())
        self.assertEqual(result.status, 'REQUESTED')

    def test_voucher_input_is_bounded_and_strict(self):
        for data in ({'voucher_code': ''}, {'voucher_code': 'x'*65}, {'voucher_code': 'WELCOME10', 'discount': 100}):
            with self.subTest(data=data), self.assertRaises(ValidationError):
                billing.VoucherApply(**data)

    def test_upload_commit_failure_removes_written_file(self):
        user = auth.User(id=uuid4(), email='lab@example.test', role='lab_staff')
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {'id': uuid4()}
        connection.__exit__.side_effect = RuntimeError('commit unavailable')
        with tempfile.TemporaryDirectory() as directory:
            upload = UploadFile(io.BytesIO(b'%PDF-demo'), filename='report.pdf', headers=Headers({'content-type': 'application/pdf'}))
            with patch.object(labs, 'UPLOAD_DIR', Path(directory)), patch.object(labs, 'connect_db', return_value=connection):
                with self.assertRaisesRegex(RuntimeError, 'commit unavailable'):
                    asyncio.run(labs.upload_lab_report(upload, uuid4(), 'Demo', user, Response()))
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
