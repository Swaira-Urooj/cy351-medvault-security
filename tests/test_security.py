"""Offline regression tests. Database responses are mocked; no live data is touched."""

import asyncio
import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from uuid import uuid4

import jwt
from fastapi import HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

from app import auth, labs, prescriptions, records
from app.clinical_access import has_care_relationship
from app.main import app, documentation
from app.manage_accounts import reset_reviewed_account
from app.migrate_uploads import recover_report
from app.migration_checks import check_legacy_data
from app.rate_limits import enforce_auth_limits
from app.request_limits import MAX_REQUEST_BYTES, UploadLimitsMiddleware

KEY = 'test-only-secret-never-for-deployment-' * 2


def connection_mock():
    connection = MagicMock()
    connection.__enter__.return_value = connection
    return connection


async def asgi_request(application, path, chunks=(), headers=(), method=None):
    chunks = list(chunks) or [b'']
    messages = []
    async def receive():
        if chunks:
            chunk = chunks.pop(0)
            return {'type': 'http.request', 'body': chunk, 'more_body': bool(chunks)}
        return {'type': 'http.disconnect'}
    async def send(message):
        messages.append(message)
    await application({'type': 'http', 'asgi': {'version': '3.0', 'spec_version': '2.4'}, 'http_version': '1.1',
                       'method': method or ('POST' if 'upload' in path else 'GET'), 'scheme': 'http',
                       'path': path, 'raw_path': path.encode(), 'query_string': b'',
                       'headers': list(headers), 'client': ('127.0.0.1', 1234),
                       'server': ('test', 80)}, receive, send)
    return messages


class AuthenticationTests(unittest.TestCase):
    def test_unknown_and_known_login_both_verify_password(self):
        for account in (None, {'password_hash': auth.DUMMY_PASSWORD_HASH, 'login_enabled': True}):
            with self.subTest(known=account is not None):
                connection = connection_mock()
                connection.execute.return_value.fetchone.return_value = account
                with patch.object(auth, 'connect_db', return_value=connection), \
                     patch.object(auth, 'enforce_auth_limits'), \
                     patch.object(auth, 'verify_password', return_value=False) as verify:
                    with self.assertRaises(HTTPException) as result:
                        auth.login(auth.LoginRequest(email='user@example.test', password='wrong'),
                                   Response(), SimpleNamespace(), KEY)
                    self.assertEqual(result.exception.status_code, 401)
                    self.assertEqual(result.exception.detail, 'Invalid email or password')
                    verify.assert_called_once()

    def test_duplicate_registration_uses_same_response_and_does_not_overwrite(self):
        for duplicate in (False, True):
            connection = connection_mock()
            connection.execute.return_value.fetchone.return_value = None if duplicate else {'id': uuid4()}
            with patch.object(auth, 'connect_db', return_value=connection), \
                 patch.object(auth, 'enforce_auth_limits'), patch.object(auth, 'hash_password', return_value='hashed'):
                response = auth.register(auth.RegisterRequest(email='new@example.test', password='long-password-123'),
                                         Response(), SimpleNamespace())
            self.assertEqual(response, auth.REGISTRATION_MESSAGE)
            query, params = connection.execute.call_args.args
            self.assertIn('ON CONFLICT (email) DO NOTHING', query)
            self.assertNotIn('UPDATE', query)
            self.assertNotIn('RETURNING', query)

    def test_registration_api_returns_generic_202(self):
        connection = connection_mock()
        body = json.dumps({'email': 'new@example.test', 'password': 'long-password-123'}).encode()
        with patch.object(auth, 'connect_db', return_value=connection), \
             patch.object(auth, 'enforce_auth_limits'), patch.object(auth, 'hash_password', return_value='hashed'):
            messages = asyncio.run(asgi_request(app, '/api/v1/auth/register', [body],
                                               [(b'content-type', b'application/json')], method='POST'))
        self.assertEqual(messages[0]['status'], 202)
        payload = b''.join(message.get('body', b'') for message in messages)
        self.assertEqual(json.loads(payload), auth.REGISTRATION_MESSAGE)

    def test_role_injection_rejected(self):
        with self.assertRaises(ValidationError):
            auth.RegisterRequest(email='user@example.test', password='long-password-123', role='admin')
        with self.assertRaises(ValidationError):
            auth.ProfileUpdate(role='admin')

    def test_argon_and_legacy_hash_verification(self):
        hashed = auth.hash_password('long-password-123')
        self.assertTrue(hashed.startswith('$argon2id$'))
        self.assertTrue(auth.verify_password(hashed, 'long-password-123'))
        self.assertFalse(auth.verify_password(hashed, 'wrong'))
        self.assertTrue(auth.verify_password(hashlib.md5(b'legacy').hexdigest(), 'legacy'))

    def claims(self):
        now = datetime.now(UTC)
        return {'sub': str(uuid4()), 'iss': auth.TOKEN_ISSUER, 'aud': auth.TOKEN_AUDIENCE,
                'iat': now - timedelta(minutes=1), 'exp': now + timedelta(minutes=1),
                'jti': uuid4().hex, 'ver': 0}

    def test_jwt_algorithm_issuer_audience_and_required_claims(self):
        claims = self.claims()
        token = jwt.encode(claims, KEY, algorithm='HS256')
        self.assertEqual(auth._decode_token(token, KEY)['ver'], 0)
        for claim in ('iss', 'aud', 'exp', 'jti', 'ver'):
            invalid = claims.copy()
            invalid.pop(claim)
            with self.subTest(missing=claim), self.assertRaises(jwt.InvalidTokenError):
                auth._decode_token(jwt.encode(invalid, KEY, algorithm='HS256'), KEY)
        for field in ('iss', 'aud'):
            invalid = {**claims, field: 'wrong'}
            with self.subTest(wrong=field), self.assertRaises(jwt.InvalidTokenError):
                auth._decode_token(jwt.encode(invalid, KEY, algorithm='HS256'), KEY)
        with self.assertRaises(jwt.InvalidTokenError):
            auth._decode_token(jwt.encode(claims, KEY, algorithm='HS384'), KEY)

    def test_revoked_token_in_leeway_is_still_rejected(self):
        claims = self.claims()
        claims['exp'] = datetime.now(UTC) - timedelta(seconds=5)
        token = jwt.encode(claims, KEY, algorithm='HS256')
        auth._decode_token(token, KEY)  # It is deliberately inside acceptance leeway.
        connection = connection_mock()
        connection.execute.return_value.fetchone.side_effect = [
            {'revoked': True}, {'id': claims['sub'], 'role': 'patient', 'login_enabled': True, 'token_version': 0}]
        with patch.object(auth, 'connect_db', return_value=connection), self.assertRaises(HTTPException) as result:
            auth.current_user(HTTPAuthorizationCredentials(scheme='Bearer', credentials=token), KEY)
        self.assertEqual(result.exception.status_code, 401)
        self.assertNotIn('expires_at', connection.execute.call_args_list[0].args[0])

    def test_logout_retains_revocation_until_end_of_leeway(self):
        claims = self.claims()
        token = jwt.encode(claims, KEY, algorithm='HS256')
        connection = connection_mock()
        user = auth.User(id=claims['sub'], email='user@example.test', role='patient')
        with patch.object(auth, 'connect_db', return_value=connection):
            auth.logout(user, HTTPAuthorizationCredentials(scheme='Bearer', credentials=token), KEY)
        expiry = connection.execute.call_args_list[1].args[1][2]
        self.assertEqual(expiry, datetime.fromtimestamp(int(claims['exp'].timestamp()), UTC) + auth.TOKEN_LEEWAY)

    def test_disabled_or_reset_accounts_reject_old_tokens(self):
        for enabled, version in ((False, 0), (True, 1)):
            claims = self.claims()
            token = jwt.encode(claims, KEY, algorithm='HS256')
            connection = connection_mock()
            connection.execute.return_value.fetchone.side_effect = [None, {
                'login_enabled': enabled, 'token_version': version, 'role': 'admin'}]
            with patch.object(auth, 'connect_db', return_value=connection), self.assertRaises(HTTPException):
                auth.current_user(HTTPAuthorizationCredentials(scheme='Bearer', credentials=token), KEY)

    def test_enabled_account_with_current_token_remains_authorized(self):
        claims = self.claims()
        token = jwt.encode(claims, KEY, algorithm='HS256')
        connection = connection_mock()
        connection.execute.return_value.fetchone.side_effect = [None, {
            'id': claims['sub'], 'email': 'user@example.test', 'role': 'patient',
            'login_enabled': True, 'token_version': 0}]
        with patch.object(auth, 'connect_db', return_value=connection):
            user = auth.current_user(HTTPAuthorizationCredentials(scheme='Bearer', credentials=token), KEY)
        self.assertEqual(str(user.id), claims['sub'])
        self.assertEqual(user.role, 'patient')

    def test_rate_limit_is_committed_before_rejection(self):
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {'attempts': 31}
        request = SimpleNamespace(client=SimpleNamespace(host='127.0.0.1'))
        with patch('app.rate_limits.connect_db', return_value=connection), \
             patch.dict('os.environ', {'MEDVAULT_JWT_SECRET': KEY}), self.assertRaises(HTTPException) as result:
            enforce_auth_limits(request, 'user@example.test', 'login')
        self.assertEqual(result.exception.status_code, 429)
        self.assertIn('Retry-After', result.exception.headers)
        self.assertIsNone(connection.__exit__.call_args.args[0])


class ClinicalPolicyTests(unittest.TestCase):
    def test_only_confirmed_appointments_establish_care(self):
        for status in ('REQUESTED', 'CANCELLED', 'CONFIRMED'):
            connection = connection_mock()
            def execute(query, params):
                self.assertIn("status='CONFIRMED'", query)
                return SimpleNamespace(fetchone=lambda: {'ok': 1} if status == 'CONFIRMED' else None)
            connection.execute.side_effect = execute
            self.assertEqual(has_care_relationship(connection, uuid4(), uuid4()), status == 'CONFIRMED')

    def test_denied_relationship_blocks_record_and_prescription_writes(self):
        doctor = auth.User(id=uuid4(), email='doctor@example.test', role='doctor')
        for module, call in (
            (records, lambda: records.create_record(uuid4(), records.RecordCreate(), doctor, Response())),
            (prescriptions, lambda: prescriptions.create_prescription(
                prescriptions.PrescriptionCreate(patient_id=uuid4(), medication='demo'), doctor, Response())),
        ):
            connection = connection_mock()
            with patch.object(module, 'connect_db', return_value=connection), \
                 patch.object(module, 'has_care_relationship', return_value=False), self.assertRaises(HTTPException) as result:
                call()
            self.assertEqual(result.exception.status_code, 403)
            connection.execute.assert_not_called()

    def test_denied_relationship_blocks_lab_download(self):
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {
            'patient_id': uuid4(), 'uploader_id': uuid4()}
        doctor = auth.User(id=uuid4(), email='doctor@example.test', role='doctor')
        with patch.object(labs, 'connect_db', return_value=connection), \
             patch.object(labs, 'has_care_relationship', return_value=False), self.assertRaises(HTTPException) as result:
            labs.download_lab_report(uuid4(), doctor, Response())
        self.assertEqual(result.exception.status_code, 404)

    def test_former_lab_uploader_cannot_retain_staff_access_as_patient(self):
        patient = auth.User(id=uuid4(), email='patient@example.test', role='patient')
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {
            'patient_id': uuid4(), 'uploader_id': patient.id}
        with patch.object(labs, 'connect_db', return_value=connection), self.assertRaises(HTTPException) as result:
            labs.download_lab_report(uuid4(), patient, Response())
        self.assertEqual(result.exception.status_code, 404)


class UploadLimitTests(unittest.IsolatedAsyncioTestCase):
    async def test_declared_and_chunked_oversize_rejected_before_parser(self):
        for headers, chunks in (
            ([(b'content-length', str(MAX_REQUEST_BYTES + 1).encode())], [b'x']),
            ([], [b'x' * MAX_REQUEST_BYTES, b'y']),
        ):
            called = []
            async def inner(scope, receive, send):
                called.append(True)
            middleware = UploadLimitsMiddleware(inner)
            messages = await asgi_request(middleware, '/api/v1/labs/upload', chunks, headers)
            self.assertEqual(messages[0]['status'], 413)
            self.assertFalse(called)
            self.assertEqual(middleware.active, 0)

    async def test_valid_chunks_replayed_without_data_loss(self):
        collected = []
        async def inner(scope, receive, send):
            collected.append((await receive())['body'])
        middleware = UploadLimitsMiddleware(inner)
        await asgi_request(middleware, '/api/v1/labs/upload', [b'ab', b'cd'])
        self.assertEqual(collected, [b'abcd'])
        self.assertEqual(middleware.active, 0)

    async def test_upload_capacity_is_bounded_and_released(self):
        admitted = asyncio.Queue()
        release = asyncio.Event()
        async def inner(scope, receive, send):
            await admitted.put(True)
            await release.wait()
        middleware = UploadLimitsMiddleware(inner)
        first = asyncio.create_task(asgi_request(middleware, '/api/v1/labs/upload'))
        await admitted.get()
        second = asyncio.create_task(asgi_request(middleware, '/api/v1/labs/upload'))
        await admitted.get()
        try:
            messages = await asgi_request(middleware, '/api/v1/labs/upload')
            self.assertEqual(messages[0]['status'], 429)
        finally:
            release.set()
            await asyncio.gather(first, second)
        self.assertEqual(middleware.active, 0)

    async def test_body_read_timeout_releases_capacity(self):
        original_timeout = asyncio.timeout
        async def receive():
            await asyncio.sleep(1)
        messages = []
        async def send(message):
            messages.append(message)
        middleware = UploadLimitsMiddleware(None)
        with patch('app.request_limits.asyncio.timeout', side_effect=lambda _: original_timeout(0.001)):
            await middleware({'type': 'http', 'path': '/api/v1/labs/upload', 'headers': []}, receive, send)
        self.assertEqual(messages[0]['status'], 408)
        self.assertEqual(middleware.active, 0)


class MigrationAndDocsTests(unittest.TestCase):
    def test_existing_database_does_not_reseed_known_password_accounts(self):
        from app import init_db
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {'name': 'users'}
        with patch.object(init_db, 'connect_db', return_value=connection), \
             patch.object(init_db, 'check_legacy_data'), patch.object(init_db, 'hash_password') as hash_password, \
             patch('builtins.print'):
            init_db.main()
        hash_password.assert_not_called()
        queries = [call.args[0] for call in connection.execute.call_args_list]
        self.assertFalse(any('INSERT INTO users' in query for query in queries))
        self.assertTrue(any('login_enabled BOOLEAN NOT NULL DEFAULT FALSE' in query for query in queries))

    def test_clean_database_seeds_demo_accounts(self):
        from app import init_db
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {'name': None, 'id': uuid4()}
        with patch.object(init_db, 'connect_db', return_value=connection), \
             patch.object(init_db, 'check_legacy_data'), patch.object(init_db, 'hash_password', return_value='hash') as hash_password, \
             patch('builtins.print'):
            init_db.main()
        self.assertEqual(hash_password.call_count, len(init_db.DEMO_ACCOUNTS))

    def test_failed_preflight_prevents_schema_changes(self):
        from app import init_db
        connection = connection_mock()
        with patch.object(init_db, 'connect_db', return_value=connection), \
             patch.object(init_db, 'check_legacy_data', side_effect=RuntimeError('invalid legacy status')):
            with self.assertRaisesRegex(RuntimeError, 'invalid legacy status'):
                init_db.main()
        connection.execute.assert_not_called()
        self.assertIs(connection.__exit__.call_args.args[0], RuntimeError)

    def test_invalid_legacy_values_block_migration_with_identifiers(self):
        connection = connection_mock()
        connection.execute.return_value.fetchone.return_value = {'name': 'existing_table'}
        connection.execute.return_value.fetchall.return_value = [{'id': 'review-me', 'value': 'invalid'}]
        with self.assertRaisesRegex(RuntimeError, 'review-me'):
            check_legacy_data(connection)

    def test_review_requires_strong_reset_and_invalidates_tokens(self):
        connection = connection_mock()
        with self.assertRaises(ValueError):
            reset_reviewed_account(connection, uuid4(), 'admin', 'short')
        connection.execute.assert_not_called()
        with patch('app.manage_accounts.hash_password', return_value='new-hash'):
            reset_reviewed_account(connection, uuid4(), 'patient', 'long-password-123')
        query = connection.execute.call_args_list[0].args[0]
        self.assertIn('token_version=token_version+1', query)
        self.assertIn('login_enabled=TRUE', query)

    def test_report_recovery_is_bounded_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'export'
            source.mkdir()
            target = Path(directory) / 'uploads'
            report_id = uuid4()
            (source / 'legacy.pdf').write_bytes(b'%PDF-demo')
            row = {'id': report_id, 'file_path': '/old/legacy.pdf'}
            result = recover_report(row, source, '/old', target)
            self.assertEqual(result.read_bytes(), b'%PDF-demo')
            self.assertEqual(result, recover_report(row, source, '/old', target))
            for path in ('/old/../escape.pdf', '/outside/secret.pdf'):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    recover_report({**row, 'file_path': path}, source, '/old', target)
            (source / 'bad.pdf').write_bytes(b'<script>demo</script>')
            with self.assertRaises(ValueError):
                recover_report({**row, 'file_path': '/old/bad.pdf'}, source, '/old', target)

    def test_swagger_initializer_nonce_matches_policy_and_changes(self):
        first, second = documentation(), documentation()
        import re
        nonce = re.search(rb'<script nonce="([^"]+)"', first.body).group(1).decode()
        self.assertIn(f"'nonce-{nonce}'", first.headers['Content-Security-Policy'])
        self.assertNotIn(nonce.encode(), second.body)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", first.headers['Content-Security-Policy'])

    def test_portal_retains_strict_policy(self):
        # Use /openapi.json: no database calls or filesystem transport extensions.
        messages = asyncio.run(asgi_request(app, '/openapi.json'))
        headers = dict(messages[0]['headers'])
        policy = headers[b'content-security-policy'].decode()
        self.assertNotIn('cdn.jsdelivr.net', policy)
        self.assertNotIn('unsafe-inline', policy)


if __name__ == '__main__':
    unittest.main()
