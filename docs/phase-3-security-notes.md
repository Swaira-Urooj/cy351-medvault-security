# MedVault Phase 3 — Security implementation notes

## Vulnerability-to-control mapping

| Phase 2 finding | Phase 3 control | Verification still required |
|---|---|---|
| SQL injection in login and search | Parameterized SQL statements | Replay quote/tautology payloads and confirm no authentication bypass or query manipulation |
| MD5 password storage | Argon2id for new hashes; old identities quarantined until reviewed password reset; compatibility rehash retained | Verify old identities cannot log in before review and reset hashes use Argon2id |
| Appointment IDOR | Patient/doctor ownership scope; admin-only global listing | Try another patient's/doctor's appointment ID |
| JWT algorithm/claim confusion | HS256 allowlist, issuer/audience and required-claim validation; role fetched from DB | Tamper algorithm, role, issuer, audience, expiry and signature |
| Broken function-level authorization | Explicit role checks on admin, appointment, record, lab and prescription operations | Run each restricted action as every non-authorized role |
| Registration/profile mass assignment | Registration has no role field; strict profile model | Submit role/admin/extra fields and expect validation rejection |
| User enumeration | Uniform login errors, dummy Argon2 verification, generic registration response, and shared PostgreSQL throttling | Compare response status/body for both cases |
| Password hash exposure | Profile/user responses omit password_hash; admin list omits hashes | Inspect all user-facing API responses |
| Hardcoded JWT fallback | Secret required from environment; minimum 32 bytes | Start without secret and confirm authentication fails closed |
| Wildcard CORS/verbose errors | Explicit origin allowlist, restricted methods/headers, generic errors | Test disallowed Origin and force an unexpected exception |
| Stored XSS | DOM APIs with textContent; no innerHTML rendering | Submit script-like notes and confirm rendered as inert text |
| Bearer token in localStorage | Token held only in page memory | Inspect browser storage and verify no token is persisted |
| Lab upload/download controls | Signature-prefix and 5 MiB file checks, 6 MiB pre-parser request limit, two-upload admission limit, read timeout, random path, scoped downloads | Test spoofed MIME, oversized file, traversal filename and cross-user download |

## Security trade-offs

1. **Shorter JWT lifetime (30 minutes):** reduces the exposure window for a stolen token, but users may need to sign in more often. Refresh-token infrastructure is outside this coursework scope.
2. **Argon2id password hashing:** substantially increases the cost of offline password cracking, but consumes more CPU/RAM during login than MD5. Parameters are configurable in `app/auth.py` and should be load-tested before real deployment.
3. **Strict role/ownership checks:** reduce data exposure and privilege escalation, but can block legitimate cross-team workflows unless explicit assignment relationships are maintained. Only CONFIRMED bookings establish the doctor-patient relationship; REQUESTED/CANCELLED bookings do not. Historical confirmed bookings retain access until cancelled, because a completed-encounter lifecycle is not implemented.
4. **File type and 5 MiB upload restrictions:** reduce common upload abuse and storage exhaustion, but prevent larger or unsupported clinical files. Production systems need malware scanning, content disarm/reconstruction, and a controlled object store.
5. **Restrictive CORS and CSP:** reduce browser-based attack surface, but require an explicit allowlist when a separately hosted frontend is introduced.

## Preliminary CP / OWASP mapping (confirm required CP criteria against the course rubric)

| Control | OWASP category / reference |
|---|---|
| Parameterized SQL | A03:2021 Injection |
| Argon2id, short-lived JWT, token revocation | A07:2021 Identification and Authentication Failures |
| Ownership and role checks | A01:2021 Broken Access Control |
| Strict request models and constrained DB roles/status | A04:2021 Insecure Design; A08:2021 Software and Data Integrity Failures |
| Output as text, CSP, no persistent bearer token | A03:2021 Injection; A05:2021 Security Misconfiguration |
| Upload type/size/path controls | A05:2021 Security Misconfiguration; A08:2021 Software and Data Integrity Failures |
| Generic error responses and security headers | A05:2021 Security Misconfiguration |

## Evidence checklist

- [ ] Database initialisation succeeds on a clean database.
- [ ] Database migration succeeds on a copy of the Phase 2 database.
- [ ] All six demo accounts across four roles can log in and receive the expected workspace.
- [ ] SQL injection replay fails.
- [ ] JWT tampering and expired/revoked tokens fail.
- [ ] Patient cannot access another patient's appointment, record, invoice, or lab report.
- [ ] Non-admin cannot list users, change roles, or view audit logs.
- [ ] Patient cannot create prescriptions or dispense them; non-doctor cannot create records.
- [ ] Spoofed/oversized uploads and unauthorized downloads fail.
- [ ] Stored XSS payloads display as plain text.
- [ ] No bearer token appears in localStorage/sessionStorage.
- [ ] CORS rejects an unapproved origin.

Only tick items after capturing the actual result and evidence.

## CP Mapping Table — Phase 2 finding to Phase 3 code change

| CP finding | Corrected file(s) | Implemented remediation |
|---|---|---|
| VULN-01 — Login SQL injection | `app/auth.py` | Parameterized email lookup; uniform login failure response |
| VULN-01 — Search SQL injection | `app/appointments.py`, `app/records.py` | Bound search patterns; SQL structure is selected only from fixed server-side allowlists |
| VULN-02 — MD5 password storage | `app/auth.py`, `app/init_db.py`, `requirements.txt` | Argon2id for seeded/new passwords and reviewed resets; existing accounts disabled on first schema upgrade; compatibility rehash retained |
| VULN-03 — Appointment IDOR | `app/appointments.py` | Patient/doctor scoped list, search, and detail endpoints; ownership-scoped cancellation |
| VULN-03 — Record IDOR | `app/records.py` | Patient self-access, confirmed-care doctor access, admin access; concealed not-found response for unauthorized access |
| VULN-03 — Lab report IDOR | `app/labs.py` | Patient, permitted uploader, doctor with confirmed care, or admin download access only |
| VULN-04 — Broken JWT validation | `app/auth.py` | HS256 only; required claims; issuer/audience verification; role read from database |
| VULN-05 — Function-level authorization | `app/admin.py`, `app/appointments.py`, `app/records.py`, `app/labs.py`, `app/prescriptions.py`, `app/billing.py` | Explicit role checks for admin, doctor, lab staff, and patient operations |
| VULN-06 — Mass assignment | `app/auth.py`, `app/appointments.py`, `app/admin.py`, `app/records.py`, `app/prescriptions.py` | Strict Pydantic request models; role is not accepted during public registration/profile updates |
| VULN-07 — User enumeration | `app/auth.py` | Same 401 login error, dummy Argon2 verification, generic HTTP 202 registration, and account/client fixed-window throttling |
| VULN-08 — Password hash exposure | `app/auth.py`, `app/admin.py` | User-facing account responses select only safe profile fields |
| VULN-09 — Hardcoded JWT secret | `app/auth.py`, `compose.yaml`, `.env.example` | Secret required from environment; no fallback signing key |
| VULN-10 — Wildcard CORS and verbose errors | `app/main.py`, `compose.yaml` | Explicit origin allowlist, restricted CORS methods/headers, generic 500 response, security headers |
| VULN-XSS — Stored XSS | `app/frontend/assets/portal.js` | User-controlled notes inserted with DOM text APIs, never parsed as HTML |
| VULN-10c — Persistent browser token | `app/frontend/assets/portal.js` | Bearer token retained in page memory only; localStorage usage removed |
| CHAIN-01 — SQLi/hash crack/role abuse/IDOR chain | Files listed above | Breaks the chain at SQL query, password storage, role assignment, JWT authorization, and resource ownership layers |


## Follow-up hardening before attack evidence collection

| Gap | Implementation and rationale | Verification boundary |
| --- | --- | --- |
| Compromised legacy identities | `init_db`, `migration_checks`, `manage_accounts`: invalid data preflight, one-time quarantine of all existing users, trusted role review and Argon2 password reset, account token versions | Run clean and copied-Phase-2 migrations; verify attacker accounts remain disabled |
| Cancelled/requested care | Shared `clinical_access` helper requires CONFIRMED bookings; record search uses the same relationship scope | Test records, labs, and prescriptions before confirmation, after confirmation, and after cancellation |
| Enumeration/guessing | Unknown/disabled login uses a dummy hash; registration returns identical 202; account/IP PostgreSQL counters commit independently of failed login | Offline behavior checks exist; real timing/load, shared-IP behavior, and concurrent PostgreSQL counters remain pending |
| Revocation leeway | Stored revocation deadline includes 30-second JWT tolerance; lookup honors retained revocations without dropping them at nominal token expiry | Offline signed-token boundary regression; live replay pending |
| Multipart resource use | Bound the whole request before parser entry; 6 MiB request / 5 MiB file; two admissions per single worker; 30-second body deadline | Offline declared/chunked size checks; live memory/disk/concurrency verification pending |
| Swagger CSP | Documentation-only pinned CDN sources and nonce initializer; portal remains same-origin | Offline nonce/header checks; browser rendering/CDN availability pending |

The API image now includes `tests/`; the README test command is executable without a live database. These tests mock PostgreSQL and do not establish that database constraints, migrations, or role workflows have passed integration testing. See `database-migration.md` for identity review and legacy report recovery. New claims must distinguish source changes, offline regression results, and captured attack evidence.

Registration compatibility change: new and duplicate requests both return 202 with a generic message, not account details. Sign in separately. Shared fixed-window authentication limits allow 10 attempts/account and 30/client/action in five minutes, with Retry-After on 429; boundary bursts and shared-IP denial remain documented trade-offs.

Existing hashes are not silently reset. On first upgrade all existing identities are disabled; reviewed reset replaces their hashes with Argon2id. New isolated demo databases retain convenient demo credentials. An operator's trusted-role decision cannot be automated from role strings in an already exploited database.
