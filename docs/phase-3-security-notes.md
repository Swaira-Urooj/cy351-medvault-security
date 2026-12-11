# MedVault Phase 3 — Security implementation notes

## Vulnerability-to-control mapping

| Phase 2 finding | Phase 3 control | Verification still required |
|---|---|---|
| SQL injection in login and search | Parameterized SQL statements | Replay quote/tautology payloads and confirm no authentication bypass or query manipulation |
| MD5 password storage | Argon2id for new hashes; successful-login migration for legacy MD5 | Inspect stored hash prefix after login; verify wrong password fails |
| Appointment IDOR | Patient/doctor ownership scope; admin-only global listing | Try another patient's/doctor's appointment ID |
| JWT algorithm/claim confusion | HS256 allowlist, issuer/audience and required-claim validation; role fetched from DB | Tamper algorithm, role, issuer, audience, expiry and signature |
| Broken function-level authorization | Explicit role checks on admin, appointment, record, lab and prescription operations | Run each restricted action as every non-authorized role |
| Registration/profile mass assignment | Registration has no role field; strict profile model | Submit role/admin/extra fields and expect validation rejection |
| User enumeration | Same login error for unknown email and wrong password | Compare response status/body for both cases |
| Password hash exposure | Profile/user responses omit password_hash; admin list omits hashes | Inspect all user-facing API responses |
| Hardcoded JWT fallback | Secret required from environment; minimum 32 bytes | Start without secret and confirm authentication fails closed |
| Wildcard CORS/verbose errors | Explicit origin allowlist, restricted methods/headers, generic errors | Test disallowed Origin and force an unexpected exception |
| Stored XSS | DOM APIs with textContent; no innerHTML rendering | Submit script-like notes and confirm rendered as inert text |
| Bearer token in localStorage | Token held only in page memory | Inspect browser storage and verify no token is persisted |
| Lab upload/download controls | Type signature + size checks, random path, scoped downloads | Test spoofed MIME, oversized file, traversal filename and cross-user download |

## Security trade-offs

1. **Shorter JWT lifetime (30 minutes):** reduces the exposure window for a stolen token, but users may need to sign in more often. Refresh-token infrastructure is outside this coursework scope.
2. **Argon2id password hashing:** substantially increases the cost of offline password cracking, but consumes more CPU/RAM during login than MD5. Parameters are configurable in `app/auth.py` and should be load-tested before real deployment.
3. **Strict role/ownership checks:** reduce data exposure and privilege escalation, but can block legitimate cross-team workflows unless explicit assignment relationships are maintained. This implementation uses appointment assignment as the doctor-patient relationship.
4. **File type and 5 MB upload restrictions:** reduce common upload abuse and storage exhaustion, but prevent larger or unsupported clinical files. Production systems need malware scanning, content disarm/reconstruction, and a controlled object store.
5. **Restrictive CORS and CSP:** reduce browser-based attack surface, but require an explicit allowlist when a separately hosted frontend is introduced.

## CP / OWASP mapping (coursework mapping)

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
- [ ] All six demo roles can log in and receive the expected workspace.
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
| VULN-02 — MD5 password storage | `app/auth.py`, `app/init_db.py`, `requirements.txt` | Argon2id hashing for seeded/new passwords; legacy hash verification and upgrade on successful login |
| VULN-03 — Appointment IDOR | `app/appointments.py` | Patient/doctor scoped list, search, and detail endpoints; ownership-scoped cancellation |
| VULN-03 — Record IDOR | `app/records.py` | Patient self-access, assigned-doctor access, admin access; concealed not-found response for unauthorized access |
| VULN-03 — Lab report IDOR | `app/labs.py` | Patient, uploader, assigned doctor, or admin download access only |
| VULN-04 — Broken JWT validation | `app/auth.py` | HS256 only; required claims; issuer/audience verification; role read from database |
| VULN-05 — Function-level authorization | `app/admin.py`, `app/appointments.py`, `app/records.py`, `app/labs.py`, `app/prescriptions.py`, `app/billing.py` | Explicit role checks for admin, doctor, lab staff, and patient operations |
| VULN-06 — Mass assignment | `app/auth.py`, `app/appointments.py`, `app/admin.py`, `app/records.py`, `app/prescriptions.py` | Strict Pydantic request models; role is not accepted during public registration/profile updates |
| VULN-07 — User enumeration | `app/auth.py` | Same 401 response for unknown email and incorrect password |
| VULN-08 — Password hash exposure | `app/auth.py`, `app/admin.py` | User-facing account responses select only safe profile fields |
| VULN-09 — Hardcoded JWT secret | `app/auth.py`, `compose.yaml`, `.env.example` | Secret required from environment; no fallback signing key |
| VULN-10 — Wildcard CORS and verbose errors | `app/main.py`, `compose.yaml` | Explicit origin allowlist, restricted CORS methods/headers, generic 500 response, security headers |
| VULN-XSS — Stored XSS | `app/frontend/assets/portal.js` | User-controlled notes inserted with DOM text APIs, never parsed as HTML |
| VULN-10c — Persistent browser token | `app/frontend/assets/portal.js` | Bearer token retained in page memory only; localStorage usage removed |
| CHAIN-01 — SQLi/hash crack/role abuse/IDOR chain | Files listed above | Breaks the chain at SQL query, password storage, role assignment, JWT authorization, and resource ownership layers |
