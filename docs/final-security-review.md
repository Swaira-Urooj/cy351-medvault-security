# Final security review and exact fix map

Reviewed 17 December 2026. Vulnerable baseline: `8ee2b549dab0434075be296a4593c6ee9ce34f64` on `vulnerable`. Hardened target: the current working directory. Existing uncommitted work was preserved. The vulnerable branch and preserved evidence snapshots were not edited.

The eleven findings below are the actual Phase 2 inventory, including `VULN-XSS` as the eleventh ID. Source review covers the corresponding implementations; the verification section records exactly which tests were executed. It does not represent a fresh replay of every historical exploit.

## Exact fixes for the eleven findings

All locations below are relative to the repository root. Function names remain useful if line numbers move.

| Finding | Vulnerable implementation | Hardened implementation and reason |
| --- | --- | --- |
| VULN-01, SQL injection | `app/auth.py::login`, `app/appointments.py::search_appointments`, `app/records.py::search_records` interpolate request text into SQL. | [auth.py:113](../app/auth.py#L113), [appointments.py:94](../app/appointments.py#L94), [records.py:43](../app/records.py#L43): queries bind email/search values using `%s` parameters. Dynamic appointment scope columns come only from `_scope`'s fixed choices. Validation is additional protection; parameter binding is the query boundary. |
| VULN-02, MD5 passwords | `app/auth.py::hash_password` generates an unsalted MD5 digest. | [auth.py:22](../app/auth.py#L22), [auth.py:71](../app/auth.py#L71): Argon2id hashing with time cost 3, memory 65536 KiB and parallelism 2. [init_db.py:37](../app/init_db.py#L37) quarantines existing accounts on first upgrade; `manage_accounts.reset_reviewed_account` replaces reviewed hashes and increments token versions. Compatibility MD5 verification remains for controlled legacy handling; it is not used to create new passwords. |
| VULN-03, object authorization | Appointment detail, patient records and lab download routes accept a target ID without ownership checks. | [appointments.py:43](../app/appointments.py#L43) and `get_appointment` scope by the authenticated patient's/doctor's ID; [records.py:21](../app/records.py#L21) applies patient self-access, admin access or doctor care relationships; [labs.py:64](../app/labs.py#L64) scopes downloads. [clinical_access.py:7](../app/clinical_access.py#L7) requires a CONFIRMED booking. |
| VULN-04, JWT validation | `current_user` allows a broad algorithm set, omits issuer/audience requirements and trusts a token role. | [auth.py:144](../app/auth.py#L144): `_decode_token` permits HS256 only, verifies issuer/audience and requires `sub`, `iss`, `aud`, `iat`, `exp`, `jti`, `ver`. `current_user` reads the current role, enabled state and token version from the database and checks revocation. Logout retains revocations through expiry plus the 30-second leeway. The old code mentioning `none` does not by itself prove that the JWT library accepted unsigned tokens. |
| VULN-05, function authorization | Appointment confirmation and administrative/clinical actions lack the required role gates. | [auth.py:177](../app/auth.py#L177) provides `current_admin`; [admin.py:12](../app/admin.py#L12) applies it to administration. [appointments.py:121](../app/appointments.py#L121) requires the assigned doctor and REQUESTED state to confirm. Records/prescriptions require doctors with confirmed care; uploads require lab staff; dispensing requires lab staff/admin; audit access requires admin. |
| VULN-06, mass assignment | Public registration accepts `details.role`; profile editing accepts a raw dictionary including role. | [auth.py:39](../app/auth.py#L39) and `ProfileUpdate` use `ConfigDict(extra="forbid")`. Registration has no role field and inserts the SQL literal `'patient'`; profile updates expose only display_name. [admin.py:14](../app/admin.py#L14) restricts deliberate role updates to allowed roles behind the admin dependency and invalidates previous token versions. |
| VULN-07, enumeration | Login returns separate account-not-found and incorrect-password details. | [auth.py:86](../app/auth.py#L86) supplies one 401 response. [auth.py:122](../app/auth.py#L122) performs dummy Argon2 verification for missing/disabled accounts. Registration returns the same 202 response for new/duplicate addresses and hashes in both paths. [rate_limits.py:15](../app/rate_limits.py#L15) adds shared account/client limits. These controls reduce signals without promising constant-time network responses. |
| VULN-08, hash exposure | Identity endpoints and user lists select and return password_hash; account lists are available to ordinary authenticated users. | [auth.py:57](../app/auth.py#L57) defines a safe `User` model; identity/profile responses serialize only that model. `list_users` and [admin.py:20](../app/admin.py#L20) select id/email/role/display_name only and require admin. Password hashes remain internal. |
| VULN-09, signing secret | `signing_key` silently falls back to a known hardcoded key. | [auth.py:64](../app/auth.py#L64) requires an environment key of at least 32 UTF-8 bytes and fails authentication with 503 otherwise. `compose.yaml` requires configuration. There is no fallback secret; the guard executes when authentication is used, not at process startup. |
| VULN-10, configuration/errors | `app/main.py` permits wildcard CORS with credentials and returns exception details. | [main.py:28](../app/main.py#L28) reads an explicit origin allowlist, disables CORS credentials and restricts methods/headers. [main.py:114](../app/main.py#L114) returns a generic unexpected-error response. API responses receive no-store and browser security headers. CORS supplements authorization and does not restrict non-browser callers. |
| VULN-XSS, stored script rendering | `appointmentRow` and `renderDetails` construct HTML containing stored notes; tokens are persisted in localStorage. | [portal.js:106](../app/frontend/assets/portal.js#L106) constructs DOM nodes with textContent; `appointmentRow` and `renderDetails` append text nodes instead of parsing notes as HTML. No HTML insertion sinks or browser-storage references remain in this file. Tokens are held in the in-memory session. CSP adds another browser layer. |

## Additional code and database completion

The final review found and corrected these gaps in the hardened working directory:

- **Administrator billing:** `billing.list_invoices` now returns the clinic list for admin while retaining patient self-scope. Doctor/lab roles remain denied.
- **Past bookings:** `appointments.request_appointment` now rejects past/equal timestamps before database access. The future-date check is enforced by the server as well as the browser.
- **Upload consistency:** `labs.upload_lab_report` now cleans up the created file if writing, SQL execution, auditing or transaction commit fails. Exclusive file creation avoids overwriting an existing storage object. A process crash still cannot make filesystem and database commits atomic; operational reconciliation remains relevant.
- **Financial input:** `VoucherApply` forbids extra properties and bounds voucher-code length.
- **Database invariants:** initialization installs CHECK constraints for prescription states, invoice states, nonnegative invoice values, discount no greater than amount and voucher percentages in 0-100. Migration preflight identifies incompatible legacy rows before schema changes are committed.
- **Database tests:** `tests/test_database_integration.py` verifies initialization, idempotency, legacy quarantine, full vulnerable-schema upgrade, invalid-data refusal and concurrent invoice/voucher behavior. `compose.verify.yaml` supplies an isolated, non-published PostgreSQL service.

Upload type/size/path controls, request-body admission limits, logout revocation and memory-only tokens are also retained. These are related controls rather than additional IDs in the eleven-finding inventory. Voucher row-locking was already present in the reviewed vulnerable baseline; it is retained and tested, not presented as a newly discovered baseline vulnerability.

## Verification performed

- The complete suite passed **38 tests** using Python 3.13 in a freshly built application image: 33 offline tests and 5 real PostgreSQL integration tests.
- Real-database cases covered clean schema initialization twice, upgrade from the preserved vulnerable schema, preservation/quarantine of legacy users, rollback on inconsistent legacy data, financial/status constraint enforcement and concurrent idempotent billing operations.
- The current Dockerfile built successfully and the main hardened API started on `http://127.0.0.1:8000`.
- Normal API checks passed: health; login/profile for all six reviewed demo identities; patient self-record reads; safe admin user listing and invoice listing; logout. No passwords or tokens were printed by the checks.
- `git diff --check` passed. The vulnerable baseline remains at the commit above. Historical evidence snapshots remain unchanged.

Browser execution of stored-XSS cases, statistical timing/load measurements, malware analysis and a fresh replay of every historical exploit were not part of this verification. The source changes and tests above should be described at their actual scope.

## Main project database update

The user explicitly selected the main database for migration and asked to preserve evidence databases. Only `cy351-medvault-security-db-1` was migrated.

1. A PostgreSQL custom-format backup was checked for the users table and recorded with SHA-256. During workspace cleanup, the backup and `latest-migration.json` were moved outside the repository into `../local-only/backups/`.
2. Preflight and hardened initialization completed. All existing table row counts were preserved by the schema migration, including the three appointments.
3. An existing `evil-doctor@attacker.test` identity was left disabled. Only the six documented demo identities were reviewed against the trusted demo-role definitions and restored with new random Argon2id passwords. The missing lab demo identity was created; there are now six enabled demo identities and one disabled legacy identity.
4. The JWT signing key and legacy weak database password were rotated. `.env` was synchronized with the actual PostgreSQL password before recreating the services.
5. Reviewed demo credentials are in `../local-only/backups/reviewed-demo-accounts.json`, outside the repository. The old fresh-database demo-password table in the README does not apply to this migrated database.

The evidence databases, vulnerable branch and evidence archives were not migrated or rewritten. Existing clinical-care lifecycle, global dispensing policy and database owner/runtime-role separation remain documented coursework/deployment design boundaries.
