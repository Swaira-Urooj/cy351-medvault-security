# MedVault hardened versus vulnerable: code review

Historical review of commit `67fb9af`, before the follow-up working-tree fixes. The six prioritized gaps have since received implementation changes and 27 offline regression tests pass. See the repository README and migration guide for current behavior. Live database/browser attack verification remains pending; the findings below describe the reviewed commit.

Reviewed: 13 December 2026. Application: `cy351-medvault-security`.

Baseline: local `vulnerable` and `origin/vulnerable`, both at `8ee2b549dab0434075be296a4593c6ee9ce34f64`.
Hardened: `67fb9af6c5764c31ed6b2e7ad5b09eaeab1fb327`.

The working tree was clean during inspection. This review changes no application code or database data.

## Assessment

The hardened branch implements substantial fixes for the documented Phase 2 vulnerabilities. Its source breaks the original SQL injection, hash disclosure, password cracking, and unrestricted appointment access chain at several points. It should be described as **remediated in code, pending integration verification**, rather than fully verified secure.

Remaining concerns include incomplete account-enumeration protection, permissive clinical relationship checks, unsafe assumptions when migrating an already exploited database, and a JWT revocation expiry mismatch. There are also documentation and verification gaps.

## Phase 2 finding comparison

| Finding | Vulnerable behavior | Hardened behavior | Review result |
| --- | --- | --- | --- |
| VULN-01: SQL injection | Login interpolates email into SQL; searches also construct queries using input. | Login and searches bind values through `%s` parameters. Dynamic appointment column names come from fixed server-side choices. | Original query-injection paths addressed in source. Email validation alone is not the security boundary; parameterization is. |
| VULN-02: MD5 storage | Unsalted MD5 for all passwords. | Argon2id for new hashes, including new seed accounts; legacy MD5 verification followed by rehash on successful login. | Improved, but dormant legacy accounts retain MD5 indefinitely. |
| VULN-03: IDOR | Appointment details and lab downloads lack ownership checks; records have inadequate scope. | Patient/doctor appointment scope, patient/doctor/admin record policy, scoped lab download. | Original unrestricted access addressed; clinical relationship policy still needs tightening or explicit acceptance. |
| VULN-04: JWT validation | Broad algorithm list, no issuer/audience checks, insufficient required claims, role trusted from token. | HS256 only; issuer, audience, subject, issue time, expiry, token ID required; current role loaded from DB. | Major improvement. Merely listing `none` in old code does not by itself prove unsigned-token acceptance by the installed JWT library. |
| VULN-05: Function authorization | Authenticated users can perform privileged appointment, lab, and prescription actions. | Admin dependencies protect administration; doctors create clinical records/prescriptions; lab staff upload and dispense; confirmation requires assigned doctor. | Main missing role checks addressed. Dispensing is intentionally global for lab staff/admin; confirm this matches the course policy. |
| VULN-06: Mass assignment | Public registration accepts roles; profile updates can change roles. | Registration creates patients only; strict models reject extra fields; profile edits only display name. | Original privilege-escalation paths addressed. |
| VULN-07: Enumeration | Different errors identify unknown accounts and wrong passwords. | Both return the same login error. | Partial: timing and duplicate-registration disclosure remain. |
| VULN-08: Hash exposure | Identity and user-list APIs expose password hashes; any authenticated user can list accounts. | Safe field selection; account lists require admin. | Original hash disclosure addressed. |
| VULN-09: Signing secret | Known hardcoded fallback secret. | Environment secret required, minimum 32 UTF-8 bytes; authentication fails with 503 otherwise. | Fallback removed. This validation occurs when authentication is used, not as a process startup check. |
| VULN-10: CORS/errors | Wildcard origins with credentials and exception details returned to clients. | Origin allowlist, credentials disabled, restricted methods/headers, generic unexpected-error response, security headers. | Main controls implemented. Validation errors still use FastAPI's normal detailed 422 responses. |
| VULN-XSS | Appointment notes inserted using `innerHTML`. | DOM text rendering; no `innerHTML`, `outerHTML`, or `insertAdjacentHTML` matches found in current frontend. | Original stored-XSS rendering sink removed; browser replay still required. |
| Persistent browser bearer token | Token stored in localStorage. | Token held in page memory; no localStorage/sessionStorage references found. | Original persistent storage removed. |
| CHAIN-01 | SQL injection → hash dump → MD5 cracking → doctor login → unrestricted appointments. | Bound queries, safe user responses, stronger new hashes, current DB roles, resource scoping. | Original chain interrupted in source. Existing compromised credentials/accounts require separate cleanup. |

## Remaining findings, in priority order

### 1. High when upgrading an exploited database: attacker-created privileged accounts survive

Evidence: `app/init_db.py:28-29`, `145-154`; `app/auth.py:121-125`.

Phase 2 allowed registration/profile role escalation to valid values such as `doctor` or `admin`. Phase 3 restores a role allowlist but does not establish whether existing privileged users were legitimately authorized. Seed insertion uses `ON CONFLICT DO NOTHING`, retaining existing passwords and roles. Such an attacker account can still authenticate after upgrade; a successful login simply upgrades its password hash.

For migration from an exercised vulnerable database, inventory privileged accounts, verify them against a trusted list, remove or demote unauthorized identities, and reset compromised credentials. Use a fresh isolated database when retained Phase 2 data is unnecessary. Rotating the signing key invalidates old tokens but does not remove attacker accounts.

Separately, any existing role outside the allowlist or appointment status outside the new constraint causes initialization to fail and its transaction to roll back. Migration needs a preflight report and an explicit data-cleanup policy.

### 2. Medium: account enumeration is only partially fixed; authentication has no throttling

Evidence: `app/auth.py:101-104`, `118-120`; no application rate limiter found.

Unknown accounts short-circuit before password verification. Existing Argon2 accounts perform the expensive verification. This leaves a timing signal despite identical HTTP error bodies. Registration explicitly returns `409 Email already registered`, providing a direct account-existence signal.

A dependency-free probe executing the extracted login function with a fake database observed zero password-verification calls for unknown accounts and one for existing accounts. This establishes the different code paths; network timing was not measured.

Use a dummy Argon2 hash verification for nonexistent accounts, add account/client request throttling, and decide whether registration should disclose existing addresses. Login and registration can also impose substantial hashing load without request controls.

### 3. Medium, dependent on intended clinical policy: any appointment grants enduring clinical access

Evidence: `app/records.py:20-24`, `67`; `app/labs.py:65`; `app/prescriptions.py:27`.

Doctor-patient relationship checks ask only whether an appointment row exists. Requested, cancelled, past, and confirmed appointments all qualify. Once related, a doctor can read all that patient's medical records, download that patient's lab reports, and create records/prescriptions. Cancelling the appointment does not end the relationship.

A probe executing the extracted record-access helper with a cancelled-only relationship returned `True`. This is not arbitrary access to every patient: it still requires a matching appointment. Whether historical treating doctors should retain access is a policy decision, but requested/cancelled bookings should not implicitly establish an unlimited relationship without documenting that decision.

Define an explicit care-assignment policy and use a shared authorization helper across records, labs, and prescriptions. Record search is also inconsistent: it only returns records authored by the doctor, while patient-specific access returns every record for a related patient.

### 4. Medium: logout revocation ends before JWT acceptance ends

Evidence: `app/auth.py:142`, `159`, `198-201`.

JWT decoding permits 30 seconds of clock leeway after `exp`. Revocation lookup ignores entries once their stored expiry is in the past, and cleanup deletes them at that time. Consequently, a logged-out token can become acceptable again between nominal expiry and the end of the 30-second leeway window.

Keep revocation entries effective through the decoder's full acceptance window, or align expiry acceptance and revocation policy. Verify with a signed token whose nominal expiry is a few seconds in the past and which has a corresponding revocation row. This finding is from source analysis, not a live token replay.

### 5. Medium availability gap: upload size checking occurs after multipart processing

Evidence: `app/labs.py:20`, `26-29`; `compose.yaml` provides `/tmp` as a 16 MB tmpfs.

Reading at most 5 MB plus one byte bounds the endpoint's buffer and prevents oversized files from reaching permanent report storage. It does not establish a total incoming request limit before the framework parses/spools uploaded multipart files. Concurrent uploads can pressure the small temporary filesystem, and signature prefixes do not prove a complete valid or benign document.

Add an ingress/request-body limit and concurrency controls; test oversize and simultaneous uploads. Keep the existing signature checks, but describe them accurately as prefix validation rather than full document validation. Malware scanning is already explicitly outside the documented coursework scope.

### 6. Functional regression: CSP conflicts with the advertised Swagger UI

Evidence: `app/main.py:22`, `43`; `README.md:77`; `app/frontend/index.html:18`.

The app exposes FastAPI's default `/docs`, while the global CSP allows only same-origin scripts/styles and disallows inline scripts. Default Swagger UI uses externally hosted assets and inline initialization, so the policy is incompatible with it. The portal links to this page.

Self-host Swagger assets and use a nonce/hash for initialization, or provide a narrowly scoped documentation-page policy. Keep the portal policy strict. Browser confirmation is still required.

### 7. Verification and documentation are incomplete

Evidence: `README.md:164`, `.dockerignore`, `Dockerfile`; `docs/threat-model.md`.

The README advertises `python -m unittest discover -s tests -v`, but no `tests` directory is tracked or present. The image copies only `app/`, and `.dockerignore` excludes other content, so adding local tests alone would not make that container command valid.

The threat model still describes Phase 1, a 15-minute token, and absent server-side revocation. Current tokens last 30 minutes and use a revocation table. The README also retains a current-branch description stating it contains the vulnerable version. Update these documents and add meaningful attack-replay tests with an isolated database.

## Other behavior to verify

- Booking accepts timezone-aware dates but does not enforce a future time on the server; the frontend does. Direct API calls can book past appointments.
- Admin invoice listing is permitted by the role gate, but the SQL still filters by the admin's own patient ID. It does not provide a global billing list.
- New hashes use Argon2id, but legacy hashes are not upgraded until successful login. Define a reset/retirement deadline if weak legacy hashes must be eliminated.
- Existing Phase 2 lab paths and files need migration into the new persistent upload directory. A valid old database path outside that directory will now be rejected.
- Browser sign-out clears local state immediately and suppresses server logout failures. Server revocation is therefore best effort from the UI when connectivity fails.
- The application connects using the PostgreSQL role configured as `POSTGRES_USER`. Separate schema-owner and restricted runtime roles would provide a stronger database boundary.

## Verification performed and limits

- Compared all changed backend modules, frontend rendering/session code, initialization, container configuration, and security notes against the vulnerable branch and findings log.
- All 11 backend Python files compiled successfully in memory; no bytecode files were written.
- Executed two extracted-function probes using fake database objects: login verification-path difference and cancelled-appointment record access. These are narrow source-behavior checks, not integration tests.
- Confirmed no tracked/local tests directory and no persistent-browser-storage or HTML insertion references in the current frontend.
- Docker CLI is installed, but the Docker Desktop Linux engine pipe is absent. No running application/container was available for testing.
- Local Python lacks FastAPI, psycopg, PyJWT, and argon2. No dependencies were installed, no schema changes were run, and no application endpoints or browser attacks were replayed.
- No dependency advisory audit was performed. Dependency versions being pinned does not establish their security status.

## Required Phase 3 evidence before claiming verified fixes

Use a disposable test database, including a second copy representing an already exercised Phase 2 database. Record actual status codes and response bodies for the original attack cases and successful normal workflows.

1. Replay login/search SQL injection and registration/profile role injection.
2. Check unsigned, wrong-algorithm, wrong-key, missing-claim, wrong-issuer/audience, expired, and revoked tokens, including the expiry/leeway boundary.
3. Run cross-patient and cross-doctor appointment/record/lab access and every privileged operation under each role.
4. Test requested/cancelled clinical relationships, unauthorized historical accounts, and migration with invalid old role/status values.
5. Replay stored-XSS notes in list/detail views; inspect browser storage and verify Swagger under CSP.
6. Test valid, spoofed, oversized, traversal-named, and concurrent uploads; verify old-report migration.
7. Verify password migration, clean initialization, safe API responses, billing/voucher concurrency, and CORS preflight from approved and unapproved origins.

Until these are recorded, retain the distinction between implementation evidence and demonstrated remediation.
