# MedVault — hardened version

CY-351 Web Application Security, Fall 2026. FastAPI/PostgreSQL healthcare portal with patient, doctor, lab staff, and admin roles.

Team: Swaira Urooj (231264), Waqar UL Hassan (231270), Qasim Akbar (231300), Asad Muhammad (231278).

The `vulnerable` branch preserves the Phase 2 application with 11 documented findings and CHAIN-01. This `hardened` branch implements remediation. Implementation and offline regression results do not replace live before/after attack evidence.

## Clean local setup (PowerShell)

Run from this repository. Docker Desktop must be running.

```powershell
$jwtSecret = python -c "import secrets; print(secrets.token_urlsafe(48))"
$dbSecret = python -c "import secrets; print(secrets.token_urlsafe(32))"
@("MEDVAULT_JWT_SECRET=$jwtSecret", "MEDVAULT_DB_PASSWORD=$dbSecret", "MEDVAULT_ALLOWED_ORIGINS=http://localhost:8000,http://127.0.0.1:8000") | Set-Content -LiteralPath .env -Encoding ascii
docker compose up -d db
docker compose build api
docker compose run --rm -T api python -m app.init_db
docker compose up -d api
```

Do not overwrite an existing `.env` when retaining an existing database: changing POSTGRES_PASSWORD does not update the password inside an initialized PostgreSQL volume. Keep the original DB password or deliberately rotate it using PostgreSQL. Use a separately generated JWT key for each test environment.

Open http://localhost:8000 and http://localhost:8000/docs. Swagger has a page-specific CSP, pinned CDN assets, and a fresh nonce for its initializer. It requires network access to jsDelivr; the portal does not. Swagger does not persist authorization.

Use a separate Compose project and database for vulnerable demonstrations. Branch switching alone does not rebuild an image. Never connect the vulnerable application to a hardened test database.

## New-database demo accounts

| Email | Role | Password |
| --- | --- | --- |
| patient1@example.test | patient | patient123 |
| patient2@example.test | patient | patient456 |
| doctor1@example.test | doctor | doctor123 |
| doctor2@example.test | doctor | doctor456 |
| lab1@example.test | lab_staff | labdemo123 |
| admin@example.test | admin | admin123 |

These intentionally convenient credentials apply only to newly seeded coursework databases. Public registration requires 12–128 characters. Existing databases are never reseeded with missing demo accounts, and existing accounts are never silently reset to demo passwords. Upgraded accounts require operator review and new passwords.

## Upgrading an existing Phase 2 / earlier hardened database

See [migration instructions](docs/database-migration.md) first. Back up the database and export recoverable lab files before replacing the old container. Old `/tmp` uploads may otherwise be lost.

```powershell
docker compose stop api
docker compose build api
docker compose run --rm -T api python -m app.migration_checks
docker compose run --rm -T api python -m app.init_db
docker compose run --rm -T api python -m app.manage_accounts
```

Preflight lists invalid roles/statuses and privileged accounts for review. Invalid values block migration without committing schema changes. Valid privileged roles are still untrusted. The first upgrade adding `login_enabled` disables **all existing accounts**, including demo identities; repeated initialization preserves their review state. Review identity/role against a trusted list and reset each legitimate account using its UUID:

```powershell
docker compose run --rm api python -m app.manage_accounts --user-id <reviewed-user-uuid> --role patient
```

Use the appropriate reviewed role. The interactive command prompts twice for a new 12–128 character password, rehashes it with Argon2id, enables the account, and invalidates its previous tokens. Leave attack-created accounts disabled. New tokens require an account-version claim; tokens from earlier releases fail validation. Rotate the JWT secret after an exposed key, then recreate the API container.

Recover old reports using the documented export/import process before claiming migration success. Start the API only after schema initialization and identity review:

```powershell
docker compose up -d api
```

## Authorization and authentication behavior

- Registration always creates a patient. Both new and duplicate registration return HTTP 202 and the same message; duplicates never change existing credentials or roles. Sign in separately after registration.
- Unknown, disabled, and wrong-password accounts receive the same login error. Unknown/disabled accounts perform dummy Argon2 verification.
- Login and registration each allow 10 attempts per normalized email and 30 per direct client IP per five-minute fixed window, counting successful and failed attempts. Counters are atomic and shared in PostgreSQL; HTTP 429 includes Retry-After. A window boundary can allow two consecutive bursts. Shared IPs can throttle legitimate users; distributed guessing needs stronger infrastructure controls.
- The supplied single-worker Uvicorn command ignores forwarded headers. Behind a proxy, configure trusted client identity before deployment; otherwise clients share the proxy IP limit. Do not enable arbitrary forwarded headers.
- HS256 JWTs last 30 minutes, with 30 seconds of clock tolerance. Revocations cover the complete tolerance interval; account password resets/role changes invalidate previous token versions.
- Only a **CONFIRMED** appointment establishes doctor clinical access. REQUESTED/CANCELLED appointments do not. Access remains while at least one confirmed booking exists, including historical confirmed bookings; there is no encounter-completion/care-team lifecycle yet.
- The same relationship governs record reads/searches/writes, lab downloads, and prescription creation. Appointment list/detail access still lets assigned doctors review unconfirmed bookings so they can confirm them.
- Patients access their own resources; admins have explicit administrative access. Lab staff upload reports and may dispense prescriptions globally in this demo.

## Upload controls

PDF/PNG/JPEG signatures, 5 MiB file maximum, generated storage names, and authorized downloads are enforced. Before multipart parsing, upload requests are buffered up to 6 MiB including overhead, limited to two simultaneous uploads per API worker, with a 30-second body-read deadline. Oversized declared or chunked bodies receive 413, capacity overflow 429, and timed-out bodies 408. The image runs one worker and has a 16 MiB temporary filesystem; revisit capacity limits before increasing worker count.

Prefix checks do not prove complete document validity or absence of malware. Malware scanning/CDR remains outside coursework scope. Reports are downloaded as attachments and the upload directory is not served as static content.

## Regression tests (no live database)

Tests are included in the API image and use mocked database responses. They exercise authentication behavior, strict request models, JWT claim/revocation boundaries, clinical policy, upload limits, migration preflight/reset/recovery, and documentation CSP. They never connect to a real database or generate Phase 3 attack evidence.

```powershell
docker compose build api
docker compose run --rm --no-deps -T api python -m unittest discover -s tests -v
```

For a local Python environment, select Python 3.13 (matching the image) before running these commands:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Latest verification (17 December 2026): **38 tests passed on Python 3.13**, including 33 offline checks and 5 real PostgreSQL integration cases. The Dockerfile built successfully. The main database was backed up and migrated, and normal API checks passed for all six reviewed demo identities. See the [exact fix map and verification record](docs/final-security-review.md).

The isolated suite covers clean initialization, vulnerable-schema upgrade, account quarantine, invalid-data refusal, database constraints and concurrent billing. Browser XSS/CSP replay, concurrent upload load, timing analysis, shared-IP throttling behavior and report-file recovery remain separate verification tasks.

### Isolated PostgreSQL integration suite

Point `MEDVAULT_LEGACY_SOURCE` to a separate checkout or preserved snapshot of the vulnerable source. This suite creates and removes only its own randomly named databases in a separate, temporary PostgreSQL service. No ports are published and the existing main/evidence databases are not used.

```powershell
$env:MEDVAULT_VERIFY_DB_PASSWORD = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:MEDVAULT_VERIFY_JWT_SECRET = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:MEDVAULT_LEGACY_SOURCE = 'C:/path/to/vulnerable-checkout'
docker compose -p medvault-final-verify -f compose.verify.yaml run --build --rm verify
docker compose -p medvault-final-verify -f compose.verify.yaml down
```

After migration of this machine's main project database, reviewed demo passwords and backups are kept outside the repository in `../local-only/backups/`. The fresh-database password table above is not the credential source for the migrated database. Keep local credentials and database exports out of commits.

## Documentation and scope

- [Phase reports and scope documents](docs/reports/README.md)
- [Before/after evidence and historical source manifests](docs/evidence/README.md)
- [Exact fixes and final verification record](docs/final-security-review.md)
- [Phase 2 findings and historical evidence](docs/findings-log.md)
- [Current threat model](docs/threat-model.md)
- [Controls, trade-offs, and preliminary CP mapping](docs/phase-3-security-notes.md)
- [Database and report-file migration](docs/database-migration.md)

Local coursework demo only. MFA, enterprise identity management, malware scanning, encryption at rest, a secrets vault, and formal healthcare compliance are not implemented. Do not expose demo credentials beyond an isolated test environment.

Stop services with `docker compose down`; retained volumes are not removed.
