# Hardened database and report migration

Do this on a copy of the Phase 2 database first. This procedure does not execute automatically when the API starts. Keep vulnerable and hardened databases in different Compose projects/volumes.

## Preserve source data

Back up PostgreSQL before changing schema. Preserve the old DB password: setting a new environment variable does not change credentials in an existing database volume. Stop requests to the old application while taking a consistent database/file backup.

Legacy uploads live in the old API container's `/tmp/medvault-uploads`; export them **before removing/rebuilding that container**. Locate its name using `docker compose ps`. For example:

```powershell
docker compose stop api
docker cp <old-api-container>:/tmp/medvault-uploads ./legacy-uploads
```

If that directory or the old container is already gone, reports may be unrecoverable. Keep missing-file cases in the migration evidence; do not claim a successful file migration from metadata alone.

Use `pg_dump`/`pg_restore` with your local backup tooling to copy the database. Keep backups outside source control. No script here deletes the source database or source report export.

## Preflight and schema

Rebuild the hardened API image, keeping the API stopped. Then run:

```powershell
docker compose build api
docker compose run --rm -T api python -m app.migration_checks
docker compose run --rm -T api python -m app.init_db
```

Preflight is read-only and prints invalid role/status row IDs plus existing privileged identities. Invalid roles/statuses block initialization before schema changes commit. A trusted database operator must investigate and correct or quarantine those rows explicitly; scripts do not guess clinical status or privilege assignments. Rerun preflight after correction.

Initialization is transactional. Adding `login_enabled` to an old schema sets existing users to FALSE, then changes the default for future inserts to TRUE. Clean schemas create the column with TRUE from the start. Repeated initialization never enables quarantined users, resets passwords/roles, or recreates missing demo identities with known passwords. Demo seeding occurs only when the users table is first created. `token_version` prevents older token formats and prior reset sessions from being reused. Rate-limit and revocation tables are created in the same transaction.

## Review identities and reset credentials

```powershell
docker compose run --rm -T api python -m app.manage_accounts
docker compose run --rm api python -m app.manage_accounts --user-id <trusted-user-uuid> --role doctor
```

Review every existing identity against a trusted list, including demo names and all administrators; a familiar email is not proof the old password/role is safe. The reset command prompts interactively for a new 12–128 character password, sets an explicitly reviewed role, enables the identity, increments its token version, and records the operator action. It does not expose passwords as command arguments. Leave attack-created identities disabled. For lab/admin/patient identities choose their independently verified role.

For a fully compromised signing key, rotate it as well and recreate the API container. Review existing clinical/billing data separately: application hardening cannot prove historical records were not modified.

## Recover report files

Place ONLY the exported legacy upload directory in `legacy-uploads`. Mount the export read-only in the one-off migration container:

```powershell
$legacyExport = (Resolve-Path -LiteralPath .\legacy-uploads).Path
docker compose run --rm -T --volume "${legacyExport}:/legacy:ro" api python -m app.migrate_uploads --source-dir /legacy --old-root /tmp/medvault-uploads
```

`--old-root` must match the legacy path prefix stored in the copied database. Files are resolved inside `/legacy`; traversal, outside paths, missing files, unsupported signatures, files over 5 MiB, and conflicting destination content are rejected for review. Successful copies use report UUID storage names in the persistent upload volume, then update that report's path in its own database transaction. Source files are retained. A failed DB update can leave a destination copy; rerunning with identical content safely retries the update. This file/database operation is not one atomic transaction.

Inspect nonzero exit results. Reupload missing or rejected reports using authorized lab staff after initialization, preserving an audit note connecting the replacement to the original. Do not bypass the storage-root check.

## Finish and validate later

```powershell
docker compose up -d api
```

Before claiming migration success: verify reviewed accounts, disabled attacker accounts, token rejection after reset, preserved patient data, authorized recovered-file downloads, constraints, and repeated initialization. The 17 December verification covered schema initialization/upgrade, quarantine, constraints, repeated initialization and billing against isolated PostgreSQL databases. Main-database migration and reviewed-account login also passed. Legacy report-file recovery still requires a dataset containing recoverable files; the main database had no lab-report rows. See [the verification record](final-security-review.md).
