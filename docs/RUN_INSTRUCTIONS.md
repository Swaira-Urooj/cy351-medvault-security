# Run the submitted versions

These PowerShell instructions use fresh, separate checkouts and Compose projects. Run them from a new parent directory, not inside an existing checkout. Existing folders with the same names should be reviewed rather than overwritten.

## 1. Obtain both release snapshots

```powershell
git clone --branch v1.0-vulnerable --single-branch https://github.com/Swaira-Urooj/cy351-medvault-security.git medvault-vulnerable
git clone --branch v2.0-hardened --single-branch https://github.com/Swaira-Urooj/cy351-medvault-security.git medvault-hardened
```

Git checks out each release tag in detached-HEAD mode. This is expected when running a fixed release snapshot.

## 2. Run the vulnerable version

```powershell
Set-Location medvault-vulnerable
if (Test-Path -LiteralPath .env) { throw 'Existing environment found; inspect it before continuing.' }
$vulnerableKey = python -c "import secrets; print(secrets.token_urlsafe(48))"
Set-Content -LiteralPath .env -Value "MEDVAULT_JWT_SECRET=$vulnerableKey" -Encoding ascii

docker compose -p medvault-vulnerable up -d db
docker compose -p medvault-vulnerable build api
docker compose -p medvault-vulnerable run --rm -T api python -m app.init_db
docker compose -p medvault-vulnerable up -d api
```

Open `http://127.0.0.1:8000` or `http://127.0.0.1:8000/docs`. Use only isolated coursework data for this intentionally vulnerable application.

After the demonstration, stop this version before starting hardened on the same port:

```powershell
docker compose -p medvault-vulnerable down
Set-Location ..
```

The command retains database volumes. Do not add `--volumes` when retaining demonstration data.

## 3. Run the hardened version

```powershell
Set-Location medvault-hardened
if (Test-Path -LiteralPath .env) { throw 'Existing environment found; inspect it before continuing.' }
$hardenedKey = python -c "import secrets; print(secrets.token_urlsafe(48))"
$hardenedDbPassword = python -c "import secrets; print(secrets.token_urlsafe(32))"
@("MEDVAULT_JWT_SECRET=$hardenedKey", "MEDVAULT_DB_PASSWORD=$hardenedDbPassword", "MEDVAULT_ALLOWED_ORIGINS=http://localhost:8000,http://127.0.0.1:8000") | Set-Content -LiteralPath .env -Encoding ascii

docker compose -p medvault-hardened up -d db
docker compose -p medvault-hardened build api
docker compose -p medvault-hardened run --rm -T api python -m app.init_db
docker compose -p medvault-hardened up -d api
```

Open the same portal/docs addresses. Repeat the representative demonstration requests using this version's own identities and resource IDs, then show the hardened responses. Independent databases generate different UUIDs.

Changing `.env` does not reset a password already stored in PostgreSQL. For an existing database, use the tagged migration instructions instead of repeating fresh setup with newly generated secrets.

## 4. Fresh-database demo accounts

| Email | Role | Fresh seed password |
| --- | --- | --- |
| patient1@example.test | patient | patient123 |
| patient2@example.test | patient | patient456 |
| doctor1@example.test | doctor | doctor123 |
| doctor2@example.test | doctor | doctor456 |
| lab1@example.test | lab_staff | labdemo123 |
| admin@example.test | admin | admin123 |

These are intentionally documented coursework seed credentials. They do not describe the reviewed/reset passwords on the author's migrated local database.

## 5. Tests and stopping

From the hardened checkout, run the offline suite:

```powershell
docker compose -p medvault-hardened run --rm --no-deps -T api python -m unittest discover -s tests -v
```

The optional PostgreSQL integration cases are skipped unless explicitly enabled. To run the full isolated suite, set:

```powershell
$env:MEDVAULT_VERIFY_DB_PASSWORD = python -c "import secrets; print(secrets.token_urlsafe(32))"
$env:MEDVAULT_VERIFY_JWT_SECRET = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:MEDVAULT_LEGACY_SOURCE = (Resolve-Path -LiteralPath '../medvault-vulnerable').Path
docker compose -p medvault-final-verify -f compose.verify.yaml run --build --rm verify
docker compose -p medvault-final-verify -f compose.verify.yaml down
```

Stop the main hardened demonstration with:

```powershell
docker compose -p medvault-hardened down
```

Version-specific details remain authoritative in each tagged README. Neither the full test suite nor the live demonstration requires merging the vulnerable and hardened branches.
