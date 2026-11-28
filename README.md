# MedVault – CY-351 Semester Project (Fall 2026)

**Course:** CY-351 – Web Application Security (NCSA)  
**Team Members**
- Swaira Urooj (231264) – [Lead / Member]
- Waqar UL Hassan (231270)
- Qasim Akbar (231300)
- Asad Muhammad (231278)

## Project Overview
MedVault is a multi-role Healthcare Clinic & Patient Records Portal built in two states:
1. **Vulnerable Version (`vulnerable` branch):** Complete working application with intentional, documented security flaws across auth, access control, API security, file uploads, and clinical business logic.
2. **Hardened Version (`hardened` branch):** Remediated version mitigating all demonstrated flaws with documented code fixes and trade-off analysis.

## Technology Stack
- **Backend:** Python (FastAPI) REST API (`/api/v1`)
- **Database:** PostgreSQL
- **Frontend:** HTML5 + Tailwind CSS + Vanilla JS
- **Containerization:** Docker Compose

## Branch Strategy
- `main`: Project documentation, scope pack, and setup guides.
- `vulnerable`: Phase 1–2 implementation (`v1.0-vulnerable`).
- `hardened`: Phase 3–4 remediated implementation (`v2.0-hardened`).

## Run the Phase 1 skeleton locally

Start Docker Desktop with Linux containers, or use Docker Engine with the Docker Compose plugin. From the repository root on the `vulnerable` branch, run:

```powershell
docker compose up --build -d
Invoke-RestMethod http://127.0.0.1:8000/health | ConvertTo-Json -Compress
```

Once the API is ready, `/health` runs a PostgreSQL query and returns HTTP `200` with `{"status":"ok"}`. If PostgreSQL is unavailable, it returns HTTP `503` with `{"status":"unavailable"}`. The API listens on the local machine, and PostgreSQL is reachable through the Compose network.

To check how the API behaves during a database outage and recovery, run:

```powershell
docker compose stop db
curl.exe -i http://127.0.0.1:8000/health
docker compose start --wait db
curl.exe -i http://127.0.0.1:8000/health
```

The first request should return `503` and the second should return `200`. Run `docker compose down` to stop both services. The named volume preserves PostgreSQL data between runs.

### Set up and try authentication

Generate a local signing key once and keep it in the Git-ignored `.env` file. Run this from the repository root in PowerShell:

```powershell
if (-not (Test-Path -LiteralPath .env) -or
    -not (Select-String -LiteralPath .env -Pattern '^MEDVAULT_JWT_SECRET=' -Quiet)) {
    $medvaultKeyBytes = New-Object byte[] 32
    $medvaultKeyGenerator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $medvaultKeyGenerator.GetBytes($medvaultKeyBytes)
    $medvaultKeyGenerator.Dispose()
    $medvaultKey = [BitConverter]::ToString($medvaultKeyBytes).Replace('-', '')
    Add-Content -LiteralPath .env -Value "MEDVAULT_JWT_SECRET=$medvaultKey" -Encoding ascii
}

docker compose up --build -d
docker compose run --rm -T api python -m app.init_db
```

The setup command creates the `users` and `appointments` tables. It works with an existing PostgreSQL volume, so run it again after updating from the authentication increment. It creates two Patient and two Doctor demo accounts and prints a random password for each newly created account. Save the demo passwords locally when they are displayed. Running the command again preserves existing accounts, passwords, and appointments.

Run the following block with `patient1@example.test`, then repeat with `doctor1@example.test` and its own password:

```powershell
$medvaultEmail = Read-Host 'Demo email'
$medvaultPassword = Read-Host 'Demo password' -AsSecureString
$medvaultLogin = Invoke-RestMethod -Method Post `
    -Uri http://127.0.0.1:8000/api/v1/auth/login -ContentType 'application/json' `
    -Body (@{
        email = $medvaultEmail
        password = [System.Net.NetworkCredential]::new('', $medvaultPassword).Password
    } | ConvertTo-Json)

Invoke-RestMethod http://127.0.0.1:8000/api/v1/auth/me `
    -Headers @{ Authorization = "Bearer $($medvaultLogin.access_token)" }
```

`/auth/me` returns the signed-in account's `id`, `email`, and `role`. The access token lasts 15 minutes. The [Phase 1 attack-surface map and threat model](docs/threat-model.md) describe the routes and their current controls.

### Try the appointment workflow

#### Browser portal

Open [MedVault](http://127.0.0.1:8000/) after building and running database setup. If you already seeded the accounts, rerun the setup command after rebuilding to add display names and appointment indexes. Your existing passwords and bookings are preserved.

1. Sign in as `patient1@example.test`. Request an appointment, choose **Dr. Sara Ahmed**, and select a future date and time. The request appears under **My appointments**.
2. Sign out and sign in as `doctor1@example.test`. Review the assigned request and select **Confirm appointment**.
3. Return to the first patient's account and check that the appointment now shows **Confirmed**.
4. Repeat with `patient2@example.test` and **Dr. Hamza Ali** (`doctor2@example.test`). Each account sees the appointments scoped to it. Use **Refresh** to load changes made in another browser session.

The portal keeps the bearer token in page memory. Signing out or reloading takes you back to the sign-in form. For further phases, the portal lives under `app/frontend` and uses the existing versioned REST API.

#### PowerShell and API

After logging in as `patient1@example.test` with the block above, save that account's token in `$patientHeaders`. Then rerun the login block as `doctor1@example.test` and save its token in `$doctorHeaders`.

```powershell
# Run after the patient login.
$patientHeaders = @{ Authorization = "Bearer $($medvaultLogin.access_token)" }

# Run after the doctor login.
$doctorHeaders = @{ Authorization = "Bearer $($medvaultLogin.access_token)" }
```

Use the doctor's ID from `/auth/me` to request an appointment and confirm it:

```powershell
$medvaultApi = 'http://127.0.0.1:8000/api/v1'
$doctor = Invoke-RestMethod "$medvaultApi/auth/me" -Headers $doctorHeaders
$appointment = Invoke-RestMethod -Method Post "$medvaultApi/appointments" `
    -Headers $patientHeaders -ContentType 'application/json' `
    -Body (@{
        doctor_id = $doctor.id
        scheduled_at = [DateTimeOffset]::UtcNow.AddDays(1).ToString('o')
    } | ConvertTo-Json)

$appointmentUrl = "$medvaultApi/appointments/$($appointment.id)"
Invoke-RestMethod $appointmentUrl -Headers $doctorHeaders
Invoke-RestMethod -Method Post "$appointmentUrl/confirm" -Headers $doctorHeaders
Invoke-RestMethod $appointmentUrl -Headers $patientHeaders
```

The booking returns `REQUESTED`. After the assigned doctor's confirmation, the patient sees `CONFIRMED`. A second confirmation returns `409`. To check access boundaries, repeat the read as `patient2@example.test` and the confirmation as `doctor2@example.test`. Both return `404`.
