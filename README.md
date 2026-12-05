# MedVault – CY-351 Semester Project (Fall 2026)

**Course:** CY-351 – Web Application Security (NCSA)  
**Team Members**
- Swaira Urooj (231264) – Team Lead
- Waqar UL Hassan (231270)
- Qasim Akbar (231300)
- Asad Muhammad (231278)

## Project Overview
MedVault is a multi-role Healthcare Clinic & Patient Records Portal built in two states:
1. **Vulnerable Version (`vulnerable` branch):** Complete working application with intentional, documented security flaws across auth, access control, API security, file uploads, and clinical business logic.
2. **Hardened Version (`hardened` branch):** Remediated version mitigating all demonstrated flaws with documented code fixes and trade-off analysis.

## Technology Stack
- **Backend:** Python (FastAPI) REST API (`/api/v1`)
- **Database:** PostgreSQL 17
- **Frontend:** HTML5 + Tailwind CSS + Vanilla JS
- **Containerization:** Docker Compose

## Phase 2 – Vulnerable Version

This branch contains the **complete vulnerable version** with all modules functional and 11 intentional, documented, exploitable vulnerabilities spanning 6 OWASP 2021 categories plus a multi-step exploit chain.

### API Modules

| Module | Endpoints |
|--------|-----------|
| **Auth** | POST /auth/register, POST /auth/login, POST /auth/logout, GET /auth/me |
| **Users** | GET /users/me, PATCH /users/me |
| **Appointments** | POST /appointments, GET /appointments/{id}, POST /appointments/{id}/confirm, POST /appointments/{id}/cancel, GET /appointments/search |
| **Records** | GET /patients/{id}/records, POST /patients/{id}/records, GET /records/search |
| **Labs** | POST /labs/upload, GET /labs/{id}/download |
| **Prescriptions** | POST /prescriptions, POST /prescriptions/{id}/dispense |
| **Billing** | GET /invoices, POST /invoices/appointments/{id}, POST /invoices/{id}/apply-voucher |
| **Admin** | GET /admin/users, PATCH /admin/users/{id}/role, GET /admin/appointments |
| **Audit** | GET /audit/logs |
| **Directory** | GET /doctors |

### Documented Vulnerabilities

| ID | Vulnerability | OWASP Category |
|----|--------------|----------------|
| VULN-01 | SQL Injection in Login | A03 Injection |
| VULN-02 | Weak Password Storage (MD5) | A02 Cryptographic Failures |
| VULN-03 | IDOR – No Ownership Check | A01 Broken Access Control |
| VULN-04 | Broken JWT Validation | A07 Auth Failures |
| VULN-05 | Broken Function-Level Authorization | A01 Broken Access Control |
| VULN-06 | Mass Assignment / Privilege Escalation | A04 Insecure Design |
| VULN-07 | User Enumeration | A07 Auth Failures |
| VULN-08 | Excessive Data Exposure | A01 Broken Access Control |
| VULN-09 | Hardcoded JWT Secret | A02 Cryptographic Failures |
| VULN-10 | Wildcard CORS + Verbose Errors | A05 Misconfiguration |
| VULN-XSS | Stored Cross-Site Scripting | A03 Injection |
| CHAIN-01 | SQLi → Hash Dump → MD5 Crack → Doctor Login → IDOR Breach | Multiple |

The [findings log](docs/findings-log.md) contains the original course findings, API evidence excerpts, and the documented multi-step chain.

### Quick Start

Create a local `.env` if the checkout does not have one. The file is Git-ignored and excluded from the submission ZIP.

```powershell
if (-not (Test-Path -LiteralPath .env)) {
    $medvaultKeyBytes = New-Object byte[] 32
    $medvaultRng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $medvaultRng.GetBytes($medvaultKeyBytes)
    $medvaultRng.Dispose()
    $medvaultSigningKey = [BitConverter]::ToString($medvaultKeyBytes).Replace('-', '')
    Set-Content -LiteralPath .env -Value "MEDVAULT_JWT_SECRET=$medvaultSigningKey" -Encoding ascii
}
```

```powershell
docker compose up --build -d
docker compose run --rm -T api python -m app.init_db
```

Open the [appointment portal](http://127.0.0.1:8000/) or use [Swagger UI](http://127.0.0.1:8000/docs) for the full API. Run the database initialization step again after upgrading an existing local volume.

**Demo accounts:**

| Email | Role | Password |
|-------|------|----------|
| patient1@example.test | patient | patient123 |
| patient2@example.test | patient | patient456 |
| doctor1@example.test | doctor | doctor123 |
| doctor2@example.test | doctor | doctor456 |
| lab1@example.test | lab_staff | labdemo123 |
| admin@example.test | admin | admin123 |

### Billing and audit demo

1. Book an appointment as the patient and confirm it as the assigned doctor. Keep the appointment ID.
2. As the admin, send `POST /api/v1/invoices/appointments/{appointment_id}`. This issues one invoice for the confirmed appointment at a fixed demo fee of 100.00. Repeating the request returns the same invoice.
3. As the patient, call `GET /api/v1/invoices` and then apply `WELCOME10` to that invoice through `POST /api/v1/invoices/{invoice_id}/apply-voucher`. The response shows a discount of 10.00. Retrying the same code returns the applied discount.
4. As the admin, call `GET /api/v1/audit/logs`. The log records successful sign-ins, logout requests, record views and searches, lab downloads, role updates, invoice issuance, and voucher application. Audit events contain actor and resource identifiers without clinical notes, credentials, or search terms.

### Stopping

```powershell
docker compose down
```
