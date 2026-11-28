# MedVault Phase 1 attack-surface map and threat model

This document covers the local FastAPI and PostgreSQL Phase 1 skeleton. A **Patient** can sign in, request appointments, and read their own appointments. A **Doctor** can sign in, read assigned appointments, and confirm assigned requests. Both roles can retrieve their own account identity.

## Entry points and high-value functions

| Entry point | Caller | Data and current controls |
| --- | --- | --- |
| `GET /` and `GET /assets/…` | Local browser | Serves the portal and static assets. The public shell contains no account records or credentials. |
| `GET /health` | Local HTTP client | Checks PostgreSQL with `SELECT 1` and returns availability. |
| `POST /api/v1/auth/login` | Local HTTP client | Accepts email and password. Looks up the normalized email using a parameterized query, verifies the Argon2id hash, and issues a signed 15-minute access token. Unknown emails and wrong passwords get the same response. |
| `GET /api/v1/auth/me` | Caller with a valid bearer token | Validates the token signature, algorithm, issuer, audience, expiry, and required claims. Returns the token subject's ID, email, and current role from PostgreSQL. |
| `GET /api/v1/doctors` | Patient with a valid bearer token | Supplies the doctor picker with IDs and display names. Email addresses and password hashes are excluded. |
| `POST /api/v1/appointments` | Patient with a valid bearer token | Accepts a doctor ID and a future time with a timezone. Uses the authenticated patient's ID, validates that the assignee is a Doctor, and creates the appointment as `REQUESTED`. |
| `GET /api/v1/appointments` | Authenticated Patient or Doctor | Returns records scoped in PostgreSQL to the patient owner or assigned doctor. Includes display names for those appointments. |
| `GET /api/v1/appointments/{appointment_id}` | Booking patient or assigned doctor | Checks the caller's current role and relationship to the appointment. Returns `404` for appointments outside the caller's scope. |
| `POST /api/v1/appointments/{appointment_id}/confirm` | Assigned doctor | Checks the caller's Doctor role and assignment. Locks the appointment row while moving it from `REQUESTED` to `CONFIRMED`. A repeat returns `409`. |
| `GET /docs`, `GET /docs/oauth2-redirect`, `GET /redoc`, `GET /openapi.json` | Local HTTP client | FastAPI documentation and schema endpoints describe the HTTP interface. |
| `python -m app.init_db` | Developer with Compose access | Creates the `users` and `appointments` tables and demo accounts. Prints new demo passwords once. PostgreSQL stores the password hashes. |

## Assets and trust boundaries

- **HTTP client to API.** Requests reach a loopback-only HTTP listener. Credentials and bearer tokens are sensitive. A caller supplies the request data, and the API derives identity from a validated token.
- **Browser portal.** The portal uses same-origin API calls and holds the bearer token in page memory. It writes account and appointment display values as text and clears the session on sign-out. The API enforces role and ownership independently of the interface.
- **API to PostgreSQL.** The API uses database credentials and parameterized queries over the private Compose network. The persistent volume holds account identities, roles, password hashes, and appointments. An appointment links a patient, a doctor, a scheduled time, and a status, so it can reveal who is seeking care and when.
- **Developer to containers.** The Git-ignored `.env` supplies the JWT signing key. Anyone with access to that key or to the database volume has access to sensitive project assets. The seed command prints passwords for newly created fictional accounts, so its output should stay local.

## Current gaps

| Area | Current behavior and impact |
| --- | --- |
| Login throttling | The API has no per-account or per-client throttling. Repeated login attempts can increase password-guessing and resource-exhaustion risk. |
| Session invalidation | Tokens expire after 15 minutes. Portal sign-out clears its in-memory token. Server-side revocation is pending, so an exposed token remains usable until expiry while the associated account exists. |
| Transport | The API currently uses HTTP on loopback for local development. A network deployment would require a protected transport. |
| Scheduling | Booking records a proposed time. Doctor availability and slot conflicts are outside the current scheduling model, so overlapping requests are possible. |
| Audit logging | The appointment row records the current state. The skeleton has no dedicated audit trail for appointment reads and confirmations. |
