# MedVault hardened threat model

Scope: current hardened FastAPI API, browser portal, PostgreSQL database, persistent report volume, and operator migration tools. Phase 2 findings are retained separately as historical evidence.

## Assets and boundaries

Patient records, report files, appointment notes, prescriptions, invoices, password hashes, signing keys, and role assignments are sensitive. Requests cross an untrusted client-to-API boundary; the API enforces identity and authorization independently of the browser. PostgreSQL and report volumes are on the private Compose network/storage boundary. Operator commands and access to `.env`, database backups, or Docker are privileged trust boundaries.

The API binds to loopback HTTP for isolated demonstrations. Any network deployment requires TLS and a deliberate trusted-proxy configuration. The runtime database role is also the initialized PostgreSQL owner; separating runtime and migration roles remains a deployment improvement.

## Entry points and controls

| Entry point | Controls |
| --- | --- |
| Registration/login | Strict request models, bound SQL, patient-only registration, generic duplicate-registration response, uniform credential failure, dummy Argon2 verification, shared PostgreSQL account/IP throttling |
| Identity/profile | HS256 signature and required issuer/audience/time/subject/token/version claims; current role and enabled state from DB; no hashes in responses; display-name-only edits |
| Logout | Server-side revocation retained through token expiry plus 30-second clock tolerance |
| Appointment list/detail/search | Patient owner or assigned doctor scope; fixed SQL identifier choices and bound values |
| Confirmation/cancellation | Assigned doctor confirms; owner/assigned doctor cancels; controlled status transitions |
| Records/search/prescriptions | Doctors require a confirmed booking for the patient; patient self-read and admin record-read policies are explicit |
| Lab upload | Lab role, bounded body before multipart parsing, two-upload capacity, read deadline, signature/size/path checks, generated names |
| Lab download | Patient, admin, permitted uploader, or doctor with confirmed care relationship; storage-root confinement; attachment delivery |
| Billing/audit/admin | Explicit role checks, invoice ownership, locked voucher/invoice updates, audit trail |
| Portal/static assets | Text DOM rendering, memory-only bearer token, strict same-origin CSP, no framing, no MIME sniffing |
| API documentation | Documentation-only pinned jsDelivr assets, nonce-protected initializer, no persistent Swagger authorization; portal policy unchanged |
| Initialization/migration | Preflight blocks invalid roles/statuses; first upgrade quarantines all old accounts; reviewed reset invalidates old sessions; constrained legacy file recovery |

## Care relationship policy

A confirmed booking grants the assigned doctor access to the patient's records and lab reports and permits clinical record/prescription creation. Requested/cancelled bookings do not. Cancellation removes that booking as a source of access, but another confirmed booking retains it. Historical confirmed appointments remain qualifying because this demo has no completed-encounter or care-team lifecycle. Clinical operations already in progress can race with cancellation; no immediate cross-request transactional revocation guarantee is claimed.

## Authentication and migration assumptions

JWT lifetime is 30 minutes with 30 seconds of clock tolerance. Tokens also require the current account version. Operator reset and admin role changes increment the version; logout revokes the individual token. Browser sign-out clears local memory even if the server cannot be reached, so failed logout delivery leaves the token active until expiry unless otherwise invalidated.

An exercised vulnerable database is untrusted: valid privileged role strings can belong to attacker-created accounts. The first schema upgrade disables all existing identities. An operator must establish identity/role from a trusted list and reset passwords before enabling accounts. Newly seeded isolated demo identities use documented weak passwords; upgraded identities are not reset to those defaults. Existing invalid roles/statuses require explicit operator correction. Missing `/tmp` report files cannot be reconstructed from database metadata.

## Residual risks and trade-offs

- Fixed-window throttling permits boundary bursts and can deny legitimate users behind a shared IP. Distributed clients still need perimeter abuse controls. Forwarded headers are ignored by default.
- Argon2 increases login CPU/RAM use; load testing is pending. Account enumeration is reduced, not a formal constant-time guarantee: database/network variations and attempting actual login with known credentials remain observable.
- Upload buffering bounds accepted parser input but uses memory; slow clients can occupy the two upload slots for up to 30 seconds. Prefix validation does not remove malicious document content. Multiple workers need a shared upload admission limit or larger isolated temporary storage.
- Swagger relies on a pinned external CDN and allows inline styles only on its own page. Offline docs require vendored assets. The portal has no CDN dependency.
- No MFA, password-recovery service, refresh tokens, encryption at rest, antivirus/CDR, enterprise key rotation, or formal compliance programme.
- Scheduling availability, future-time enforcement, and a global admin billing workspace are not completed by these six fixes.

## Verification status

Offline regression tests are supplementary and mock PostgreSQL responses. Live clean/upgrade initialization, role workflows, concurrent database operations, browser rendering, and Phase 2 attack replays require separate evidence. Do not treat unchecked evidence items as demonstrated fixes.
