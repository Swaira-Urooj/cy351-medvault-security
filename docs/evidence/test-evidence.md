# MedVault Phase 3 - Before/After Vulnerability Evidence

**Date:** 2026-12-16  
**Vulnerable:** http://127.0.0.1:8001  
**Hardened:** http://127.0.0.1:8002  
**Separate PostgreSQL databases, identical seed data.**

---

## VULN-06: Mass Assignment / Privilege Escalation

**What was vulnerable:** `POST /api/v1/auth/register` accepted a user-supplied `role` field, letting anyone register as admin or doctor.

### Before (Vulnerable)

```
POST http://127.0.0.1:8001/api/v1/auth/register
Body: {"email": "...", "password": "...", "role": "admin"}

HTTP 201
{"id":"5017a0bb-51c7-473e-b542-c9cb33bf43ef","email":"evil1797435344@example.test","role":"admin"}
```

The server accepted the role and created an admin account.

### Code Fix

**File:** `app/auth.py` - `RegisterRequest` model

**Before:** `role: str = Field(default="patient")` - accepts any string including "admin"

**After:** `RegisterRequest` uses `model_config = ConfigDict(extra="forbid")` and has no `role` field. Registration always creates a patient. The Pydantic model rejects unknown fields with HTTP 422.

### After (Hardened)

```
POST http://127.0.0.1:8002/api/v1/auth/register
Body: {"email": "...", "password": "...", "role": "admin"}

HTTP 422
{"detail":[{"type":"extra_forbidden","loc":["body","role"],"msg":"Extra inputs are not permitted","input":"admin"}]}
```

The server rejected the extra `role` field (422 Unprocessable Entity).

**Assessment:** Fixed.

---

## VULN-07: User Enumeration via Login Errors

**What was vulnerable:** Login returned different error messages for known vs unknown emails, letting attackers confirm which accounts exist.

### Before (Vulnerable)

**Known email, wrong password:**
```
POST http://127.0.0.1:8001/api/v1/auth/login

HTTP 401
{"detail":"Incorrect password"}
```

**Unknown email:**
```
POST http://127.0.0.1:8001/api/v1/auth/login

HTTP 401
{"detail":"Account not found"}
```

Different error messages ("Incorrect password" vs "Account not found") reveal whether an email is registered.

### Code Fix

**File:** `app/auth.py` - `login()` function

**Before:** Separate error paths: `"Account not found"` for missing email, `"Incorrect password"` for wrong password.

**After:** Both paths return the identical message `"Invalid email or password"`. Unknown emails also perform a dummy Argon2 verification to prevent timing side-channels. Registration returns HTTP 202 with an identical message for both new and duplicate emails.

### After (Hardened)

**Known email, wrong password:**
```
POST http://127.0.0.1:8002/api/v1/auth/login

HTTP 401
{"detail":"Invalid email or password"}
```

**Unknown email:**
```
POST http://127.0.0.1:8002/api/v1/auth/login

HTTP 401
{"detail":"Invalid email or password"}
```

Identical responses - attacker cannot distinguish known from unknown accounts.

**Assessment:** Fixed.

---

## VULN-03: IDOR - Insecure Direct Object Reference

**What was vulnerable:** `GET /api/v1/patients/{id}/records` performed no ownership check. Any authenticated user could access any patient's medical records by guessing/enumerating UUIDs.

### Before (Vulnerable)

```
GET http://127.0.0.1:8001/api/v1/patients/9183a7b1-c985-4e34-b897-96aed90c9751/records (as patient1)

HTTP 200
[]
```

Patient1 successfully accessed Patient2's medical records.

### Code Fix

**File:** `app/records.py`

**Before:** No ownership or relationship check - returns records for any `patient_id`.

**After:** Patients can only access their own records (`patient_id == user.id`). Doctors can only access records of patients with a confirmed appointment relationship (`has_care_relationship()` check). Admins have explicit access.

### After (Hardened)

```
GET http://127.0.0.1:8002/api/v1/patients/9117a7f6-2786-429e-a7f2-d859c1d89032/records (as patient1)

HTTP 404
{"detail":"Patient records not found"}
```

Request denied - Patient1 cannot see Patient2's records.

**Assessment:** Fixed.

---

## VULN-10: Security Misconfiguration - Permissive CORS

**What was vulnerable:** The API reflected any `Origin` header in `Access-Control-Allow-Origin`, allowing malicious websites to make cross-origin requests to the API on behalf of logged-in users.

### Before (Vulnerable)

```
OPTIONS http://127.0.0.1:8001/api/v1/auth/login Origin: https://evil-site.com

HTTP 200
{
  "access-control-allow-methods": "DELETE, GET, HEAD, OPTIONS, PATCH, POST, PUT, QUERY",
  "access-control-max-age": "600",
  "access-control-allow-credentials": "true",
  "access-control-allow-origin": "https://evil-site.com"
}
```

The evil origin `https://evil-site.com` was reflected in `Access-Control-Allow-Origin`.

### Code Fix

**File:** `app/main.py` - CORS middleware configuration

**Before:** `allow_origins=["*"]` or origin reflection - any site can make API calls.

**After:** `allow_origins` is set from `MEDVAULT_ALLOWED_ORIGINS` environment variable, restricted to `http://localhost:8000` and `http://127.0.0.1:8000`. Unrecognized origins receive no CORS headers.

### After (Hardened)

```
OPTIONS http://127.0.0.1:8002/api/v1/auth/login Origin: https://evil-site.com

HTTP 400
{
  "access-control-allow-methods": "GET, POST, PATCH, OPTIONS",
  "access-control-max-age": "600",
  "access-control-allow-headers": "Accept, Accept-Language, Authorization, Content-Language, Content-Type"
}
```

No `Access-Control-Allow-Origin` header - the evil origin is denied.

**Assessment:** Fixed.

---

## Functional Checks (Hardened Version)

Authorized actions still succeed after the fixes:

### Patient views own profile
```
GET http://127.0.0.1:8002/api/v1/users/me

HTTP 200
{"id":"b19a16f4-84f4-44d6-a9ff-1cb41b5f92be","email":"patient1@example.test","role":"patient","display_name":"Amina Khan"}
```

### Admin lists users (no password_hash)
```
GET http://127.0.0.1:8002/api/v1/admin/users

HTTP 200
[{"id":"a77ba263-c384-4ec7-9d4a-5695afd210d6","email":"admin@example.test","role":"admin","display_name":"System Admin"},{"id":"f4ee83ed-a1ab-4d8e-b705-2b275a4493f1","email":"brand_new_user@example.te
```

---

## Summary Table

| Finding | Vulnerable Result | Hardened Result | Status |
|---------|------------------|-----------------|--------|
| VULN-06 Mass Assignment | 201 - admin account created | 422 - extra field rejected | Fixed |
| VULN-07 User Enumeration | Different error messages | Identical error messages | Fixed |
| VULN-03 IDOR | 200 - other patient's records returned | 404 - access denied | Fixed |
| VULN-10 CORS Misconfiguration | Evil origin reflected | No CORS headers for evil origin | Fixed |
