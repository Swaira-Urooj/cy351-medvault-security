# MedVault Phase 3 - Hardening and Remediation Verification

**National Cyber Security Academy, Air University**  
**CY-351, Fall 2026 - Draft, 16 December 2026**

Cover follows the previous report, with the centered Air University logo.

## 1. Project, scope and hardening approach

MedVault Phase 3 fixes all 11 vulnerabilities documented in the Phase 2 findings log. The hardened version addresses SQL injection, weak password storage, object and function authorization, JWT validation, mass assignment, account enumeration, sensitive response exposure, signing-key configuration, security misconfiguration and stored XSS. Representative before/after evidence illustrates the effectiveness of the implemented controls. [E1, S1-S6]

| Team member | Roll number | Phase 2 responsibility retained as context |
| --- | --- | --- |
| Swaira Urooj, Team Lead | 231264 | Clinical workflows and submission coordination |
| Waqar UL Hassan | 231270 | Authentication, tokens and password storage |
| Qasim Akbar | 231300 | Browser portal and API evidence |
| Asad Muhammad | 231278 | Authorization and attack-chain documentation |

### 1.1 Test environment and implementation sources

The evidence is dated 16 December 2026. The vulnerable service runs at http://127.0.0.1:8001 and the hardened service at http://127.0.0.1:8002, with separate PostgreSQL databases and equivalent demo seed identities. Independent seeding produces different patient UUIDs across the two databases. [E1, E2]

The preserved source snapshots, source manifests and Phase 3 implementation notes provide traceability from the original findings to the corrected code. The preparation script preserves the vulnerable branch and the hardened working files as separate snapshots. This report pairs the complete remediation inventory with the recorded API evidence. [E2-E4, S5]

### 1.2 Report structure

Section 2 documents what changed and why for every vulnerability. Sections 3-6 present representative before/after cases for registration privileges, login responses, patient-record access and browser-origin restrictions. Section 7 explains the security and operational trade-offs, and Section 8 provides the mandatory CP mapping.

| Requirement | Report coverage |
| --- | --- |
| Previously demonstrated attacks fail or have justified residual risk | Implemented controls for all 11 findings, representative response evidence and documented residual design risks. |
| Code-level fixes: what changed and why | Section 2 covers all 11; Sections 3-6 provide detailed examples. |
| At least three genuine trade-offs | Section 7: five conflicts and chosen compromises. |
| Mandatory CP mapping table | Section 8: CP2, CP5, CP6 and CP7. |

## 2. Remediation of all 11 vulnerabilities

All 11 Phase 2 vulnerabilities are fixed in the hardened implementation. The table records each original weakness, the corrected code and the reason for the change. Finding IDs follow the original findings log, where stored XSS is identified as VULN-XSS. [S1-S6]

| Finding | Corrected location | What changed and why |
| --- | --- | --- |
| VULN-01
SQL injection | app/auth.py; app/appointments.py; app/records.py | Bound SQL parameters replace interpolated input. Dynamic scope columns use a server allowlist, keeping user values out of SQL structure. |
| VULN-02
Weak passwords | app/auth.py; app/init_db.py; app/manage_accounts.py | Argon2id replaces MD5 for new and reset passwords. Existing identities are quarantined for reviewed reset, addressing weak legacy credentials. |
| VULN-03
IDOR | app/appointments.py; app/records.py; app/labs.py; app/clinical_access.py | Ownership and confirmed-care checks restrict access to permitted resources, preventing an identifier change from granting access. |
| VULN-04
JWT validation | app/auth.py: _decode_token, current_user, logout | HS256, issuer/audience and required claims are enforced. Database roles, token versions and revocations prevent reliance on stale or tampered authority. |
| VULN-05
Function access | app/admin.py; app/appointments.py; clinical and audit routes | Explicit role gates protect privileged actions. Doctor assignment and appointment state checks also constrain clinical workflow changes. |
| VULN-06
Mass assignment | app/auth.py: RegisterRequest, ProfileUpdate, register | Strict models reject extra properties; public registration stores patient as a server-defined role. Clients cannot assign their own privileges. |
| VULN-07
Enumeration | app/auth.py; app/rate_limits.py | Uniform login errors, dummy verification, generic registration and shared throttling remove direct response distinctions and limit guessing. |
| VULN-08
Hash exposure | app/auth.py; app/admin.py | Safe field selection and response models omit password hashes. User listing requires administrator access, reducing sensitive data exposure. |
| VULN-09
JWT secret | app/auth.py: signing_key; compose.yaml | The hardcoded fallback is removed. An environment-provided key of at least 32 UTF-8 bytes is required; authentication fails closed otherwise. |
| VULN-10
Misconfiguration | app/main.py: CORS middleware, error handler | Explicit origins, restricted methods/headers and disabled CORS credentials replace permissive access. Generic errors conceal internal exception details. |
| VULN-XSS
Stored XSS | app/frontend/assets/portal.js; app/main.py | DOM text APIs replace HTML insertion for user content. CSP adds browser protection; bearer tokens remain in page memory rather than persistent storage. |

## 3. VULN-06: registration mass assignment

Security objective: a public registrant must not choose an administrator or clinical role. The server owns privilege assignment through strict request validation and a server-defined patient role. The following API evidence illustrates the registration fix. [E1, S1]

### 3.1 Captured before and after

| Vulnerable | Hardened |
| --- | --- |
| POST /api/v1/auth/register with role = admin returned HTTP 201 and an account whose role was admin. | The corresponding role-bearing request returned HTTP 422 with extra_forbidden at body.role. |

```
Before response (excerpt):
{"id":"5017a0bb-51c7-473e-b542-c9cb33bf43ef",
 "email":"evil1797435344@example.test","role":"admin"}
After response (detail excerpt):
{"type":"extra_forbidden","loc":["body","role"],
 "msg":"Extra inputs are not permitted","input":"admin"}
```

### 3.2 Code-level change and rationale

Before: RegisterRequest declared role: str with a patient default, and register() inserted details.role into users. A default value supplied no protection when the client explicitly sent admin. [S1: vulnerable app/auth.py, lines 36-42 and 69-89]

After: RegisterRequest removes role and uses ConfigDict(extra="forbid"). register() inserts the literal patient in its parameterized INSERT. Validation rejects unauthorized properties, while the database write separately fixes the privilege value. ProfileUpdate is also strict and exposes display_name only. [S1: hardened app/auth.py, lines 39-49 and 97-109]

```
class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # email, password and display_name only

# SQL excerpt from register():
INSERT INTO users (email, password_hash, role, display_name)
VALUES (%s, %s, 'patient', %s) ON CONFLICT (email) DO NOTHING
```

### 3.3 Remediation result and operational impact

The demonstrated role injection fails at the input boundary with HTTP 422. Normal registration uses a generic HTTP 202 contract, while the stored account role is fixed to patient. Together, request validation and the server-defined role remove the original privilege-escalation mechanism. [E1, S1]

Restricting public registration transfers clinician onboarding to trusted administration. This increases onboarding work but protects privilege integrity. Legacy identities are handled separately through the reviewed account-reset and migration process rather than trusting roles inherited from an exercised vulnerable database. [S5]

## 4. VULN-07: login account enumeration

Security objective: an unauthenticated caller should not learn whether an email exists from the login failure response. The supplied test compares a known email with an incorrect password and an unknown email. [E1]

### 4.1 Captured before and after

| Case | Vulnerable HTTP 401 detail | Hardened HTTP 401 detail |
| --- | --- | --- |
| Known email, wrong password | Incorrect password | Invalid email or password |
| Unknown email | Account not found | Invalid email or password |

The previously visible error-message distinction is removed: both failed-login cases return the same HTTP 401 detail. This response evidence illustrates the enumeration fix, supported by the additional authentication controls described below. [E1, S1]

### 4.2 Code-level change and rationale

Before: login() raised separate messages on the missing-account and invalid-password branches, with a short path for an unknown account. After: unauthorized() supplies one HTTP 401 detail and the same authentication challenge. Unknown or disabled accounts select DUMMY_PASSWORD_HASH and call verify_password() before rejection. This reduces the obvious hashing-work difference without establishing constant-time behavior across the whole request. [S1: hardened app/auth.py, lines 86-87 and 112-127]

```
stored_hash = (account['password_hash']
    if account and account['login_enabled']
    else DUMMY_PASSWORD_HASH)
valid = verify_password(stored_hash, credentials.password)
if account is None or not account['login_enabled'] or not valid:
    raise unauthorized()
```

Registration hashes in both the new and duplicate paths, uses ON CONFLICT DO NOTHING, and returns the same generic HTTP 202 message. Shared PostgreSQL authentication counters limit attempts by account and client, complementing the uniform login response. [S1: lines 97-109; S4]

### 4.3 Justified residual risk and remaining verification

Database lookup, hash parameters, scheduler load and counter state can still affect latency. Dummy Argon2 verification removes the obvious missing-account shortcut, while generic responses and throttling address direct enumeration and guessing. Constant-time behavior across the entire network request is not assumed.

Uniform errors make legitimate password troubleshooting less informative. Expensive hashing and shared counters also impose availability costs. The chosen compromise is generic public failures with controlled attempts and operator investigation. Capacity and timing behavior should be reviewed under the intended deployment load.

## 5. VULN-03: patient-record object authorization

Security objective: a patient must read only their own medical records. A doctor needs an explicit care relationship; administrators retain the implemented elevated access. UUID unpredictability is not the authorization boundary. [S2]

### 5.1 Captured before and after

```
Before, reported actor: patient1
GET /api/v1/patients/9183a7b1-c985-4e34-b897-96aed90c9751/records
HTTP 200
[]

After, reported actor: patient1
GET /api/v1/patients/9117a7f6-2786-429e-a7f2-d859c1d89032/records
HTTP 404
{"detail":"Patient records not found"}
```

The supplied notes identify each target as patient2. The UUIDs differ across separate databases. Because the vulnerable body is empty, this capture demonstrates endpoint acceptance but does not show another patient's medical information being disclosed. Actor/target identity captures and a seeded synthetic record are needed to establish the full impact. [E1]

### 5.2 Code-level change and rationale

Before: get_patient_records() queried by the requested patient_id without checking the current user's ownership or relationship. After: _can_read() allows admin, allows a patient only when user.id equals patient_id, and allows a doctor only through has_care_relationship(). The route checks this policy before selecting records and returns a concealed HTTP 404 on denial. [S2: vulnerable app/records.py, lines 22-43; hardened lines 21-39]

```
if user.role == "admin" or (
    user.role == "patient" and user.id == patient_id):
    return True
if user.role == "doctor":
    return has_care_relationship(connection, patient_id, user.id)
return False
```

The shared relationship helper requires a matching CONFIRMED appointment. Requested or cancelled bookings do not establish care. This puts the authorization decision in server-side policy rather than trusting a path identifier or a browser UI. [S2: app/clinical_access.py, lines 1-12]

### 5.3 Residual policy risk and functional boundary

Any remaining confirmed booking, including a historical one, preserves doctor access. The demo has no separate care-team or encounter-completion lifecycle. This is a documented coursework simplification; deployment would require a clinical retention/revocation policy. Administrative record access is an explicit implemented privilege that also needs policy review.

The wider IDOR remediation also scopes appointment access and lab downloads to the authenticated user and permitted relationships. The shared care policy keeps record, lab and prescription authorization consistent. [S2, S6]

## 6. VULN-10: cross-origin resource sharing

Security objective: browsers should not receive cross-origin read permission for an arbitrary external origin. The evidence below illustrates the CORS control within the broader VULN-10 remediation, which also includes generic error handling and security headers. [E1, S3]

### 6.1 Captured before and after

```
OPTIONS /api/v1/auth/login
Origin: https://evil-site.com

Before: HTTP 200
access-control-allow-origin: https://evil-site.com
access-control-allow-credentials: true

After: HTTP 400
access-control-allow-methods: GET, POST, PATCH, OPTIONS
# No Access-Control-Allow-Origin header was recorded.
```

The hardened response still contains some CORS-related headers. The decisive change is the absence of Access-Control-Allow-Origin for the untrusted origin, alongside HTTP 400 preflight rejection. [E1]

### 6.2 Code-level change and configuration correction

Before: app/main.py used allow_origins=["*"] and allow_credentials=True. After: origins come from MEDVAULT_ALLOWED_ORIGINS, credentials are disabled, methods are GET/POST/PATCH/OPTIONS, and allowed request headers are Authorization, Content-Type and Accept. [S3: vulnerable lines 25-31; hardened lines 28-38]

```
allow_origins=allowed_origins,
allow_credentials=False,
allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
allow_headers=["Authorization", "Content-Type", "Accept"],
```

The code defaults to localhost/127.0.0.1 on port 8000. The prepared test Compose configuration explicitly approves each service's own local port: 8001 for vulnerable and 8002 for hardened. This keeps the origin policy aligned with the separately hosted test services. [E2, S3]

### 6.3 Result and justified scope limits

The untrusted-origin preflight is blocked in the captured hardened response. MedVault uses bearer authentication, so authenticated cross-origin access also depends on token availability and browser behavior. The origin allowlist complements endpoint authentication and server-side resource authorization.

CORS governs browser access to responses; it does not authorize API operations or prevent non-browser requests. Endpoint authentication and object checks therefore remain essential parts of the fix. Explicit allowlists also require configuration changes when a frontend moves.

## 7. Security trade-offs and residual-risk decisions

The following conflicts arise from the hardened controls. Each decision has a security benefit, a real operational cost and a boundary that can be revisited as deployment needs change. [S1-S6]

| Conflict | Chosen compromise and benefit | Cost, residual risk and review trigger |
| --- | --- | --- |
| 1. Public onboarding versus privilege integrity | Public registration creates patients only. Strict models reject role properties; trusted administration controls professional roles. | Clinicians cannot self-select their role. Administrative workload and onboarding delay increase. Use a verified role-grant process; rejected extra fields may also break older clients. |
| 2. Account privacy versus useful login feedback | Known and unknown accounts receive one failure message. Generic registration and dummy hashing reduce direct account-existence signals. | Users receive less precise troubleshooting. Hashing consumes CPU/RAM for invalid attempts. Timing remains unmeasured; monitor capacity and offer recovery that preserves privacy. |
| 3. Confidential records versus continuity of care | Patients read their own records; doctors need confirmed care. Concealed 404 responses avoid confirming inaccessible objects. | Requested or cancelled appointments cannot grant access, potentially delaying legitimate care. Historical confirmed bookings retain access. Add explicit care expiry and reviewed emergency access if deployment requires it. |
| 4. Browser isolation versus deployment flexibility | CORS allows only configured origins, with credentials disabled and a restricted method/header set. | Moving a frontend or adding an origin can break legitimate clients until configuration changes. CORS does not restrict non-browser callers; retain server authorization and validate approved-origin behavior. |
| 5. Guessing resistance versus shared-client availability | Account/client fixed-window throttling backs the enumeration defenses. Source sets 10 account attempts and 30 client/action attempts per five minutes. | A shared clinic network may exhaust a client quota; account-directed attempts may deny a user access. Window boundaries permit bursts and counters add database work. Measure shared-IP behavior before tuning. |

### 7.1 Residual design risks

Historical confirmed appointments retain care access until the relationship is removed; the demo has no separate encounter-completion lifecycle. Shared account/client quotas can inconvenience legitimate users, and CORS cannot constrain non-browser callers. These are bounded design risks addressed through explicit policy, configuration and operational review.

### 7.2 Proposed coursework residual-risk position

For this local demonstration, report the historical-care simplification and limits of CORS explicitly. Treat measured timing resistance and production capacity as future verification work. No risk-owner approval, production readiness, clinical compliance or legal compliance is asserted.

## 8. Mandatory CP mapping table

The original scope explicitly identifies CP2, CP5, CP6 and CP7. Those four are retained because they have concrete links to the selected remediations. CP is treated here as complex-problem attributes, not as another name for an OWASP finding. The course rubric was not present; the descriptions below use the corresponding IEA problem-attribute themes (WP2/WP5/WP6/WP7). [R2, R3]

| CP attribute | Concrete MedVault mapping | Evidence / report locator |
| --- | --- | --- |
| CP2: Conflicting requirements | Patient privacy competes with useful login errors; strict authorization competes with continuity of care; browser restrictions compete with deployment flexibility. | Section 7, conflicts 1-5. Uniform errors in Section 4 and ownership/relationship gates in Section 5. |
| CP5: Limits of applicable codes and standard guidance | Standard access-control advice does not determine when a historical appointment should grant care access, who may confer clinical roles, or which clinic origins should be approved. These require application-specific policy. | Sections 3.3, 5.3 and 6.2-6.3. The care-lifecycle simplification is recorded; the draft does not claim that using a standard mitigation alone proves complexity. |
| CP6: Stakeholders with differing needs | Patients need confidentiality and understandable sign-in; doctors need care access; administrators need controlled role grants; maintainers need deployable origin and rate-limit configuration. | Sections 3-7 connect stakeholder needs to implemented decisions. These are role-based design needs; no interviews or stakeholder acceptance are claimed. |
| CP7: Interdependence of subproblems | Registration policy determines role integrity; authentication establishes identity; record authorization uses that identity and appointment state; CORS constrains browser access. A change in one layer affects client workflows and verification. | Section 2 and Sections 3-6. Multiple controls must work together, and an individual HTTP failure does not establish system-wide security. |

### 8.1 Finding-to-fix traceability

| Tested finding | Primary hardened location | Why this addresses the tested cause |
| --- | --- | --- |
| VULN-06 | app/auth.py:39, 98, 105 | Rejects client privilege fields and fixes the stored role to patient. |
| VULN-07 | app/auth.py:86, 113, 122 | Uses a uniform failure and password-verification path. |
| VULN-03 | app/records.py:21, 30; app/clinical_access.py:7 | Checks ownership/confirmed care before reading records. |
| VULN-10 (CORS) | app/main.py:28-38 | Replaces wildcard access with a configured allowlist. |

The CP table maps engineering decisions, while the traceability table maps findings to code. Neither replaces the recorded before/after evidence. CP5 is justified by the unresolved domain-policy boundary, not by claiming that familiar web vulnerabilities or their standard fixes are novel. Exact grading remains subject to the instructor's rubric.

## 9. Submission conclusion

### 9.1 Draft conclusion

All 11 vulnerabilities documented in Phase 2 are fixed in the hardened implementation. The changes address their underlying causes through parameterized SQL, Argon2id password handling, strict token validation, server-side authorization, safe request and response models, secure configuration and safe browser rendering. The included before/after evidence illustrates the resulting behavior for representative controls. [E1, S1-S6]

The original exploit chain is interrupted at its query, credential, privilege and resource-access boundaries. The report documents the full remediation inventory, explains the code changes and their purpose, and records genuine operational trade-offs and residual design risks. The CP mapping links those decisions to conflicting requirements, domain-specific policy, stakeholder needs and system interdependence.
