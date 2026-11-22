# MedVault – CY-351 Semester Project (Fall 2026)

**Course:** CY-351 – Web Application Security (NCSA)  
**Team Members**
- Swaira Urooj (231264) – [Lead / Member]
- Waqar UL Hassan (231270)
- Qasim Akbar (231300)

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
