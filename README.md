# MedVault - Final Submission

**CY-351 Web Application Security, Fall 2026**  
**National Cyber Security Academy, Air University**

MedVault is a healthcare clinic and patient-records portal with patient, doctor, lab staff and administrator roles. The submission preserves a vulnerable teaching implementation and a corresponding hardened implementation with fixes for the eleven documented vulnerabilities.

## Submitted versions

| Version | Branch | Final release | Setup instructions |
| --- | --- | --- | --- |
| Vulnerable | [vulnerable](https://github.com/Swaira-Urooj/cy351-medvault-security/tree/vulnerable) | [v1.0-vulnerable](https://github.com/Swaira-Urooj/cy351-medvault-security/tree/v1.0-vulnerable) | [Tagged README](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v1.0-vulnerable/README.md) |
| Hardened | [hardened](https://github.com/Swaira-Urooj/cy351-medvault-security/tree/hardened) | [v2.0-hardened](https://github.com/Swaira-Urooj/cy351-medvault-security/tree/v2.0-hardened) | [Tagged README](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/README.md) |

`main` is the submission entry point. Obtain an executable version from its release tag rather than running the historical application files retained on `main`. Tags identify the submitted snapshots; branches may receive later changes.

## Report and documentation

- [Phase 3 report](docs/reports/MedVault_Phase_3_Report.pdf)
- [Editable report](docs/reports/MedVault_Phase_3_Report.md)
- [All phase reports and original scope](docs/reports/README.md)
- [Captured before/after evidence](docs/evidence/test-evidence.md)
- [Exact code fixes and verification record](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/docs/final-security-review.md)
- [Controls, trade-offs and CP mapping](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/docs/phase-3-security-notes.md)
- [Threat model](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/docs/threat-model.md)
- [Database migration](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/docs/database-migration.md)
- [Submission checklist](SUBMISSION.md)
- [Prerequisites](docs/REQUIREMENTS.md)
- [Run instructions for both versions](docs/RUN_INSTRUCTIONS.md)

## Team

| Name | Roll number |
| --- | --- |
| Swaira Urooj, Team Lead | 231264 |
| Waqar UL Hassan | 231270 |
| Qasim Akbar | 231300 |
| Asad Muhammad | 231278 |

## Verification

The hardened verification record reports 38 passing checks: 33 offline tests and five real PostgreSQL integration cases. Normal workflow checks also passed for all six reviewed demo identities. The linked record distinguishes source review, automated tests and recorded API evidence from browser/load work that was not performed.

The final demonstration compares the same representative requests against the vulnerable and hardened versions. Each student prepares an individual 5-8 minute viva covering their contribution, implementation, security decisions and trade-offs.

Environment secrets, current local account credentials, database exports and generated runtime configurations are excluded from the repository. Local standalone phase ZIP submissions remain archived separately; Git release tags provide the reproducible source versions.
