# Final submission checklist

| Required item | Submission location / action |
| --- | --- |
| Final report | [Phase 3 report](docs/reports/MedVault_Phase_3_Report.pdf), including fixes, evidence, trade-offs and CP mapping |
| Vulnerable implementation | Branch `vulnerable`, release tag `v1.0-vulnerable` |
| Hardened implementation | Branch `hardened`, release tag `v2.0-hardened` |
| Run instructions | [Both versions](docs/RUN_INSTRUCTIONS.md) and each tagged version's README |
| Code-level fixes | [Exact fix map](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/docs/final-security-review.md) |
| Before/after evidence | [Recorded API comparisons](docs/evidence/test-evidence.md) |
| Live demonstration | Rehearse the same representative requests on each version, showing the contrasting results; keep evidence available as backup |
| Individual viva | Each student prepares approximately 5-8 minutes explaining ownership, vulnerable behavior, fixes, design choices and technical details |

## Before handing in

1. Confirm both release tags are visible on GitHub.
2. Grant the instructor access if the repository is private.
3. Confirm report links open and both tagged versions start using their documented clean-database setup.
4. Keep the two versions on separate Compose projects and databases.
5. Check that no `.env`, current private credentials, database dumps or runtime secrets have been committed.
6. Rehearse the demonstration and each student's viva; do not treat the written evidence as proof of rehearsal.

## Version integrity

The vulnerable and hardened source histories remain separate. Application dependencies belong to the selected version's `requirements.txt`. Documentation on `main` links to the tagged code; it does not combine the two dependency sets or implementations.
