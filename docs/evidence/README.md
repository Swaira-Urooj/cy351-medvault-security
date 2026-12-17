# Captured security evidence

- [Before/after API evidence](test-evidence.md)
- [Vulnerable source manifest](vulnerable-source-manifest.json)
- [Hardened source manifest](hardened-source-manifest.json)

These files preserve the 16 December evidence and snapshot checksums. They are historical captures, not checksums of the subsequently updated working directory. See [the final source review](../final-security-review.md) for the current implementation and verification.

Raw source snapshots, generated Compose configuration and database environments remain outside the repository under `../local-only/evidence/` relative to the repository root. Those local configurations can contain secrets and are not submission files.
