# Prerequisites and dependencies

## Host prerequisites

- Git and access to this repository.
- Docker Desktop configured for Linux containers, with the engine running.
- PowerShell for the supplied Windows commands.
- Python 3 for the optional host-side secret-generation commands. The application itself runs inside the container with Python 3.13.
- Network access for the initial container image/dependency downloads. The hardened Swagger documentation also loads pinned jsDelivr assets.
- Port 8000 available. The instructions run the versions sequentially to avoid a port conflict.

## Version-specific dependencies

Do not replace one version's dependency file with the other's. Build each version from its own tagged checkout:

- [Vulnerable requirements.txt](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v1.0-vulnerable/requirements.txt)
- [Hardened requirements.txt](https://github.com/Swaira-Urooj/cy351-medvault-security/blob/v2.0-hardened/requirements.txt)

The Dockerfiles install these dependencies and Compose provisions PostgreSQL 17. The hardened version adds Argon2 password hashing. Native host installation of FastAPI or PostgreSQL is unnecessary for the Docker workflow.

Each checkout uses its own local `.env` and a separate Compose project/database. Fresh databases have documented seed accounts. A migrated database may require reviewed credentials instead; follow the hardened migration guide rather than overwriting an existing `.env`.
