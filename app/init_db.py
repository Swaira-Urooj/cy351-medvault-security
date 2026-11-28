import secrets

from argon2 import PasswordHasher

from app.db import connect_db


DEMO_ACCOUNTS = (
    ("patient1@example.test", "patient", "Amina Khan"),
    ("patient2@example.test", "patient", "Zain Malik"),
    ("doctor1@example.test", "doctor", "Dr. Sara Ahmed"),
    ("doctor2@example.test", "doctor", "Dr. Hamza Ali"),
)


def main() -> None:
    password_hasher = PasswordHasher()
    created_accounts = []

    with connect_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                email TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('patient', 'doctor'))
            )
        """)
        connection.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS appointments (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                patient_id UUID NOT NULL REFERENCES users (id),
                doctor_id UUID NOT NULL REFERENCES users (id),
                scheduled_at TIMESTAMPTZ NOT NULL,
                status TEXT NOT NULL DEFAULT 'REQUESTED' CHECK (status IN ('REQUESTED', 'CONFIRMED')),
                CHECK (patient_id <> doctor_id)
            )
        """)

        connection.execute(
            "CREATE INDEX IF NOT EXISTS appointments_patient_idx ON appointments (patient_id, scheduled_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS appointments_doctor_idx ON appointments (doctor_id, scheduled_at)"
        )

        for email, role, display_name in DEMO_ACCOUNTS:
            password = secrets.token_urlsafe(18)
            inserted = connection.execute(
                """
                INSERT INTO users (email, password_hash, role, display_name)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (email) DO NOTHING
                RETURNING id
                """,
                (email, password_hasher.hash(password), role, display_name),
            ).fetchone()
            if inserted is not None:
                created_accounts.append((email, role, password))
            else:
                connection.execute(
                    "UPDATE users SET display_name = %s WHERE email = %s AND display_name IS NULL",
                    (display_name, email),
                )

    if not created_accounts:
        print("Demo accounts already exist. Their passwords are unchanged.")
        return

    print("Save these local demo passwords. They are shown once:")
    for email, role, password in created_accounts:
        print(f"{email} ({role}): {password}")


if __name__ == "__main__":
    main()
