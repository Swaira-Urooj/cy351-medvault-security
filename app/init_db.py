from app.auth import hash_password
from app.db import connect_db


DEMO_ACCOUNTS = (
    ("patient1@example.test", "patient", "Amina Khan", "patient123"),
    ("patient2@example.test", "patient", "Zain Malik", "patient456"),
    ("doctor1@example.test", "doctor", "Dr. Sara Ahmed", "doctor123"),
    ("doctor2@example.test", "doctor", "Dr. Hamza Ali", "doctor456"),
    ("lab1@example.test", "lab_staff", "Demo Lab Staff", "labdemo123"),
    ("admin@example.test", "admin", "System Admin", "admin123"),
)


def main() -> None:
    created_accounts = []

    with connect_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                email TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT
            )
        """)
        connection.execute("ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check")
        connection.execute("ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('patient', 'doctor', 'lab_staff', 'admin'))")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS appointments (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                patient_id UUID NOT NULL REFERENCES users (id),
                doctor_id UUID NOT NULL REFERENCES users (id),
                scheduled_at TIMESTAMPTZ NOT NULL,
                status TEXT NOT NULL DEFAULT 'REQUESTED',
                notes TEXT DEFAULT ''
            )
        """)
        connection.execute("ALTER TABLE appointments DROP CONSTRAINT IF EXISTS appointments_status_check")
        connection.execute("ALTER TABLE appointments ADD CONSTRAINT appointments_status_check CHECK (status IN ('REQUESTED', 'CONFIRMED', 'CANCELLED'))")

        # Add notes column if upgrading from Phase 1
        connection.execute("ALTER TABLE appointments ADD COLUMN IF NOT EXISTS notes TEXT DEFAULT ''")

        connection.execute(
            "CREATE INDEX IF NOT EXISTS appointments_patient_idx ON appointments (patient_id, scheduled_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS appointments_doctor_idx ON appointments (doctor_id, scheduled_at)"
        )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS medical_records (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                patient_id UUID NOT NULL REFERENCES users (id),
                doctor_id UUID NOT NULL REFERENCES users (id),
                diagnosis TEXT NOT NULL DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS lab_reports (
                id UUID PRIMARY KEY,
                patient_id UUID NOT NULL REFERENCES users (id),
                uploader_id UUID NOT NULL REFERENCES users (id),
                test_type TEXT NOT NULL DEFAULT '',
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS prescriptions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                patient_id UUID NOT NULL REFERENCES users (id),
                doctor_id UUID NOT NULL REFERENCES users (id),
                medication TEXT NOT NULL,
                dosage TEXT DEFAULT '',
                instructions TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'PENDING',
                dispensed_by UUID REFERENCES users (id),
                dispensed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS invoices (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                patient_id UUID NOT NULL REFERENCES users (id),
                amount NUMERIC(10, 2) NOT NULL DEFAULT 0,
                discount NUMERIC(10, 2) NOT NULL DEFAULT 0,
                voucher_code TEXT,
                status TEXT NOT NULL DEFAULT 'UNPAID',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        connection.execute("""
            ALTER TABLE invoices ADD COLUMN IF NOT EXISTS appointment_id UUID REFERENCES appointments (id)
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS invoices_appointment_idx ON invoices (appointment_id)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS vouchers (
                code TEXT PRIMARY KEY,
                discount_percent INTEGER NOT NULL DEFAULT 10
            )
        """)
        connection.execute("""
            INSERT INTO vouchers (code, discount_percent) VALUES
                ('WELCOME10', 10), ('SAVE20', 20), ('VIP50', 50)
            ON CONFLICT DO NOTHING
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS revoked_tokens (
                jti TEXT PRIMARY KEY,
                user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TIMESTAMPTZ NOT NULL
            )
        """)
        connection.execute("CREATE INDEX IF NOT EXISTS revoked_tokens_expiry_idx ON revoked_tokens (expires_at)")
        connection.execute("DELETE FROM revoked_tokens WHERE expires_at <= NOW()")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                user_id UUID REFERENCES users (id),
                action TEXT NOT NULL,
                resource TEXT DEFAULT '',
                detail TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)

        for email, role, display_name, password in DEMO_ACCOUNTS:
            inserted = connection.execute(
                """
                INSERT INTO users (email, password_hash, role, display_name)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (email) DO NOTHING
                RETURNING id
                """,
                (email, hash_password(password), role, display_name),
            ).fetchone()
            if inserted is not None:
                created_accounts.append((email, role, password))

    if not created_accounts:
        print("Demo accounts already exist.")
        return

    print("Demo accounts created with these passwords:")
    for email, role, password in created_accounts:
        print(f"  {email} ({role}): {password}")


if __name__ == "__main__":
    main()
