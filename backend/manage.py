"""ARGON admin CLI (run from backend/):
    python manage.py create-tenant TENANT_ID "Display Name"
    python manage.py create-user  TENANT_ID EMAIL ROLE            # ROLE = analyst | admin | auditor ; prompts for password
Prints the TOTP provisioning URI (scan it in an authenticator app). Users are never overwritten.
"""
import getpass
import sys
import uuid

import pyotp

from database import SessionLocal, init_db, create_tenant, create_user


def main(argv):
    init_db()
    if len(argv) >= 4 and argv[1] == "create-tenant":
        with SessionLocal() as db:
            t = create_tenant(db, argv[2], argv[3])
            print(f"tenant ready: {t.id} ({t.name})")
    elif len(argv) == 5 and argv[1] == "create-user":
        _, _, tenant_id, email, role = argv
        password = getpass.getpass("Password (min 12 chars): ")
        with SessionLocal() as db:
            user, secret = create_user(db, f"usr-{uuid.uuid4().hex[:8]}", tenant_id, email, role, password)
            print("user created:", user.email, user.role)
            print("TOTP secret:", secret)
            print("Provisioning URI:", pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="ARGON"))
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
