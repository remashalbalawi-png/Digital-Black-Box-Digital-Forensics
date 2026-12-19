import getpass
import re
import sys
import uuid
from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.exc import SQLAlchemyError

from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.rbac import Role, User
from app.services.audit import add_audit_log


def strong_password(value: str) -> bool:
    groups = [
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ]
    return len(value) >= 10 and sum(groups) >= 3


def main():
    print("\nDigital Black Box — Create Administrator")
    print("-" * 48)
    username = input("Username: ").strip()
    full_name = input("Full name: ").strip()
    email = input("Email (optional): ").strip() or None
    password = getpass.getpass("Password (min 10 chars): ")
    confirm = getpass.getpass("Confirm password: ")

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,100}", username):
        print("ERROR: Username must be 3-100 characters using letters, digits, _, ., or -.")
        return 1
    if len(full_name) < 2:
        print("ERROR: Full name is too short.")
        return 1
    if password != confirm or not strong_password(password):
        print("ERROR: Password must be 10+ characters and use at least three character groups.")
        return 1

    db = SessionLocal()
    try:
        role = db.scalar(select(Role).where(Role.code == "ADMIN"))
        if not role:
            print("ERROR: ADMIN role not found. Import the database schema first.")
            return 1

        duplicate_filter = [User.username == username]
        if email:
            duplicate_filter.append(User.email == email)
        if db.scalar(select(User).where(or_(*duplicate_filter))):
            print("ERROR: Username or email already exists.")
            return 1

        user = User(
            user_uuid=str(uuid.uuid4()),
            username=username,
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role_id=role.id,
            is_active=True,
            password_changed_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db.add(user)
        db.flush()
        add_audit_log(
            db,
            action="ADMIN_BOOTSTRAP_CREATED",
            user_id=user.id,
            resource_type="user",
            resource_id=str(user.id),
            details={"username": username},
        )
        db.commit()
        print(f"SUCCESS: Administrator '{username}' created.")
        return 0
    except SQLAlchemyError as exc:
        db.rollback()
        print("ERROR: Could not create administrator.")
        print(str(exc))
        return 1
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main())
