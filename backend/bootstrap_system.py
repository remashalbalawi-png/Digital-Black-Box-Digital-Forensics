from __future__ import annotations

import getpass
import os
import re
import secrets
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pymysql
from pymysql.constants import CLIENT

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
ENV_PATH = BACKEND_DIR / ".env"
ENV_EXAMPLE = BACKEND_DIR / ".env.example"
SCHEMA_PATH = ROOT_DIR / "database" / "digital_black_box_mysql.sql"

ADMIN_FULL_NAME = os.environ.get("DBB_BOOTSTRAP_ADMIN_NAME", "Administrator")
ADMIN_USERNAME = os.environ.get("DBB_BOOTSTRAP_ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("DBB_BOOTSTRAP_ADMIN_PASSWORD") or ("Aa1!" + secrets.token_urlsafe(24))


def _parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _write_env(values: dict[str, str]) -> None:
    base = ENV_EXAMPLE.read_text(encoding="utf-8") if ENV_EXAMPLE.exists() else ""
    lines = base.splitlines()
    seen: set[str] = set()
    out: list[str] = []
    for raw in lines:
        if "=" not in raw or raw.lstrip().startswith("#"):
            out.append(raw)
            continue
        key = raw.split("=", 1)[0].strip()
        if key in values:
            out.append(f"{key}={values[key]}")
            seen.add(key)
        else:
            out.append(raw)
    for key, value in values.items():
        if key not in seen:
            out.append(f"{key}={value}")
    ENV_PATH.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")


def ensure_env() -> tuple[dict[str, str], bool]:
    current = _parse_env(ENV_PATH)
    created = not ENV_PATH.exists()

    if created:
        print("[setup] backend/.env not found; creating it now.")

    host = current.get("DB_HOST") or os.environ.get("DBB_DB_HOST") or "127.0.0.1"
    port = current.get("DB_PORT") or os.environ.get("DBB_DB_PORT") or "3306"
    name = current.get("DB_NAME") or os.environ.get("DBB_DB_NAME") or "digital_black_box"
    user = current.get("DB_USER") or os.environ.get("DBB_DB_USER") or "root"
    password = current.get("DB_PASSWORD") or os.environ.get("DBB_DB_PASSWORD") or ""

    if not current.get("DB_USER") and not os.environ.get("DBB_DB_USER"):
        typed = input(f"MySQL username [{user}]: ").strip()
        if typed:
            user = typed
    if (created or current.get("DB_PASSWORD") == "CHANGE_ME") and not os.environ.get("DBB_DB_PASSWORD"):
        password = getpass.getpass("MySQL password (leave blank if none): ")

    jwt_secret = current.get("JWT_SECRET", "")
    if not jwt_secret or jwt_secret.startswith("CHANGE_") or len(jwt_secret) < 32:
        jwt_secret = secrets.token_urlsafe(48)
        print("[setup] Generated a new JWT secret.")

    merged = {
        **current,
        "APP_NAME": current.get("APP_NAME", "Digital Black Box"),
        "APP_ENV": current.get("APP_ENV", "development"),
        "APP_HOST": current.get("APP_HOST") or os.environ.get("DBB_APP_HOST") or "0.0.0.0",
        "APP_PORT": current.get("APP_PORT", "8000"),
        "API_PREFIX": current.get("API_PREFIX", "/api/v1"),
        "SERVE_FRONTEND": current.get("SERVE_FRONTEND", "true"),
        "DB_HOST": host,
        "DB_PORT": str(port),
        "DB_NAME": name,
        "DB_USER": user,
        "DB_PASSWORD": password,
        "DB_CHARSET": current.get("DB_CHARSET", "utf8mb4"),
        "JWT_SECRET": jwt_secret,
        "JWT_ALGORITHM": current.get("JWT_ALGORITHM", "HS256"),
        "JWT_EXPIRE_MINUTES": current.get("JWT_EXPIRE_MINUTES", "480"),
        "MAX_FAILED_LOGINS": current.get("MAX_FAILED_LOGINS", "5"),
        "ACCOUNT_LOCK_MINUTES": current.get("ACCOUNT_LOCK_MINUTES", "15"),
        "CHECKPOINT_INTERVAL_EVENTS": current.get("CHECKPOINT_INTERVAL_EVENTS", "1000"),
        "COLLECTOR_OFFLINE_SECONDS": current.get("COLLECTOR_OFFLINE_SECONDS", "90"),
        "MAX_INGEST_PAYLOAD_BYTES": current.get("MAX_INGEST_PAYLOAD_BYTES", "4194304"),
        "CORS_ORIGINS": current.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"),
        "DBB_SEED_DEMO_DATA": current.get("DBB_SEED_DEMO_DATA", "true"),
        "DBB_ENABLE_PUBLIC_DEMO_REGISTRATION": current.get("DBB_ENABLE_PUBLIC_DEMO_REGISTRATION", "false"),
    }
    _write_env(merged)
    return merged, created


def _server_connection(env: dict[str, str]):
    return pymysql.connect(
        host=env["DB_HOST"],
        port=int(env["DB_PORT"]),
        user=env["DB_USER"],
        password=env.get("DB_PASSWORD", ""),
        charset="utf8mb4",
        autocommit=True,
        client_flag=CLIENT.MULTI_STATEMENTS,
    )


def _database_connection(env: dict[str, str]):
    return pymysql.connect(
        host=env["DB_HOST"],
        port=int(env["DB_PORT"]),
        user=env["DB_USER"],
        password=env.get("DB_PASSWORD", ""),
        database=env["DB_NAME"],
        charset="utf8mb4",
        autocommit=True,
    )


def _database_has_core_schema(env: dict[str, str]) -> bool:
    try:
        with _database_connection(env) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) FROM information_schema.tables "
                    "WHERE table_schema=%s AND table_name IN ('roles','users','security_events','event_integrity')",
                    (env["DB_NAME"],),
                )
                return int(cur.fetchone()[0]) == 4
    except pymysql.err.OperationalError as exc:
        if exc.args and exc.args[0] == 1049:  # Unknown database
            return False
        raise


def import_base_schema(env: dict[str, str]) -> None:
    if not SCHEMA_PATH.exists():
        raise RuntimeError(f"Database schema file not found: {SCHEMA_PATH}")
    sql = SCHEMA_PATH.read_text(encoding="utf-8")
    db_name = env["DB_NAME"].replace("`", "")
    sql = sql.replace("utf8mb4_0900_ai_ci", "utf8mb4_unicode_ci")

    # Create the database only when it does not already exist. This lets the
    # Ubuntu launcher use a least-privilege app account after sudo created the DB.
    database_exists = True
    try:
        with _database_connection(env):
            pass
    except pymysql.err.OperationalError as exc:
        if exc.args and exc.args[0] == 1049:  # Unknown database
            database_exists = False
        else:
            raise

    if not database_exists:
        with _server_connection(env) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                )

    # The database is selected by the connection, so remove CREATE/USE lines
    # from the schema file. Everything else is idempotent (IF NOT EXISTS / IGNORE).
    sql = re.sub(
        r"CREATE DATABASE IF NOT EXISTS\s+digital_black_box\s+CHARACTER SET utf8mb4\s+COLLATE [^;]+;",
        "",
        sql,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    sql = re.sub(r"USE\s+digital_black_box\s*;", "", sql, flags=re.IGNORECASE)

    print(f"[setup] Importing base schema into '{db_name}'...")
    conn = pymysql.connect(
        host=env["DB_HOST"],
        port=int(env["DB_PORT"]),
        user=env["DB_USER"],
        password=env.get("DB_PASSWORD", ""),
        database=db_name,
        charset="utf8mb4",
        autocommit=True,
        client_flag=CLIENT.MULTI_STATEMENTS,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
            while cur.nextset():
                pass
    finally:
        conn.close()
    print("[setup] Base schema imported successfully.")


def ensure_database(env: dict[str, str]) -> bool:
    try:
        if _database_has_core_schema(env):
            print("[setup] Existing database detected; preserving current data.")
            return False
        import_base_schema(env)
        return True
    except pymysql.err.OperationalError as exc:
        print("ERROR: Could not connect to MySQL with the configured credentials.")
        print(f"MySQL said: {exc}")
        print(f"Edit {ENV_PATH} and verify DB_HOST/DB_PORT/DB_USER/DB_PASSWORD, then run the launcher again.")
        raise


def ensure_migrations() -> bool:
    os.chdir(BACKEND_DIR)
    from alembic import command
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.script import ScriptDirectory
    from app.db.session import get_engine

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    script = ScriptDirectory.from_config(cfg)
    head = script.get_current_head()
    with get_engine().connect() as conn:
        current = MigrationContext.configure(conn).get_current_revision()

    if current == head:
        print(f"[setup] Database migrations already current ({head}).")
        return False

    # If a DB was manually restored with all stage-5 tables but lost alembic_version,
    # preserve it and stamp instead of attempting to recreate existing tables.
    if current is None:
        import sqlalchemy as sa
        inspector = sa.inspect(get_engine())
        tables = set(inspector.get_table_names())
        if {"sensitive_assets", "detection_rules", "security_incidents", "incident_events", "incident_rule_hits"}.issubset(tables):
            print("[setup] Schema already contains the latest feature tables; restoring Alembic version marker.")
            command.stamp(cfg, "head")
            return True

    print(f"[setup] Applying missing database migrations: {current or 'base'} -> {head}")
    command.upgrade(cfg, "head")
    return True


def ensure_defaults_and_admin() -> bool:
    os.chdir(BACKEND_DIR)
    # Import only after .env and DB schema are ready.
    from sqlalchemy import select
    from app.core.security import hash_password
    from app.db.session import SessionLocal
    from app.models.rbac import Permission, Role, User
    from app.services.audit import add_audit_log
    from app.services.detection import ensure_default_rules

    db = SessionLocal()
    created_admin = False
    try:
        # Repair core RBAC defaults idempotently. This is important on older or
        # partially configured installations where the tables exist but seed data
        # may be incomplete.
        role_defaults = [
            ("ADMIN", "Administrator", "Full platform administration."),
            ("SOC_ANALYST", "SOC Analyst", "Security monitoring and first-level investigation."),
            ("DFIR_INVESTIGATOR", "DFIR Investigator", "Digital forensics and incident response investigator."),
            ("AUDITOR", "Auditor", "Read-only audit and evidence integrity review."),
            ("READ_ONLY", "Read Only", "Basic read-only access."),
        ]
        permission_defaults = [
            ("dashboard.view", "View Dashboard", "View platform dashboard and summaries."),
            ("events.view", "View Events", "View security events."),
            ("events.search", "Search Events", "Search and filter security events."),
            ("integrity.verify", "Verify Integrity", "Run integrity verification."),
            ("cases.view", "View Cases", "View investigation cases."),
            ("cases.create", "Create Cases", "Create investigation cases."),
            ("cases.update", "Update Cases", "Update investigation cases."),
            ("evidence.export", "Export Evidence", "Create forensic evidence exports."),
            ("collectors.view", "View Collectors", "View collectors and health status."),
            ("collectors.manage", "Manage Collectors", "Create and configure collectors."),
            ("sources.manage", "Manage Log Sources", "Create and configure log sources."),
            ("users.manage", "Manage Users", "Create and manage users."),
            ("roles.manage", "Manage Roles", "Manage roles and permissions."),
            ("audit.view", "View Audit Logs", "View platform audit trail."),
            ("retention.manage", "Manage Retention", "Manage evidence retention policies."),
            ("system.health", "View System Health", "View system and collector health."),
            ("detections.view", "View Detections", "View security incidents, detection rules and behavior baselines."),
            ("detections.manage", "Manage Detections", "Manage sensitive assets, detection rules and incident status."),
        ]

        roles_by_code = {r.code: r for r in db.scalars(select(Role)).all()}
        for code, name, description in role_defaults:
            if code not in roles_by_code:
                role = Role(code=code, name=name, description=description, is_system_role=True)
                db.add(role)
                db.flush()
                roles_by_code[code] = role

        perms_by_code = {p.code: p for p in db.scalars(select(Permission)).all()}
        for code, name, description in permission_defaults:
            if code not in perms_by_code:
                perm = Permission(code=code, name=name, description=description)
                db.add(perm)
                db.flush()
                perms_by_code[code] = perm

        ensure_default_rules(db)

        admin_role = roles_by_code["ADMIN"]
        all_permissions = list(perms_by_code.values())
        admin_role.permissions = all_permissions

        # Restore the expected default permissions for non-admin system roles
        # without taking away any additional permissions an administrator granted.
        grants = {
            "SOC_ANALYST": {"dashboard.view","events.view","events.search","cases.view","cases.create","cases.update","collectors.view","system.health","detections.view","detections.manage"},
            "DFIR_INVESTIGATOR": {"dashboard.view","events.view","events.search","integrity.verify","cases.view","cases.create","cases.update","evidence.export","audit.view","detections.view","detections.manage"},
            "AUDITOR": {"dashboard.view","events.view","integrity.verify","cases.view","audit.view","detections.view"},
            "READ_ONLY": {"dashboard.view","events.view","cases.view","detections.view"},
        }
        for role_code, codes in grants.items():
            role = roles_by_code[role_code]
            existing_codes = {p.code for p in role.permissions}
            role.permissions = list(role.permissions) + [perms_by_code[c] for c in sorted(codes - existing_codes)]

        # Public self-registration is for isolated demonstrations only.
        if _parse_env(ENV_PATH).get("DBB_ENABLE_PUBLIC_DEMO_REGISTRATION", "false").lower() == "true":
            from app.api.deps import SELF_REGISTERED_PERMISSIONS
            role = roles_by_code.get("SELF_REGISTERED")
            if role is None:
                role = Role(code="SELF_REGISTERED", name="Demo Operator", description="Shared isolated demo access only.", is_system_role=True)
                db.add(role)
                db.flush()
            role.is_system_role = True
            role.permissions = [perms_by_code[c] for c in sorted(SELF_REGISTERED_PERMISSIONS)]

        user = db.scalar(select(User).where(User.username == ADMIN_USERNAME))
        if not user:
            user = User(
                user_uuid=str(uuid.uuid4()),
                username=ADMIN_USERNAME,
                email=None,
                full_name=ADMIN_FULL_NAME,
                password_hash=hash_password(ADMIN_PASSWORD),
                role_id=admin_role.id,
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
                details={"username": ADMIN_USERNAME, "installer": True},
            )
            created_admin = True
        else:
            # Repair only the security-critical account properties. Do not reset an
            # existing password on every run.
            user.role_id = admin_role.id
            user.is_active = True
            if not user.full_name:
                user.full_name = ADMIN_FULL_NAME

        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()

    if created_admin:
        print(f"[setup] Default administrator created: {ADMIN_USERNAME}")
        if not os.environ.get("DBB_BOOTSTRAP_ADMIN_PASSWORD"):
            print(f"[setup] Generated initial password (store securely): {ADMIN_PASSWORD}")
        print("[setup] IMPORTANT: change this password after the first successful login.")
    else:
        print(f"[setup] Administrator '{ADMIN_USERNAME}' already exists; existing password was preserved.")
    return created_admin


def ensure_presentation_data(env: dict[str, str]) -> dict[str, int | str] | None:
    enabled = str(env.get("DBB_SEED_DEMO_DATA", "true")).strip().lower() not in {"0", "false", "no", "off"}
    if not enabled:
        print("[setup] Demo/presentation data seeding is disabled by DBB_SEED_DEMO_DATA.")
        return None

    os.chdir(BACKEND_DIR)
    from sqlalchemy import select
    from app.db.session import SessionLocal
    from app.models.rbac import User
    from app.services.demo_seed import ensure_demo_data

    db = SessionLocal()
    try:
        admin = db.scalar(select(User).where(User.username == ADMIN_USERNAME))
        if not admin:
            raise RuntimeError("Default administrator must exist before demo data can be seeded")
        result = ensure_demo_data(db, admin)
        if result.get("mode") == "skipped_existing_data":
            print("[setup] Existing operational data detected; demo records were not injected.")
        else:
            print(
                "[setup] Presentation data ready: "
                f"{result['collectors']} collectors/devices, {result['sources']} sources, "
                f"demo case {result['case']}, new demo events={result['events_seeded']}."
            )
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def main() -> int:
    print("=" * 62)
    print("Digital Black Box - Database / Defaults Bootstrap")
    print("=" * 62)
    try:
        env, env_created = ensure_env()
        db_created = ensure_database(env)
        migrations_changed = ensure_migrations()
        admin_created = ensure_defaults_and_admin()
        presentation_data = ensure_presentation_data(env)
        print("-" * 62)
        print("Bootstrap status: OK")
        print(f"Environment created: {'yes' if env_created else 'no'}")
        print(f"Database initialized: {'yes' if db_created else 'existing'}")
        print(f"Migrations changed: {'yes' if migrations_changed else 'no'}")
        print(f"Default admin created: {'yes' if admin_created else 'already present'}")
        print(f"Presentation data: {'ready' if presentation_data else 'disabled'}")
        print("-" * 62)
        return 0
    except KeyboardInterrupt:
        print("\nSetup cancelled.")
        return 130
    except Exception as exc:
        print(f"ERROR: Bootstrap failed: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
