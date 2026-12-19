import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone


API_PREFIX = "api-key-v1:"
ENROLL_PREFIX = "enroll-v1:"


def generate_collector_api_key() -> str:
    return secrets.token_urlsafe(36)


def hash_collector_api_key(api_key: str) -> str:
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    return f"{API_PREFIX}{digest}"


def verify_collector_api_key(api_key: str, stored_identity: str | None) -> bool:
    if not stored_identity or not stored_identity.startswith(API_PREFIX):
        return False
    expected = hash_collector_api_key(api_key)
    return hmac.compare_digest(expected, stored_identity)


def generate_enrollment_token() -> str:
    # Human-copyable token that still carries strong entropy.
    return "DBB-" + secrets.token_urlsafe(24).replace("_", "").replace("-", "")[:32]


def hash_enrollment_token(token: str) -> str:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return f"{ENROLL_PREFIX}{digest}"


def verify_enrollment_token(token: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith(ENROLL_PREFIX):
        return False
    return hmac.compare_digest(hash_enrollment_token(token), stored_hash)


def enrollment_expiry(minutes: int = 15) -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(minutes=minutes)
