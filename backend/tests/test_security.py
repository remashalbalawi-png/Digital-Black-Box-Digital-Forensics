from app.core.security import hash_password, verify_password


def test_password_hash_roundtrip():
    password = "DemoTest!2026"
    encoded = hash_password(password)
    assert encoded != password
    assert verify_password(password, encoded) is True
    assert verify_password("WrongPass!2026", encoded) is False
