import pytest
from pydantic import ValidationError

from app.schemas.users import PasswordReset, UserCreate, UserUpdate


def test_user_create_normalizes_identity_fields():
    payload = UserCreate(
        username="  analyst_01  ",
        full_name="  Mohammed   Ali  ",
        email="  Test.User@Example.COM  ",
        password="DemoTest!2026",
        role_id=2,
    )
    assert payload.username == "analyst_01"
    assert payload.full_name == "Mohammed Ali"
    assert payload.email == "test.user@example.com"


def test_user_create_rejects_bad_username():
    with pytest.raises(ValidationError):
        UserCreate(
            username="bad user",
            full_name="Valid Name",
            email=None,
            password="DemoTest!2026",
            role_id=2,
        )


def test_user_create_rejects_weak_password():
    with pytest.raises(ValidationError):
        UserCreate(
            username="valid_user",
            full_name="Valid Name",
            email=None,
            password="replace-me",
            role_id=2,
        )


def test_password_reset_requires_strength():
    with pytest.raises(ValidationError):
        PasswordReset(new_password="1234567890")


def test_user_update_normalizes_name_and_email():
    payload = UserUpdate(full_name="  A   B  ", email="  ABC@Example.COM ")
    assert payload.full_name == "A B"
    assert payload.email == "abc@example.com"
