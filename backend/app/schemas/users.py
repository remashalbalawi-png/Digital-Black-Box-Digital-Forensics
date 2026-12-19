import re
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def normalize_name(value: str) -> str:
    return " ".join(value.strip().split())


def validate_password_strength(value: str) -> str:
    groups = [
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in value),
    ]
    if len(value) < 10:
        raise ValueError("Password must contain at least 10 characters")
    if sum(groups) < 3:
        raise ValueError(
            "Password must include at least three of: lowercase, uppercase, number, symbol"
        )
    return value


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    email: EmailStr | None = None
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=10, max_length=256)
    role_id: int = Field(gt=0)
    is_active: bool = True

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value):
        if not isinstance(value, str):
            return value
        value = value.strip()
        if not USERNAME_RE.fullmatch(value):
            raise ValueError("Username may contain only letters, numbers, dot, underscore, and hyphen")
        return value

    @field_validator("full_name", mode="before")
    @classmethod
    def clean_full_name(cls, value):
        if not isinstance(value, str):
            return value
        return normalize_name(value)

    @field_validator("email", mode="after")
    @classmethod
    def normalize_email(cls, value):
        return str(value).strip().lower() if value else None

    @field_validator("password")
    @classmethod
    def password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class UserUpdate(BaseModel):
    email: EmailStr | None = None
    full_name: str | None = Field(default=None, min_length=2, max_length=150)
    role_id: int | None = Field(default=None, gt=0)
    is_active: bool | None = None

    @field_validator("full_name", mode="before")
    @classmethod
    def clean_full_name(cls, value):
        if value is None or not isinstance(value, str):
            return value
        return normalize_name(value)

    @field_validator("email", mode="after")
    @classmethod
    def normalize_email(cls, value):
        return str(value).strip().lower() if value else None


class PasswordReset(BaseModel):
    new_password: str = Field(min_length=10, max_length=256)

    @field_validator("new_password")
    @classmethod
    def password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class UserOut(BaseModel):
    id: int
    user_uuid: str
    username: str
    email: str | None
    full_name: str
    role_id: int
    role_code: str
    role_name: str
    is_active: bool
    failed_login_attempts: int
    locked_until: datetime | None
    last_login_at: datetime | None
    password_changed_at: datetime | None = None
    created_at: datetime
