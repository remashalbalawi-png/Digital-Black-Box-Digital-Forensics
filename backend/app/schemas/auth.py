from pydantic import BaseModel, Field, field_validator

from app.schemas.users import validate_password_strength


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    password: str = Field(min_length=8, max_length=256)

    @field_validator("username", mode="before")
    @classmethod
    def clean_username(cls, value):
        return value.strip() if isinstance(value, str) else value


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)

    @field_validator("new_password")
    @classmethod
    def password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class PermissionOut(BaseModel):
    code: str
    name: str


class RoleBrief(BaseModel):
    id: int
    code: str
    name: str


class CurrentUserOut(BaseModel):
    id: int
    user_uuid: str
    username: str
    email: str | None
    full_name: str
    is_active: bool
    role: RoleBrief
    permissions: list[str]


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: CurrentUserOut
