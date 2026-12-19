from functools import lru_cache
from urllib.parse import quote_plus

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Digital Black Box"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    api_prefix: str = "/api/v1"
    serve_frontend: bool = True

    db_host: str = "127.0.0.1"
    db_port: int = 3306
    db_name: str = "digital_black_box"
    db_user: str = "root"
    db_password: str = ""
    db_charset: str = "utf8mb4"

    jwt_secret: str = Field(min_length=32)
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480

    max_failed_logins: int = 5
    account_lock_minutes: int = 15

    checkpoint_interval_events: int = 1000
    collector_offline_seconds: int = 90
    max_ingest_payload_bytes: int = 4_194_304

    # Keep this as a plain string so pydantic-settings does not try to
    # JSON-decode it before our application sees it.
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origins_list(self) -> list[str]:
        value = self.cors_origins.strip()
        if not value:
            return []
        # Accept either JSON-looking list or comma separated values.
        if value.startswith("[") and value.endswith("]"):
            import json
            try:
                parsed = json.loads(value)
                if isinstance(parsed, list):
                    return [str(item).strip() for item in parsed if str(item).strip()]
            except json.JSONDecodeError:
                pass
        return [item.strip() for item in value.split(",") if item.strip()]

    @property
    def database_url(self) -> str:
        user = quote_plus(self.db_user)
        password = quote_plus(self.db_password)
        return (
            f"mysql+pymysql://{user}:{password}@{self.db_host}:{self.db_port}/"
            f"{self.db_name}?charset={self.db_charset}"
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
