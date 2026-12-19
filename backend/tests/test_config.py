import os

os.environ.setdefault("JWT_SECRET", "A" * 64)

from app.core.config import Settings


def test_cors_accepts_csv():
    settings = Settings(jwt_secret="B" * 64, cors_origins="http://a.test,http://b.test")
    assert settings.cors_origins_list == ["http://a.test", "http://b.test"]


def test_cors_accepts_json_list():
    settings = Settings(jwt_secret="B" * 64, cors_origins='["http://a.test","http://b.test"]')
    assert settings.cors_origins_list == ["http://a.test", "http://b.test"]
