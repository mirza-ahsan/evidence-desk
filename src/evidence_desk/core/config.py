"""Application configuration loaded from environment variables and .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE_DIR = PACKAGE_ROOT / "web" / "templates"
DEFAULT_STATIC_DIR = PACKAGE_ROOT / "web" / "static"
DEFAULT_SECRET = "dev-only-insecure-secret-change-before-sharing"  # noqa: S105


class Settings(BaseSettings):
    """Runtime settings.

    Values are read from ``EVIDENCE_DESK_*`` environment variables or a local
    ``.env`` file. Production startup refuses the development secret.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="EVIDENCE_DESK_",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "EvidenceDesk"
    environment: Literal["development", "test", "production"] = "development"
    secret_key: SecretStr = Field(default=SecretStr(DEFAULT_SECRET))
    database_path: Path = Path("var/evidence-desk.sqlite3")
    upload_dir: Path = Path("var/uploads")
    template_dir: Path = DEFAULT_TEMPLATE_DIR
    static_dir: Path = DEFAULT_STATIC_DIR

    session_cookie_name: str = "ed_session"
    session_ttl_seconds: int = Field(default=8 * 60 * 60, ge=300)
    session_cookie_secure: bool = False
    csrf_cookie_name: str = "ed_csrf"
    csrf_cookie_max_age_seconds: int = Field(default=8 * 60 * 60, ge=300)

    max_upload_bytes: int = Field(default=25 * 1024 * 1024, ge=1024)
    log_level: str = "INFO"

    @model_validator(mode="after")
    def validate_production_secret(self) -> Settings:
        if (
            self.environment == "production"
            and self.secret_key.get_secret_value() == DEFAULT_SECRET
        ):
            raise ValueError(
                "EVIDENCE_DESK_SECRET_KEY must be set to a non-default value in production"
            )
        return self

    def ensure_directories(self) -> None:
        """Create runtime directories before the database or uploads are used."""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.upload_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance."""
    return Settings()
