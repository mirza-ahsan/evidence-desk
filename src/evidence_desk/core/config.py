"""Application configuration loaded from environment variables and .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE_DIR = PACKAGE_ROOT / "web" / "templates"
DEFAULT_STATIC_DIR = PACKAGE_ROOT / "web" / "static"
DEFAULT_SECRET = "dev-only-insecure-secret-change-before-sharing"  # noqa: S105
DEFAULT_MAX_UPLOAD_BYTES = 2 * 1024 * 1024
# An error message, not a secret (hence the S105 suppression).
SECRET_KEY_ERROR = (
    "EVIDENCE_DESK_SECRET_KEY is missing or uses the insecure default. "  # noqa: S105
    "Run `evidence-desk init` to create a .env file with a random key."
)


class Settings(BaseSettings):
    """Runtime settings.

    Values are read from ``EVIDENCE_DESK_*`` environment variables or a local
    ``.env`` file. Outside the ``test`` environment, startup refuses a missing,
    empty or default secret key (D-27).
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

    max_upload_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_BYTES, ge=1024)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    @field_validator("log_level", mode="before")
    @classmethod
    def normalise_log_level(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value

    @model_validator(mode="after")
    def validate_secret_key(self) -> Settings:
        if self.environment == "test":
            return self
        secret = self.secret_key.get_secret_value().strip()
        if not secret or secret == DEFAULT_SECRET:
            raise ValueError(SECRET_KEY_ERROR)
        return self

    def ensure_directories(self) -> None:
        """Create runtime directories before the database or uploads are used."""
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.upload_dir.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance."""
    return Settings()
