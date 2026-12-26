"""Application configuration loaded from environment variables.

Keep secrets in a local `.env` file excluded by `.gitignore`.
Do not hardcode API keys or expose secret values in API responses or logs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

# Load backend/.env if present without overriding already-exported env vars.
BACKEND_DIR = Path(__file__).resolve().parents[2]
load_dotenv(BACKEND_DIR / ".env", override=False)


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for the QRShield API."""

    app_name: str = "QRShield API"
    app_version: str = "0.1.0"
    environment: str = "development"
    debug: bool = False
    max_payload_length: int = 4096
    cors_origins: tuple[str, ...] = field(default_factory=tuple)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings built from environment variables."""
    return Settings(
        app_name=os.getenv("QRSHIELD_APP_NAME", "QRShield API"),
        app_version=os.getenv("QRSHIELD_APP_VERSION", "0.1.0"),
        environment=os.getenv("QRSHIELD_ENVIRONMENT", "development"),
        debug=_parse_bool(os.getenv("QRSHIELD_DEBUG"), default=False),
        max_payload_length=int(os.getenv("QRSHIELD_MAX_PAYLOAD_LENGTH", "4096")),
        cors_origins=_parse_csv(os.getenv("QRSHIELD_CORS_ORIGINS")),
    )
