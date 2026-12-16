"""Central configuration for Enterprise Core Banking System.

Environment-driven. Production overrides secrets and security-sensitive values,
validated at startup via validate_runtime_config().
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


load_dotenv(Path(__file__).resolve().parents[3] / ".env")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.getenv(name)
    if raw is None:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # Application
    APP_ENV: str = "development"
    APP_NAME: str = "Enterprise Core Banking"
    APP_VERSION: str = "1.0.0"

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://dbi_app:dbi_app_password@localhost:5432/enterprise_bank"
    REDIS_URL: str = ""

    # Auth / tokens
    SECRET_KEY: str = "dev-secret-key-change-in-production-0123456789"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_MINUTES: int = 15
    REFRESH_TOKEN_DAYS: int = 7

    # Money limits (paise)
    PER_TXN_MAX_PAISE: int = 50_000_000
    HIGH_VALUE_PAISE: int = 20_000_000
    DAILY_LIMIT_PAISE: int = 100_000_000

    # Fraud thresholds
    STEP_UP_SCORE: int = 40
    HOLD_SCORE: int = 70

    # Demo OTP
    DEMO_OTP_ENABLED: bool = True
    DEMO_OTP: str = "123456"

    # Login protection
    LOGIN_MAX_ATTEMPTS: int = 5
    LOGIN_WINDOW_MINUTES: int = 15
    LOGIN_LOCK_MINUTES: int = 15

    # Web / security
    CORS_ORIGINS: str | list[str] = Field(default="http://localhost:5173")
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_BACKEND: str = "memory"
    COOKIE_SECURE: bool = False
    MAX_REQUEST_BYTES: int = 1_000_000

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def _parse_cors_origins(cls, v: object) -> list[str]:
        if isinstance(v, list):
            return [str(item) for item in v]
        if isinstance(v, str):
            return [item.strip() for item in v.split(",") if item.strip()]
        return ["http://localhost:5173"]

    # Observability
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "plain"

    # Startup behavior
    AUTO_CREATE_DB: bool = True
    AUTO_SEED_DEMO: bool = True

    # Messaging
    KAFKA_BOOTSTRAP_SERVERS: str = ""

    # Password reset / MFA
    PASSWORD_RESET_MINUTES: int = 30
    EXPOSE_RESET_TOKEN: bool = True
    MFA_ISSUER: str = "Enterprise Core Banking"

    # Role names
    ROLE_CUSTOMER: str = "customer"
    ROLE_TELLER: str = "teller"
    ROLE_MANAGER: str = "manager"
    ROLE_COMPLIANCE: str = "compliance"
    ROLE_AUDITOR: str = "auditor"
    ROLE_ADMIN: str = "admin"
    ROLE_SUPER_ADMIN: str = "super_admin"

    STAFF_ROLES: set[str] = {
        ROLE_TELLER, ROLE_MANAGER, ROLE_COMPLIANCE, ROLE_AUDITOR, ROLE_ADMIN, ROLE_SUPER_ADMIN,
    }


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()


def validate_runtime_config() -> list[str]:
    issues: list[str] = []
    production = settings.APP_ENV == "production"

    if len(settings.SECRET_KEY) < 32:
        issues.append("SECRET_KEY must be at least 32 characters.")
    if settings.SECRET_KEY == "dev-secret-key-change-in-production-0123456789":
        issues.append("SECRET_KEY is using the insecure development default.")
    if production and not settings.COOKIE_SECURE:
        issues.append("COOKIE_SECURE must be enabled in production.")
    if production and settings.DEMO_OTP_ENABLED:
        issues.append("DEMO_OTP_ENABLED must be disabled in production.")
    if production and settings.DATABASE_URL.startswith("sqlite"):
        issues.append("SQLite is not allowed in production; use PostgreSQL.")
    if production and settings.RATE_LIMIT_BACKEND == "redis" and not settings.REDIS_URL:
        issues.append("REDIS_URL is required when RATE_LIMIT_BACKEND=redis.")
    if settings.ACCESS_TOKEN_MINUTES <= 0 or settings.REFRESH_TOKEN_DAYS <= 0:
        issues.append("Token TTL settings must be positive.")

    return issues


def enforce_runtime_config() -> None:
    issues = validate_runtime_config()
    if issues:
        raise RuntimeError("Invalid runtime configuration: " + " | ".join(issues))