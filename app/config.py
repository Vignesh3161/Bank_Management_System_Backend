"""Central configuration for the Digital Bank of India platform.

Values are environment-driven. Defaults favor local development; production
must override secrets and security-sensitive settings (validated at startup).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv


load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    cleaned = raw.strip()
    try:
        return int(cleaned)
    except ValueError:
        # Tolerate pasted notes after a number (e.g. "100000000SOME NOTE")
        # so a stray suffix cannot crash application startup.
        match = re.match(r"^[-+]?\d+", cleaned)
        if match:
            return int(match.group(0))
        return default


def _env_csv(name: str, default: str) -> list[str]:
    raw = os.getenv(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


APP_ENV = os.getenv("APP_ENV", "development").strip().lower()  # development|test|staging|production
APP_NAME = os.getenv("APP_NAME", "Digital Bank of India")
APP_VERSION = os.getenv("APP_VERSION", "2.1.0")

def _normalize_database_url(raw: str) -> str:
    """Return a SQLAlchemy PostgreSQL URL suitable for the current network.

    - ``postgres://`` / ``postgresql://`` become ``postgresql+psycopg2://``.
    - Supabase's direct ``db.<ref>.supabase.co`` host is IPv6-only, and Render
      has no outbound IPv6. Rewrite direct Supabase URLs to the IPv4 shared
      pooler host and pooler username ``postgres.<ref>``. Override the host or
      port with ``SUPABASE_POOLER_HOST`` / ``SUPABASE_POOLER_PORT``; set
      ``SUPABASE_POOLER_HOST`` to an empty string to disable the rewrite.
    """
    url = raw.strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]

    parts = urlsplit(url)
    host = parts.hostname or ""
    pooler_host = os.getenv(
        "SUPABASE_POOLER_HOST", "aws-1-ap-northeast-1.pooler.supabase.com"
    ).strip()
    if not (parts.scheme.startswith("postgresql") and pooler_host):
        return url
    if not (host.startswith("db.") and host.endswith(".supabase.co")):
        return url

    ref = host[len("db."):-len(".supabase.co")]
    if not ref:
        return url

    userinfo, at, _ = parts.netloc.rpartition("@")
    if not at:
        return url
    username, colon, password = userinfo.partition(":")
    if username == "postgres" or username == f"postgres.{ref}":
        userinfo = f"postgres.{ref}{colon}{password}"

    port = os.getenv("SUPABASE_POOLER_PORT", "").strip() or (str(parts.port) if parts.port else "5432")
    netloc = f"{userinfo}@{pooler_host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


_raw_db_url = _normalize_database_url(
    os.getenv("DATABASE_URL", "postgresql+psycopg2://bank:bank_dev_password@localhost:5432/digital_bank")
)
DATABASE_URL = _raw_db_url
REDIS_URL = os.getenv("REDIS_URL", "").strip()

# Auth / tokens. Override SECRET_KEY outside local development.
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-insecure-secret-change-me-please-0123456789")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = _env_int("ACCESS_TOKEN_MINUTES", 15)
REFRESH_TOKEN_DAYS = _env_int("REFRESH_TOKEN_DAYS", 7)

# Money is always integer paise (1 INR = 100 paise).
PER_TXN_MAX_PAISE = _env_int("PER_TXN_MAX_PAISE", 50_000_000)       # Rs 5,00,000
HIGH_VALUE_PAISE = _env_int("HIGH_VALUE_PAISE", 20_000_000)          # Rs 2,00,000 -> manager approval
DAILY_LIMIT_PAISE = _env_int("DAILY_LIMIT_PAISE", 100_000_000)       # Rs 10,00,000 / day
TELLER_HIGH_VALUE_PAISE = _env_int("TELLER_HIGH_VALUE_PAISE", 5_000_000)  # Rs 50,000

# Fraud thresholds.
STEP_UP_SCORE = _env_int("STEP_UP_SCORE", 40)
HOLD_SCORE = _env_int("HOLD_SCORE", 70)

# Demo-only OTP. Never enable a fixed OTP in production.
DEMO_OTP_ENABLED = _env_bool("DEMO_OTP_ENABLED", True)
DEMO_OTP = os.getenv("DEMO_OTP", "123456")

# Login protection: a short-lived per-email lockout complements the per-IP
# request limiter, so distributed guessing against one account still stops.
LOGIN_MAX_ATTEMPTS = _env_int("LOGIN_MAX_ATTEMPTS", 5)
LOGIN_WINDOW_MINUTES = _env_int("LOGIN_WINDOW_MINUTES", 15)
LOGIN_LOCK_MINUTES = _env_int("LOGIN_LOCK_MINUTES", 15)

# Web / security.
CORS_ORIGINS = _env_csv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
RATE_LIMIT_ENABLED = _env_bool("RATE_LIMIT_ENABLED", True)
RATE_LIMIT_BACKEND = os.getenv("RATE_LIMIT_BACKEND", "memory").strip().lower()  # memory|redis
COOKIE_SECURE = _env_bool("COOKIE_SECURE", False)
MAX_REQUEST_BYTES = _env_int("MAX_REQUEST_BYTES", 1_000_000)
TRUST_PROXY_HEADERS = _env_bool("TRUST_PROXY_HEADERS", False)
TRUSTED_PROXY_CIDRS = _env_csv("TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
EXPOSE_METRICS_PUBLIC = _env_bool("EXPOSE_METRICS_PUBLIC", True)
METRICS_AUTH_TOKEN = os.getenv("METRICS_AUTH_TOKEN", "").strip()

AUDIT_GENESIS_HASH = "0" * 64

# Semantic search (local embeddings, no external API key).
SEMANTIC_SEARCH_ENABLED = _env_bool("SEMANTIC_SEARCH_ENABLED", True)
SEMANTIC_MODEL = os.getenv("SEMANTIC_MODEL", "minishlab/potion-base-8M")
SEMANTIC_FORCE_HASH = _env_bool("SEMANTIC_FORCE_HASH", False)

# Google Gemini AI integration (Interactions API via google-genai).
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-4-hydrogen").strip() or "gemini-4-hydrogen"
GEMINI_ENABLED = _env_bool("GEMINI_ENABLED", bool(GEMINI_API_KEY))
GEMINI_TIMEOUT_SECONDS = _env_int("GEMINI_TIMEOUT_SECONDS", 15)

# Password reset / MFA
PASSWORD_RESET_MINUTES = _env_int("PASSWORD_RESET_MINUTES", 30)
EXPOSE_RESET_TOKEN = _env_bool("EXPOSE_RESET_TOKEN", APP_ENV != "production")  # dev convenience; disable in prod
MFA_ISSUER = os.getenv("MFA_ISSUER", APP_NAME)

# Startup / schema behavior
AUTO_CREATE_DB = _env_bool("AUTO_CREATE_DB", APP_ENV != "production")  # use migrations in production
AUTO_SEED_DEMO = _env_bool("AUTO_SEED_DEMO", APP_ENV != "production")

# Observability.
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
LOG_FORMAT = os.getenv("LOG_FORMAT", "plain").strip().lower()  # plain|json

# Role names used across the app.
ROLE_CUSTOMER = "customer"
ROLE_TELLER = "teller"
ROLE_MANAGER = "manager"
ROLE_COMPLIANCE = "compliance"
ROLE_AUDITOR = "auditor"
ROLE_ADMIN = "admin"
ROLE_SUPER_ADMIN = "super_admin"
ROLE_FINANCE_OFFICER = "finance_officer"
ROLE_KYC_OFFICER = "kyc_officer"
ROLE_LOAN_OFFICER = "loan_officer"
ALL_ROLES = {
    ROLE_CUSTOMER,
    ROLE_TELLER,
    ROLE_MANAGER,
    ROLE_COMPLIANCE,
    ROLE_AUDITOR,
    ROLE_ADMIN,
    ROLE_SUPER_ADMIN,
    ROLE_FINANCE_OFFICER,
    ROLE_KYC_OFFICER,
    ROLE_LOAN_OFFICER,
}
STAFF_ROLES = ALL_ROLES - {ROLE_CUSTOMER}


@dataclass(frozen=True)
class ConfigIssue:
    level: str  # error|warning
    message: str


def validate_runtime_config() -> list[ConfigIssue]:
    issues: list[ConfigIssue] = []
    production = APP_ENV == "production"
    secret_is_default = SECRET_KEY == "dev-only-insecure-secret-change-me-please-0123456789"

    if len(SECRET_KEY) < 32:
        issues.append(ConfigIssue("error" if production else "warning", "SECRET_KEY must be at least 32 characters."))
    if secret_is_default:
        issues.append(ConfigIssue("error" if production else "warning", "SECRET_KEY is using the insecure development default."))
    if production and not COOKIE_SECURE:
        issues.append(ConfigIssue("error", "COOKIE_SECURE must be enabled in production (HTTPS only)."))
    if production and DEMO_OTP_ENABLED:
        issues.append(ConfigIssue("error", "DEMO_OTP_ENABLED must be disabled in production."))
    if production and DATABASE_URL.startswith("sqlite"):
        issues.append(ConfigIssue("error", "SQLite is not allowed in production; use PostgreSQL."))
    if production and RATE_LIMIT_BACKEND == "redis" and not REDIS_URL:
        issues.append(ConfigIssue("error", "REDIS_URL is required when RATE_LIMIT_BACKEND=redis."))
    if production and not EXPOSE_METRICS_PUBLIC and not METRICS_AUTH_TOKEN:
        issues.append(ConfigIssue("warning", "Metrics are not public and no METRICS_AUTH_TOKEN is set; /metrics will be unavailable without an edge auth policy."))
    if production and any(origin.startswith("http://localhost") or origin.startswith("http://127.") for origin in CORS_ORIGINS):
        issues.append(ConfigIssue("warning", "CORS_ORIGINS contains local development origins in production."))
    if ACCESS_TOKEN_MINUTES <= 0 or REFRESH_TOKEN_DAYS <= 0:
        issues.append(ConfigIssue("error", "Token TTL settings must be positive."))
    return issues


def enforce_runtime_config() -> None:
    issues = validate_runtime_config()
    errors = [issue.message for issue in issues if issue.level == "error"]
    if errors:
        raise RuntimeError("Invalid production configuration: " + " | ".join(errors))

# DB / RLS (enable only when sql/rls.sql has been applied and app uses a non-owner role)
DB_RLS_CONTEXT = _env_bool("DB_RLS_CONTEXT", False)
