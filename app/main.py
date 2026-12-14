"""FastAPI application: middleware, error handling and routers.

Enterprise Core Banking System - Modular Monolith.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from contextlib import asynccontextmanager
from ipaddress import ip_address, ip_network

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select, text
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import (
    APP_ENV,
    APP_NAME,
    APP_VERSION,
    CORS_ORIGINS,
    EXPOSE_METRICS_PUBLIC,
    MAX_REQUEST_BYTES,
    METRICS_AUTH_TOKEN,
    RATE_LIMIT_ENABLED,
    TRUST_PROXY_HEADERS,
    TRUSTED_PROXY_CIDRS,
    enforce_runtime_config,
)
from app.context import client_ip_var, request_id_var
from app.db import SessionLocal, engine, init_db
from app.errors import AppError
from app.logging_setup import configure_logging
from app.models import Account, Approval, AuditLog, Hold, LedgerTransaction, User
from app.rate_limit import check_rate_limit
from app.routers import (
    accounts,
    admin,
    approvals,
    audit,
    auth,
    card,
    compliance,
    insights,
    kyc,
    ledger,
    loan,
    ops,
    payees,
    search,
    teller,
    transfers,
    upi,
)
from app.seed import seed_demo_data

configure_logging()
logger = logging.getLogger("dbi.api")


@asynccontextmanager
async def lifespan(_: FastAPI):
    enforce_runtime_config()
    init_db()
    from app.config import AUTO_SEED_DEMO

    if AUTO_SEED_DEMO:
        with SessionLocal() as session:
            seed_demo_data(session)
    logger.info("application_started", extra={"path": "/", "status_code": 0})
    yield


app = FastAPI(
    title=f"{APP_NAME} API",
    version=APP_VERSION,
    description=(
        "Core banking platform demo: double-entry ledger, RBAC, fraud gating, "
        "maker-checker, session-bound auth, hash-chained audit, semantic search, "
        "explainable AI insights and operational controls."
    ),
    lifespan=lifespan,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-ID"],
    expose_headers=["X-Request-ID"],
)

_RATE_RULES = [
    ("/api/v1/auth/login", 10, 60),
    ("/api/v1/auth/register", 5, 60),
    ("/api/v1/auth/change-password", 10, 60),
    ("/api/v1/auth/refresh", 30, 60),
    ("/api/v1/transfers", 20, 60),
    ("/api/v1/teller", 20, 60),
]

_STARTED_AT = time.monotonic()
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_TRUSTED_PROXIES = [ip_network(value) for value in TRUSTED_PROXY_CIDRS]


def _normalise_path(path: str) -> str:
    return _UUID_RE.sub("{id}", path)


def _is_trusted_proxy(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    return any(addr in network for network in _TRUSTED_PROXIES)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    if not TRUST_PROXY_HEADERS or not _is_trusted_proxy(peer):
        return peer
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        candidate = forwarded.split(",")[0].strip()
        try:
            ip_address(candidate)
            return candidate
        except ValueError:
            return peer
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        try:
            ip_address(real_ip.strip())
            return real_ip.strip()
        except ValueError:
            return peer
    return peer


_METRICS_LOCK = threading.Lock()
_METRICS: dict = {
    "requests": 0,
    "errors": 0,
    "latency_ms": 0.0,
    "statuses": {},
    "paths": {},
}


def _record_metrics(path: str, status_code: int, elapsed_ms: float) -> None:
    norm = _normalise_path(path)
    status = str(status_code)
    with _METRICS_LOCK:
        _METRICS["requests"] += 1
        _METRICS["latency_ms"] += elapsed_ms
        _METRICS["statuses"][status] = _METRICS["statuses"].get(status, 0) + 1
        _METRICS["paths"][norm] = _METRICS["paths"].get(norm, 0) + 1
        if status_code >= 400:
            _METRICS["errors"] += 1


def _rate_check(ip: str, path: str) -> tuple[bool, int]:
    limit, window, bucket = 120, 60, "default"
    for prefix, rule_limit, rule_window in _RATE_RULES:
        if path.startswith(prefix):
            limit, window, bucket = rule_limit, rule_window, prefix
            break
    allowed, retry_after = check_rate_limit(ip=ip, bucket=bucket, limit=limit, window_seconds=window)
    return allowed, (retry_after or window)


def _problem(status: int, code: str, detail: str, *, title: str | None = None, extra: dict | None = None) -> dict:
    body = {
        "type": "about:blank",
        "title": title or code,
        "status": status,
        "code": code,
        "detail": detail,
    }
    if extra:
        body.update(extra)
    return body


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        client_ip = _client_ip(request)
        started = time.perf_counter()
        req_token = request_id_var.set(request_id)
        ip_token = client_ip_var.set(client_ip)
        status_code = 500
        try:
            declared_length = request.headers.get("content-length")
            if declared_length:
                try:
                    if int(declared_length) > MAX_REQUEST_BYTES:
                        status_code = 413
                        response = JSONResponse(
                            status_code=413,
                            content=_problem(413, "payload_too_large", "Request body is too large"),
                            headers={"X-Request-ID": request_id},
                        )
                        _record_metrics(request.url.path, status_code, (time.perf_counter() - started) * 1000)
                        return response
                except ValueError:
                    pass
            if RATE_LIMIT_ENABLED:
                allowed, retry_after = _rate_check(client_ip, request.url.path)
                if not allowed:
                    status_code = 429
                    response = JSONResponse(
                        status_code=429,
                        content=_problem(
                            429,
                            "rate_limited",
                            f"Rate limit exceeded. Try again in {retry_after} second(s).",
                            title="rate_limited",
                        ),
                        headers={"Retry-After": str(retry_after), "X-Request-ID": request_id},
                    )
                    _record_metrics(request.url.path, status_code, (time.perf_counter() - started) * 1000)
                    return response
            response = await call_next(request)
            status_code = response.status_code
            _record_metrics(request.url.path, status_code, (time.perf_counter() - started) * 1000)
        finally:
            request_id_var.reset(req_token)
            client_ip_var.reset(ip_token)

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        if request.url.scheme == "https" or APP_ENV == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"

        if request.url.path not in {"/health", "/ready", "/metrics"}:
            logger.info(
                "request",
                extra={
                    "method": request.method,
                    "path": _normalise_path(request.url.path),
                    "status_code": status_code,
                    "duration_ms": elapsed_ms,
                    "client_ip": client_ip,
                },
            )
        return response


app.add_middleware(RequestContextMiddleware)


@app.exception_handler(AppError)
async def app_error_handler(_: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content=_problem(exc.status_code, exc.code, exc.message),
    )


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content=_problem(
            422,
            "validation_error",
            "Request validation failed",
            extra={"errors": jsonable_encoder(exc.errors())},
        ),
    )


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": APP_NAME, "version": APP_VERSION, "env": APP_ENV}


@app.get("/ready")
def ready() -> dict:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(status_code=503, content={"status": "not_ready"})
    return {"status": "ready"}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics(request: Request) -> PlainTextResponse:
    if not EXPOSE_METRICS_PUBLIC:
        token = request.headers.get("X-Metrics-Token") or ""
        if not METRICS_AUTH_TOKEN or token != METRICS_AUTH_TOKEN:
            return PlainTextResponse("forbidden\n", status_code=403)

    with SessionLocal() as session:
        user_count = session.scalar(select(func.count(User.id))) or 0
        account_count = session.scalar(select(func.count(Account.id))) or 0
        txn_count = session.scalar(select(func.count(LedgerTransaction.id))) or 0
        audit_count = session.scalar(select(func.count(AuditLog.id))) or 0
        pending_approvals = session.scalar(
            select(func.count(Approval.id)).where(Approval.status == "pending")
        ) or 0
        active_holds = session.scalar(
            select(func.count(Hold.id)).where(Hold.status == "active")
        ) or 0

    with _METRICS_LOCK:
        snapshot = {
            "requests": _METRICS["requests"],
            "errors": _METRICS["errors"],
            "latency_ms": _METRICS["latency_ms"],
            "statuses": dict(_METRICS["statuses"]),
            "paths": dict(_METRICS["paths"]),
        }

    lines = [
        "# HELP dbi_http_requests_total Total HTTP requests.",
        "# TYPE dbi_http_requests_total counter",
        f"dbi_http_requests_total {snapshot['requests']}",
        "# HELP dbi_http_errors_total Total HTTP 4xx/5xx responses.",
        "# TYPE dbi_http_errors_total counter",
        f"dbi_http_errors_total {snapshot['errors']}",
        "# HELP dbi_http_request_duration_ms_total Total request duration in milliseconds.",
        "# TYPE dbi_http_request_duration_ms_total counter",
        f"dbi_http_request_duration_ms_total {snapshot['latency_ms']:.2f}",
        "# HELP dbi_uptime_seconds Process uptime in seconds.",
        "# TYPE dbi_uptime_seconds gauge",
        f"dbi_uptime_seconds {time.monotonic() - _STARTED_AT:.2f}",
        "# HELP dbi_users_total Total users.",
        "# TYPE dbi_users_total gauge",
        f"dbi_users_total {user_count}",
        "# HELP dbi_accounts_total Total accounts.",
        "# TYPE dbi_accounts_total gauge",
        f"dbi_accounts_total {account_count}",
        "# HELP dbi_ledger_transactions_total Total ledger transactions.",
        "# TYPE dbi_ledger_transactions_total gauge",
        f"dbi_ledger_transactions_total {txn_count}",
        "# HELP dbi_audit_records_total Total audit records.",
        "# TYPE dbi_audit_records_total gauge",
        f"dbi_audit_records_total {audit_count}",
        "# HELP dbi_pending_approvals Pending approvals.",
        "# TYPE dbi_pending_approvals gauge",
        f"dbi_pending_approvals {pending_approvals}",
        "# HELP dbi_active_holds Active holds.",
        "# TYPE dbi_active_holds gauge",
        f"dbi_active_holds {active_holds}",
        "# HELP dbi_domain_records Domain record gauges (labeled).",
        "# TYPE dbi_domain_records gauge",
        f'dbi_domain_records{{table="users"}} {user_count}',
        f'dbi_domain_records{{table="accounts"}} {account_count}',
        f'dbi_domain_records{{table="ledger_transactions"}} {txn_count}',
        f'dbi_domain_records{{table="audit_log"}} {audit_count}',
        f'dbi_domain_records{{table="pending_approvals"}} {pending_approvals}',
        f'dbi_domain_records{{table="active_holds"}} {active_holds}',
    ]
    for status, count in sorted(snapshot["statuses"].items()):
        lines.append(f'dbi_http_requests_by_status_total{{status="{status}"}} {count}')
    for path, count in sorted(snapshot["paths"].items()):
        safe = path.replace('"', "")
        lines.append(f'dbi_http_requests_by_path_total{{path="{safe}"}} {count}')
    return PlainTextResponse("\n".join(lines) + "\n")


# Router wiring - all module routers under /api/v1
app.include_router(auth.router, prefix="/api/v1")
app.include_router(accounts.router, prefix="/api/v1")
app.include_router(transfers.router, prefix="/api/v1")
app.include_router(approvals.router, prefix="/api/v1")
app.include_router(teller.router, prefix="/api/v1")
app.include_router(payees.router, prefix="/api/v1")
app.include_router(audit.router, prefix="/api/v1")
app.include_router(compliance.router, prefix="/api/v1")
app.include_router(admin.router, prefix="/api/v1")
app.include_router(search.router, prefix="/api/v1")
app.include_router(insights.router, prefix="/api/v1")
app.include_router(ops.router, prefix="/api/v1")
app.include_router(kyc.router, prefix="/api/v1")
app.include_router(loan.router, prefix="/api/v1")
app.include_router(card.router, prefix="/api/v1")
app.include_router(ledger.router, prefix="/api/v1")
app.include_router(upi.router, prefix="/api/v1")