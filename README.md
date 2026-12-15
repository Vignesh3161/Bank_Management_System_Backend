# Digital Bank of India — Backend API

This is the **backend-only deployment package** for the Digital Bank of India
core-banking demo: a FastAPI service built around an immutable, double-entry
ledger. It ships without the React frontend, test suite, design documents or
environment templates — only what the API needs to run.

> Synthetic demo data only. No real money, payment rails, KYC vendors or real
> customer data. Not a licensed banking system.

## What this project actually implements

| Capability | How it is done here |
| --- | --- |
| Double-entry ledger | Money stored as integer **paise**; every transfer writes one debit and one credit. Balances are derived, never stored as a mutable number. Corrections are append-only reversals (`reversal_of_id`). |
| Concurrency | `SELECT … FOR UPDATE` on both accounts in stable ID order on PostgreSQL; a process lock serialises writes on SQLite. |
| Idempotency | `Idempotency-Key` is unique per initiator; retries replay the original transaction, reuse with different data returns `409`. |
| Fraud gating | Deterministic `rules-v1` score: `<40` posts, `40–69` needs OTP step-up, `≥70` (or ≥ ₹2,00,000) is held for manager approval. |
| Holds and approvals | Pending transfers reserve available balance. Maker-checker queue; a manager cannot approve their own request; funds are re-checked at posting time. |
| Auth | Argon2id password hashing, short-lived JWT access tokens bound to a rotating refresh-token family with reuse detection, per-email login lockout, session review/revocation. |
| RBAC | `customer`, `teller`, `manager`, `compliance`, `auditor`, `admin` — route and data-scope enforcement. |
| Audit | `row_hash = sha256(prev_hash + canonical_payload)`; one-click verification detects edited fields, broken links and truncated chains. |
| Search and insights | Local Model2Vec embeddings for semantic search over audit/ledger records; explainable spending insights and forecasts, with optional Google Gemini synthesis. |
| Operations | Reconciliation trial balance, persisted EOD snapshots, CSV statements with formula-injection escaping. |
| Hardening | Request IDs, security headers, request-size caps, per-IP rate limits (memory or Redis), structured error envelope, health/readiness endpoints, Prometheus-style metrics, CORS allow-list. |

## Package layout

```
backend/
├── app/
│   ├── main.py            # FastAPI app: middleware, error handlers, router wiring
│   ├── config.py          # environment config + startup production validation
│   ├── db.py              # engine, sessions, row locks, init_db, optional RLS context
│   ├── security.py        # Argon2id hashing, JWT issue/decode
│   ├── models.py          # SQLAlchemy ORM models
│   ├── schemas.py         # Pydantic request/response schemas
│   ├── rbac.py            # role matrix and permission checks
│   ├── fraud.py           # deterministic fraud scoring
│   ├── audit.py           # hash-chained audit log
│   ├── rate_limit.py      # memory / Redis rate limiting
│   ├── context.py, deps.py, errors.py, logging_setup.py
│   ├── seed.py, seed_comprehensive.py
│   ├── worker_outbox.py   # outbox worker entrypoint
│   ├── routers/           # 17 HTTP route modules
│   └── services/          # business logic for each domain
├── alembic/ + alembic.ini # migrations: baseline, enterprise auth/ops, reversals/EOD
├── sql/rls.sql            # optional PostgreSQL row-level-security policies
├── Dockerfile             # python:3.13-slim, non-root user, healthcheck, port 8000
├── docker-entrypoint.sh   # runs `alembic upgrade head` when AUTO_MIGRATE=1
├── docker-compose.yml     # local dev dependencies (PostgreSQL, Redis, Adminer)
├── docker-compose.prod.yml# backend-only production stack (postgres, redis, api, worker)
├── render.yaml            # backend-only Render blueprint (postgres, redis, api)
├── requirements.txt / pyproject.toml
├── DEPLOY.md              # short backend-only deployment checklist
└── README.md              # this file
```

## API surface

All business routes are mounted under `/api/v1` from these 17 router modules:
`auth`, `accounts`, `transfers`, `approvals`, `teller`, `payees`, `audit`,
`compliance`, `admin`, `search`, `insights`, `ops`, `kyc`, `loan`, `card`,
`ledger`, `upi`.

Infrastructure endpoints:

- `GET /health` — liveness plus app name/version/environment
- `GET /ready` — checks the database connection
- `GET /metrics` — Prometheus-style counters and gauges
- `/api/docs`, `/api/openapi.json` — interactive and machine-readable API docs

Request path: middleware (request ID, headers, rate limit) → router (schema +
role checks) → service (fraud score, holds, approvals, audit append) →
SQLAlchemy (row locks, ledger entries) → PostgreSQL triggers (append-only,
balanced transactions).

## Configuration

No `.env.example` or `.env.production.example` is included. Create
`.env.production` yourself in this folder with at least:

```dotenv
APP_ENV=production
POSTGRES_DB=digital_bank
POSTGRES_USER=bank
POSTGRES_PASSWORD=<strong-password>
DATABASE_URL=postgresql+psycopg2://bank:<strong-password>@postgres:5432/digital_bank
REDIS_URL=redis://redis:6379/0
SECRET_KEY=<random-secret-at-least-32-characters>
COOKIE_SECURE=1
DEMO_OTP_ENABLED=0
RATE_LIMIT_ENABLED=1
RATE_LIMIT_BACKEND=redis
CORS_ORIGINS=https://your-domain.example
AUTO_CREATE_DB=0
AUTO_SEED_DEMO=0
AUTO_MIGRATE=1
METRICS_AUTH_TOKEN=<random-token>
GEMINI_API_KEY=                 # optional; AI insights fall back to local rules
```

Startup validation (`app/config.py`) rejects: a short or default `SECRET_KEY`,
`COOKIE_SECURE` off in production, `DEMO_OTP_ENABLED` on in production, SQLite
as the production database, and `RATE_LIMIT_BACKEND=redis` without `REDIS_URL`.
Token TTLs must be positive and production CORS should not contain localhost.

## Deploy (backend only)

```bash
cd deploy/backend
# create .env.production as shown above
docker compose -f docker-compose.prod.yml up -d --build
curl http://localhost:8000/health
curl http://localhost:8000/ready
```

The production compose runs: `postgres` (16), `redis` (7), `api`
(`uvicorn app.main:app`, published on `${API_PORT:-8000}`) and `worker`
(`python -m app.worker_outbox`). Migrations run at API startup via the
entrypoint. Apply `sql/rls.sql` separately if you want row-level security with
a non-owner application role.

### Render (backend only)

`render.yaml` (in `deploy/backend/`) defines only `dbi-postgres`, `dbi-redis`
and `dbi-api` — no frontend service. Put it at the root of the repository you
connect to Render, then:

1. Render Dashboard → **New → Blueprint** → select that repository.
2. Fill the `sync: false` values: `SECRET_KEY` (32+ random chars) and
   `CORS_ORIGINS` (your public origin). Use the same `SECRET_KEY` on the
   optional worker if you enable it.
3. Apply. `AUTO_MIGRATE=1` runs Alembic before uvicorn starts; health check is
   `/ready`. Render's `postgres://` connection string is converted to
   `postgresql+psycopg2://` by `app/config.py`.

If your repository root is `Bank_Management` instead of `deploy/backend`,
change `dockerfilePath` to `./deploy/backend/Dockerfile` and `dockerContext`
to `./deploy/backend`.

### Render without Docker (build + start only)

Use the **Python 3** runtime with just these two commands:

- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Pre-Deploy Command: **leave empty**

Set `AUTO_CREATE_DB=1` in the Environment tab — `app/db.py` then creates all
tables on startup, so no `alembic` pre-deploy step is needed. Set
`DATABASE_URL` to your Render PostgreSQL **Internal Database URL** (the old
Supabase URL will fail), plus `SECRET_KEY` (32+ chars), `COOKIE_SECURE=1`,
`DEMO_OTP_ENABLED=0` and `RATE_LIMIT_BACKEND=memory`.

Local run without Docker:

```bash
docker compose -f docker-compose.yml up -d postgres   # local PostgreSQL
python -m venv .venv
.venv/bin/pip install -r requirements.txt
export APP_ENV=development \
       DATABASE_URL=postgresql+psycopg2://bank:bank_dev_password@localhost:5432/digital_bank \
       SECRET_KEY=local-dev-secret-at-least-32-characters
.venv/bin/python -m uvicorn app.main:app --port 8000
```

## Not included in this package

`frontend/`, `tests/`, `.venv/`, `.git/`, local `.env` files, `bank_demo.db*`,
`docs/`, environment templates, and binary design documents. `.gitignore` and
`.dockerignore` keep them out of version control and the Docker image.
