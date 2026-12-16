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
├── render.yaml            # backend-only Render Docker blueprint (external PostgreSQL via DATABASE_URL)
├── requirements.txt / pyproject.toml
├── .env                   # local secrets only — gitignored, never commit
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

Configuration is entirely environment-driven. Local development reads the
gitignored `backend/.env`; production deployments (Render) set the same keys in
the service's **Environment** tab.

> **Sensitive information:** never commit `.env`, `.env.production`, real
> `DATABASE_URL` values, database passwords, `SECRET_KEY`, API keys, or Supabase
> project credentials. Documentation and examples intentionally use placeholders
> such as `<project-ref>` and `<your-password>`.

### Supabase connection

Use the **shared pooler (IPv4)** connection string from Supabase Dashboard →
**Connect**. The direct `db.<project-ref>.supabase.co` host is IPv6-only and
cannot connect from Render, which has no outbound IPv6.

Local `backend/.env` (gitignored — replace placeholders locally only):

```dotenv
APP_ENV=development
DATABASE_URL=postgresql+psycopg2://postgres.<project-ref>:<url-encoded-password>@aws-<index>-<region>.pooler.supabase.com:5432/postgres
SECRET_KEY=<random-secret-at-least-32-characters>
COOKIE_SECURE=0
DEMO_OTP_ENABLED=1
RATE_LIMIT_BACKEND=memory
AUTO_CREATE_DB=1
SEMANTIC_FORCE_HASH=true
```

- The pooler username is `postgres.<project-ref>` (not plain `postgres`).
- URL-encode special characters in the password (for example `@` → `%40`).
- `app/config.py` normalizes `postgres://`, `postgresql://`, and
  `postgresql+psycopg2://`, and automatically rewrites a direct Supabase
  `db.<project-ref>.supabase.co` URL to the pooler. If your Supabase project
  uses a different pooler host/port, set `SUPABASE_POOLER_HOST` /
  `SUPABASE_POOLER_PORT` in the environment.
- `.gitignore` and `.dockerignore` exclude `.env` and `.env.*` from version
  control and Docker images.

### Production Compose environment

For `docker-compose.prod.yml`, create a local `.env.production` (gitignored;
never commit it) with at least:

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

### Docker Compose (production-like local stack)

```bash
cd backend
# create .env.production as shown above (gitignored)
docker compose -f docker-compose.prod.yml up -d --build
curl http://localhost:8000/health
curl http://localhost:8000/ready
```

The production compose runs: `postgres` (16), `redis` (7), `api`
(`uvicorn app.main:app`, published on `${API_PORT:-8000}`) and `worker`
(`python -m app.worker_outbox`). Migrations run at API startup via the
entrypoint. Apply `sql/rls.sql` separately if you want row-level security with
a non-owner application role.

### Render (Docker, backend only)

`render.yaml` in this folder defines a single Docker web service (`dbi-api`)
that uses external PostgreSQL via `DATABASE_URL` — it does not provision a
Render database, Redis, or frontend service.

**Supabase connection note:** Render does not support outbound IPv6, and
Supabase's direct `db.<project-ref>.supabase.co:5432` host is IPv6-only. Use the
**shared pooler (IPv4)** connection string from Supabase Dashboard → Connect:

```dotenv
DATABASE_URL=postgresql+psycopg2://postgres.<project-ref>:<url-encoded-password>@aws-<index>-<region>.pooler.supabase.com:5432/postgres
```

Do not use the direct host on Render. `app/config.py` also rewrites a direct
Supabase URL to the pooler automatically, so an older Render `DATABASE_URL`
value can still connect after redeploy; verify the result in the Render logs.
Override the pooler target with `SUPABASE_POOLER_HOST` / `SUPABASE_POOLER_PORT`
if your project uses a different host or port.

**Option A — deploy from Git with the Dockerfile (recommended)**

1. Push this `backend/` folder to the GitHub repo Render connects to.
2. Render Dashboard → **New → Web Service** → connect the repo.
3. Set **Language** to **Docker**, **Dockerfile Path** `./Dockerfile`,
   **Docker Context** `.`, **Health Check Path** `/ready`.
4. Add the environment variables below, then click **Deploy**.

**Option B — deploy a prebuilt image from Docker Hub**

```bash
cd backend
docker build --platform linux/amd64 -t <dockerhub-user>/bank-backend:latest .
docker login
docker push <dockerhub-user>/bank-backend:latest
```

Then in Render: **New → Web Service → Existing Image**, Image URL
`docker.io/<dockerhub-user>/bank-backend:latest` (add a registry credential if
private), health check `/ready`, add the environment variables below, deploy.
Image-backed services do not auto-deploy on new pushes; click **Manual Deploy →
Deploy latest reference** (or call the deploy hook).

**Option C — Render Blueprint**

**New → Blueprint** → select the repo containing `render.yaml`, then fill
`DATABASE_URL`, `SECRET_KEY`, and `CORS_ORIGINS` when prompted.

**Required environment variables on Render**

Set these in the Render **Environment** tab (never commit real values):

```dotenv
APP_ENV=production
DATABASE_URL=postgresql+psycopg2://postgres.<project-ref>:<url-encoded-password>@aws-<index>-<region>.pooler.supabase.com:5432/postgres
SECRET_KEY=<random 32+ characters; generate with: openssl rand -hex 32>
COOKIE_SECURE=1
DEMO_OTP_ENABLED=0
RATE_LIMIT_BACKEND=memory
AUTO_CREATE_DB=1
AUTO_MIGRATE=0
AUTO_SEED_DEMO=0
SEMANTIC_FORCE_HASH=true
CORS_ORIGINS=https://your-frontend.example
```

`AUTO_CREATE_DB=1` creates missing tables and applies the Postgres hardening SQL
on startup. Keep `AUTO_MIGRATE=0` unless you manage the schema with Alembic.
Do not set `PORT`; Render injects it and the container listens on it.

After deploy:

```bash
curl https://<your-service>.onrender.com/health
curl https://<your-service>.onrender.com/ready
```

Expected: `/health` returns `200` and `/ready` returns `{"status":"ready"}`.
The first boot can take ~30–60 seconds while it connects to Supabase.

### Render without Docker (Python runtime)

Use the **Python 3** runtime with these two commands:

- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
- Pre-Deploy Command: **leave empty**

Use the same Supabase shared pooler `DATABASE_URL` and environment variables as
above. Do not use the direct `db.<project-ref>.supabase.co` host on Render — it
is IPv6-only.

### Local run without Docker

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
