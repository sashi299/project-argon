# Project ARGON v3.1 - Isolated Threat-Intelligence / OSINT Research Platform

Analysts investigate hidden-service sources **without exposing their own device or network**: a disposable sandbox fetches
content through Tor, a Content-Disarm-and-Reconstruction (CDR) gateway turns it into inert text + a re-encoded screenshot, and a
planner/reader layer produces cited summaries and IOCs. Every action goes into a tamper-evident audit chain.

> **Read `docs/IMPLEMENTATION_STATUS.md` first.** It states exactly what is real, what is simulated, and what is roadmap.
> v3.1 is a research/hackathon prototype. It is **not** certified, not legally reviewed, and not ready for unsupervised production use.

## Layout
```
backend/   FastAPI API, policy engine, auth/RBAC, audit ledger, crawler, orchestrator, sandbox backends, manage.py CLI
sandbox/   CDR worker + media CDR + url_guard (runs inside the isolated container)
tor-proxy/ Tor daemon container (the ONLY component with a route out)
frontend/  Next.js analyst workstation
tests/     147 pytest tests (141 passed, 6 skipped when external services offline)
docs/      status, PRD/TRD v4, threat model, review-fix log, Postgres hardening SQL
```

## Quick start (development, SQLite, synthetic fixtures only)
```bash
cp .env.example .env                       # fill ARGON_JWT_SECRET / ARGON_AUDIT_KEY / ARGON_DATA_KEY (commands inside)
python -m venv .venv && . .venv/bin/activate
pip install -r backend/requirements-dev.txt && playwright install firefox
export $(grep -v '^#' .env | xargs)        # ARGON_ENV=dev, ARGON_SEED_DEMO=1 ...
cd backend && uvicorn main:app --reload    # first start prints demo passwords + TOTP secret ONCE
cd ../frontend && npm install && npm run dev   # http://localhost:3000   (NEXT_PUBLIC_API_URL to override API base)
cd .. && pytest -q
```
Log in with the printed demo credentials + a code from any authenticator app (scan the TOTP secret).
Dev mode uses `fixture://` pages: **synthetic data, no network, no isolation** (the local backend is a plain child process).

## Production-shaped deployment (Docker isolation)
```bash
docker compose --profile build build sandbox-image    # builds argon-sandbox:3.1
docker compose up -d tor-proxy                        # needs TOR_CONTROL_PASSWORD in .env
export ARGON_ENV=production SANDBOX_BACKEND=docker ARGON_JWT_SECRET=... ARGON_AUDIT_KEY=... ARGON_DATA_KEY=... \
       DATABASE_URL=postgresql+psycopg2://argon:...@localhost:5432/argon_osint TOR_CONTROL_HOST=127.0.0.1 TOR_CONTROL_PASSWORD=...
cd backend && alembic upgrade head                    # applies schema migrations and audit hardening triggers
python manage.py create-tenant ten-acme "Acme SOC"
python manage.py create-user ten-acme alice@acme.example analyst        # prompts for password, prints TOTP URI
uvicorn main:app --host 127.0.0.1 --port 8000       # behind a TLS-terminating reverse proxy
```
The backend refuses to start in production without the secrets, and refuses demo seeding / fixtures / lab simulation.
Run the backend on the host (it launches sandbox containers through the Docker CLI); do not mount `docker.sock` into a network-facing container.
Database schema management in production is handled via Alembic (`alembic upgrade head`), which also applies PostgreSQL audit hardening triggers (`docs/postgres_audit_hardening.sql`).

## Security model in one paragraph
Every route except `/`, `/v1/health`, `/v1/auth/login` needs a bearer token; users must exist, be ACTIVE and match the token's role/tenant;
MFA is mandatory; logins are throttled. Targets pass an SSRF guard twice (backend + sandbox). The sandbox container is attached only to an
internal network whose sole peer is the Tor proxy, runs read-only with all capabilities dropped, and never sees backend secrets.
Sensitive columns are Fernet-encrypted. The audit chain is append-only (DB triggers), fork-proof (UNIQUE prev-hash) and anchored by signed checkpoints.
