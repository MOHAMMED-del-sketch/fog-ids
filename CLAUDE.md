# Production & High-Concurrency Engineering Rules

These apply whenever you write or refactor backend, database, or infrastructure code in this repo.
The app lives in `saved_model/` (FastAPI, sync `def` endpoints, SQLAlchemy Core). Read README.md first.

## 1. Database & concurrency
- Production runs on PostgreSQL (`FOG_DATABASE_URL=postgresql+psycopg://...`). SQLite stays only for local dev
  and the in-memory test DB. Never add code that works only on SQLite, and never ship a deployment that uses it.
- All DB access goes through `storage.Store`. Keep the explicit pool settings there (`pool_size`, `max_overflow`,
  `pool_timeout`, `pool_pre_ping`, `statement_timeout`). workers × (pool_size + max_overflow) must stay under
  Postgres `max_connections`.
- Anything that must be atomic across processes (audit chain, incident grouping) needs a Postgres lock
  (`LOCK TABLE` / `pg_advisory_xact_lock`). `threading.Lock` only covers one process.
- Add an index on every column used in `WHERE` / `ORDER BY` on large tables (`ts`, foreign-key-like ids).
- Build SQL with SQLAlchemy expressions or bound parameters, never string-formatted user input.

## 2. Shared state, caching & rate limiting
- State that must be shared between workers (rate limits, host monitor, lockouts, one-time tokens) goes in Redis
  (`FOG_REDIS_URL`), not module-level dicts. Failed logins and the MFA lockout use `security.FAILURES` (Redis, with an
  in-memory fallback). Known gap: the bootstrap token is still in process memory, so keep `FOG_WORKERS=1` until it
  moves to Redis.
- Every public POST endpoint goes through the rate limiter in `security.install`.

## 3. Non-blocking execution & resilience
- Endpoints are sync `def` (FastAPI runs them in a thread pool). Do not make an endpoint `async def` while it calls
  blocking code (model inference, urllib, SQLAlchemy sync): that blocks the event loop for every request.
- The ML models are CPU-bound: scale with more workers or `/predict/batch`, not async.
- Every outbound call (Ollama, webhooks, SMTP, threat feeds, Vault, Redis) has an explicit timeout and fails with a
  clear HTTP error or a logged fallback, never an unhandled crash.
- Slow side work that the user does not wait for (notifications, retraining, feed refresh) runs outside the request.

## 4. Deployment readiness
- `/health` must keep checking the DB and Redis and return 503 when either is down; Docker and Caddy depend on it.
- No hardcoded secrets or machine-specific paths. Config comes from env vars, documented in `.env.example`.
- Security stays fail-closed: missing keys, sealed Vault, or no users = refuse, not open.

## 5. Verify
- Run `python -m pytest saved_model/tests -q` (about 3 minutes) after Python changes.
- Changes to Docker, Postgres, Redis or Vault are only proven by the CI `stack` / `vault` jobs, which need the repo
  on GitHub. Say so instead of claiming they work.
