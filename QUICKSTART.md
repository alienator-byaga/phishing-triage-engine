# Running This Locally

This walks through exactly what was just verified end-to-end in a real Postgres +
Redis + Celery + FastAPI stack: submit a test email, watch it get scanned, scored,
and written back to the database as `HIGH_RISK_PHISHING` / `QUARANTINE_AND_PURGE`.

## Option A: Docker (recommended — matches production)

```bash
cd phishing-triage-engine
cp .env.example .env        # fill in ANTHROPIC_API_KEY at minimum
docker compose up --build
```

This starts Postgres, Redis, the API, a fast-queue worker, a sandbox-queue worker,
and Celery beat, all wired together exactly like `docker-compose.yml` describes.

Then, in a second terminal:

```bash
# Create the schema (first run only -- see QUICKSTART note on Alembic below)
docker compose exec api python scripts/create_schema_dev.py
docker compose exec api python scripts/seed_test_tenant.py
```

## Option B: Bare metal (what was actually run for this demo)

If you don't want Docker running locally, this is the exact sequence that was just
verified:

```bash
# 1. Postgres + Redis
sudo apt-get install postgresql redis-server
sudo service postgresql start
redis-server --daemonize yes

# 2. DB + user
sudo -u postgres psql -c "ALTER USER postgres PASSWORD 'postgres';"
sudo -u postgres psql -c "CREATE DATABASE phishing_triage;"

# 3. Python deps
pip install -r requirements.txt

# 4. .env (copy .env.example, fill in ANTHROPIC_API_KEY for real LLM scoring)

# 5. Create schema (dev shortcut -- see note below) and seed a test tenant
python scripts/create_schema_dev.py
python scripts/seed_test_tenant.py
# This prints the X-API-Key to use below.

# 6. Start the worker and the API, each in its own terminal
celery -A app.workers.celery_app worker -Q fast,slow_sandbox,maintenance --loglevel=info
uvicorn app.main:app --reload
```

> **Alembic note:** `Base.metadata.create_all()` (used for this demo) is a fine dev
> shortcut but isn't how you'd manage schema changes against a real client's
> database. Before your first real deployment, run `alembic init alembic`, generate
> an initial revision with `alembic revision --autogenerate -m "initial schema"`,
> and use `alembic upgrade head` from then on — that's what gives you safe,
> reversible migrations when you add a column later without wiping data.

## Sending a test email through it

Grab or write a `.eml` file. The fastest way to get a *safe* synthetic phishing
sample to test against is the one in the test suite itself:

```python
from tests.test_triage_pipeline import _build_malicious_eml
open("test.eml", "wb").write(_build_malicious_eml())
```

Then:

```bash
curl -X POST http://localhost:8000/api/v1/triage/report \
  -H "X-API-Key: <the key seed_test_tenant.py printed>" \
  -F "reporting_employee_email=you@example.com" \
  -F "mailbox_message_id=test-msg-1" \
  -F "eml_file=@test.eml;type=message/rfc822"
```

You'll get back `202 {"email_analysis_id": "...", "status": "pending"}` immediately
— that's the async design working as intended, the scan hasn't happened yet. Watch
the Celery worker's terminal: you'll see `scan_headers`, `scan_links`, and
`scan_attachments_static` run in parallel, then `score_and_remediate` fire once all
three finish (that's the Celery chord). Query the result:

```bash
psql -d phishing_triage -c \
  "SELECT subject, status, phishing_score, verdict, recommended_action FROM email_analyses;"
```

Or just open `http://localhost:8000/docs` — FastAPI's auto-generated Swagger UI
lets you fire the same request from a browser and is genuinely the easiest way to
poke at this while you're learning it.

## What runs without any API keys, and what doesn't

This matters for understanding cost and what you're actually testing:

| Component | Without a key | With a key |
|---|---|---|
| Header/SPF/DKIM checks | Always works (local parsing) | — |
| Link extraction, typosquat/TLD heuristics | Always works (local, free) | — |
| VirusTotal / URLScan / AbuseIPDB lookups | Skipped, logged as a warning, pipeline continues | Real reputation data |
| LLM scoring | Falls back to a deterministic rules-based scorer (see `llm_agent._fallback_score`) | Real Claude-based holistic scoring |
| Graph/Google mailbox actions | Not exercised at all in local testing (no real tenant to act against) | Requires the client's admin consent — don't point this at a real mailbox until you're ready |

That fallback-scorer path isn't just a testing convenience — it's a real resilience
feature: if the LLM vendor is ever down in production, the pipeline degrades to
that deterministic scorer instead of failing closed. You can see this in the test
suite (`test_fallback_scorer_survives_llm_exception`).

## Learning the moving parts before a client deployment

Once this is running, the most useful thing to do is deliberately break each piece
and watch how the system responds — that's the muscle memory you want before doing
this against a real client's mailbox:

- Stop the Celery worker mid-request → the API still returns `202`, the row just
  stays `PENDING` until a worker comes back. This is what a worker crash looks like
  in production.
- Submit the same `.eml` twice → the second one 500s on the `ux_tenant_message`
  unique constraint. That's the idempotency guarantee that stops a retried webhook
  from triggering a duplicate tenant-wide purge later.
- Unset `ANTHROPIC_API_KEY` → confirms the fallback scorer path, and shows you
  exactly what a vendor outage looks like in the logs.
- Try a `.eml` with a clean sender and no links → confirms the SAFE path doesn't
  false-positive on ordinary mail.

When you're ready to point this at a real client, the only genuinely new pieces are
the Graph/Google app registration and admin consent (nothing to test locally for
that — it requires their tenant) and swapping `.env` for real vendor keys.
