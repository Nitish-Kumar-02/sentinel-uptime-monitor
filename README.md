# Sentinel — Operations intelligence

A full-stack portfolio MVP for monitoring public HTTP services, tracking uptime and latency, and automatically opening and resolving incidents. The dashboard uses real persisted measurements, not simulated analytics.

## Windows quick start
Install and start Docker Desktop (Linux containers). Extract this folder separately from Afterglow. Open PowerShell in the extracted `sentinel` folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

Open http://localhost:8000, create an account (password at least 10 characters), and add a public website such as https://example.com that you are authorized to monitor. Wait for the next monitoring cycle. The dashboard refreshes every 15 seconds; checks run sequentially with a 60-second pause between cycles. Select Public status when creating a monitor to obtain a shareable status page. Stop with `docker compose down` (keeps database data). View logs with `docker compose logs -f app`.

## Architecture
Browser (responsive HTML/CSS/JavaScript) → FastAPI REST API → SQLAlchemy → PostgreSQL. An asynchronous in-process worker performs HTTP checks and writes check and incident records. SQLite is available for development. Authentication uses scrypt password hashes and hashed, expiring opaque session tokens in HttpOnly cookies. Monitor ownership is enforced by API queries. Public status is opt-in. URL checks reject non-public addresses, pin resolved IPs and disable redirects. HTTP 2xx/3xx is considered up; 4xx/5xx and connection failures are down. Uptime is the success fraction of the latest 100 checks, not an SLA calculation.

## Run without Docker
Python 3.11+ recommended. From this folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app:app --port 8000
```

## Tests and CI
`python -m pytest -q` runs API authentication, monitor isolation, simulated outage/recovery, public status and URL safety tests. Tests use SQLite and mocked checks; they do not require external network access. GitHub Actions runs tests and builds the Docker image on pushes and pull requests. CI has not been run remotely.

## Deployment guide
Use an always-on container host or Linux VPS with Docker Compose; a sleeping serverless frontend alone cannot run continuous monitoring. Clone the repository, create `.env` with a randomly generated hexadecimal POSTGRES_PASSWORD, and run `docker compose up --build -d`. The application binds to localhost port 8000. Put a TLS reverse proxy (Caddy or Nginx) in front, set `COOKIE_SECURE: '1'` in the app service environment, and restart. Keep PostgreSQL private. Back up the database volume and test restores. Use a single app process/replica because the worker is in-process. Do not expose this MVP to unrestricted registrations until you add rate limits, registration controls, egress firewall rules, retention and resource quotas. Hosting may cost money; no cloud deployment is included. Never commit `.env`.

## Portfolio talking points
- Implemented multi-user REST APIs, persistent monitoring and incident lifecycle automation.
- Designed responsive operational dashboards driven by real check history.
- Added session authentication, ownership checks, public status pages and network destination validation.
- Containerized a PostgreSQL-backed application and added automated regression tests and CI configuration.

## Scope and next steps
This is a working MVP, not a production monitoring service. The frontend uses vanilla JavaScript rather than Next.js to simplify setup. Redis/Celery, team roles, email/webhook alerts, AI analysis, WebSockets, browser E2E tests and distributed workers are not implemented. Add these as future milestones. No load testing, external live probe verification, PostgreSQL integration test or Docker execution was performed in the build environment. Database schema creation is automatic; introduce Alembic migrations before evolving a production schema. Add structured logs, retention, retries and alert deduplication before public use.
