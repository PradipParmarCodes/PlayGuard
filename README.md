# PlayGuard

Initial local-development foundation for a Google Play app security and policy auditor.

## Architecture

- `frontend/`: Next.js App Router dashboard.
- `backend/`: FastAPI API and SQLAlchemy database models.
- `docker-compose.yml`: PostgreSQL only. The frontend and API run locally during development.

This starter does **not** connect to Google Play yet, does not scan binaries yet, and does not make Google policy-compliance guarantees. Those are later phases.

## Requirements

- macOS (Apple Silicon supported)
- Docker Desktop
- Node.js 20.9+ (Node 22 LTS recommended)
- Python 3.11+

## 1. Configure environment

From the project root:

```bash
cp .env.example .env
```

Edit `.env` and replace the database password. Keep `.env` private and never commit it.

For the client portal, also set `AUTH_SECRET` to a long random value and set
`BOOTSTRAP_ADMIN_PASSWORD` before the first backend start. The first start creates
the `BOOTSTRAP_ADMIN_USERNAME` account as the master administrator. After signing
in, create client users from Account & Setup and assign them application IDs.

Roles:

- `master_admin`: manages users, app assignments, Play Console connection, and all apps.
- `client_admin`: sees assigned apps and can run risk checks.
- `client_viewer`: read-only access to assigned dashboards.

Passwords are stored as salted PBKDF2 hashes. Never place client passwords or the
Google service-account JSON key in the frontend.

## 2. Start PostgreSQL

```bash
docker compose up -d db
docker compose ps
```

## 3. Start FastAPI

In terminal window 1:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

API docs: http://localhost:8001/docs

## 4. Start Next.js

In terminal window 2:

```bash
cd frontend
npm install
cp .env.local.example .env.local
npm run dev
```

Dashboard: http://localhost:3000

## 5. Verify

- Open http://localhost:8001/health
- Open http://localhost:8001/api/v1/apps
- Open http://localhost:3000

Live Play Console checks can take a few minutes. The frontend connects directly to the API so long scans are not cut off by a frontend proxy.

## 6. Stop services

```bash
# Stop PostgreSQL but keep data
docker compose down

# Stop PostgreSQL and delete its local data (destructive)
docker compose down -v
```

## Security notes

- The API currently binds to localhost in the development command.
- Do not expose this starter publicly.
- Do not put Google service-account keys in the frontend.
- Use read-only Google access for the first integration.
- APK/AAB uploads must later be processed in isolated, resource-limited workers. Never execute uploaded apps on your Mac.
