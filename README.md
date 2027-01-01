# TRUST OS

TRUST OS is a Linux endpoint telemetry, AI action governance, incident, recovery,
and daily reporting control plane.

## Production-style Docker pilot

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# Generate two different values and set TRUST_OS_ADMIN_TOKEN and
# TRUST_OS_AGENT_TOKEN in .env. The API refuses production startup for empty,
# short, placeholder, or identical tokens.
mkdir -p /tmp/trust-os/demo
docker compose up --build -d
```

Open `http://localhost:5173` and sign in with `TRUST_OS_ADMIN_TOKEN`.

In another terminal:

```bash
TRUST_OS_AGENT_TOKEN="$(grep '^TRUST_OS_AGENT_TOKEN=' .env | cut -d= -f2-)"
python3 agent/trust_agent.py \
  --device demo-linux \
  --watch /tmp/trust-os/demo \
  --api-token "$TRUST_OS_AGENT_TOKEN" \
  --simulate-ransomware
```

## Demo flow

1. Enrol and run the Linux agent.
2. Open **Approvals** and approve or deny the high-risk request.
3. In **Recovery**, create a snapshot for `/tmp/trust-os/demo`, then restore it.
4. Open **Reports** and generate a daily report.

## Local development

Backend:

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
TRUST_OS_DB=/tmp/trust-os.db \
TRUST_OS_SNAPSHOT_ROOTS=/tmp/trust-os \
.venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev -- --host 0.0.0.0
```

## Security configuration

- `TRUST_OS_ADMIN_TOKEN`: bearer token used to sign in to the control plane.
- `TRUST_OS_AGENT_TOKEN`: bearer token used by Linux agents.
- `TRUST_OS_ALLOWED_ORIGINS`: comma-separated browser origins allowed by CORS.
- `TRUST_OS_DB`: persistent SQLite database path.
- `TRUST_OS_SNAPSHOT_ROOT`: directory that stores snapshot archives.
- `TRUST_OS_SNAPSHOT_ROOTS`: comma-separated directories agents/admins may snapshot or restore.

Production mode refuses startup unless admin and agent tokens are distinct,
non-placeholder values with at least 32 characters. Keep tokens in a secrets
manager for hosted deployments. Restore verifies snapshot contents against the
stored SHA-256 digest before copying; directory restores overlay files and do not
delete additional files created after the snapshot.

SQLite is suitable for a single-node pilot; use PostgreSQL and migrate before
multi-node production.
