# TRUST OS

TRUST OS is a Linux endpoint telemetry, AI action governance, incident, recovery,
and daily reporting control plane.

## Single-host deployment with HTTPS

```bash
cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# Set TRUST_OS_ADMIN_TOKEN to the generated value and TRUST_OS_DOMAIN to a
# domain whose DNS A/AAAA records point at this host.
# Set TRUST_OS_ALLOWED_ORIGINS=https://<your-domain>.
mkdir -p /tmp/trust-os/demo
docker compose up --build -d
```

Open `https://<your-domain>` and sign in with `TRUST_OS_ADMIN_TOKEN`. Caddy
obtains and renews the TLS certificate; ports 80 and 443 must be reachable.
The API and web containers are not published directly to the host.
Open **Settings**, create a named agent, and copy its one-time token.

In another terminal:

```bash
python3 agent/trust_agent.py \
  --device '<issued-agent-id>' \
  --watch /tmp/trust-os/demo \
  --api https://<your-domain>
```

Set `TRUST_OS_AGENT_TOKEN` from a protected systemd `EnvironmentFile` or
equivalent secret store before starting the process; avoid putting the token in
command-line arguments. Revoke a lost token from **Settings** and issue a
replacement. The API stores only a hash of the token.

## Pilot workflow

1. Enrol Linux agents with separate credentials.
2. Agent heartbeats keep device presence current; devices without a heartbeat
   for 90 seconds appear offline.
3. Review incidents and any incoming approval requests.
4. Use **Recovery** to snapshot an allowed folder and test its restore.
5. Generate reports and check agent coverage.

The optional `--simulate-ransomware` flag is for isolated testing only; it sends
a synthetic alert and does not run malware.

The current agent takes a recursive hash baseline, then polls the selected
folder every five seconds and reports an alert when five or more files are
created, modified, or deleted in one scan. This is a useful pilot heuristic, not
real-time prevention or a substitute for an endpoint security suite; tune and
validate it against normal workloads before relying on alerts.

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
- `TRUST_OS_ALLOWED_ORIGINS`: comma-separated browser origins allowed by CORS.
- `TRUST_OS_DB`: persistent SQLite database path.
- `TRUST_OS_SNAPSHOT_ROOT`: directory that stores snapshot archives.
- `TRUST_OS_SNAPSHOT_ROOTS`: comma-separated directories the admin may snapshot or restore.

Production mode refuses startup unless the admin token is a non-placeholder
value with at least 32 characters. Create separate agent credentials from the
admin UI; tokens are displayed once, hashed at rest, and individually revocable.
Keep the admin token in a secrets manager for hosted deployments. Restore
verifies snapshot contents against the stored SHA-256 digest before copying;
directory restores overlay files and do not delete additional files created
after the snapshot.

SQLite is suitable for a single-node pilot; use PostgreSQL and migrate before
multi-node production.

## Approval integration contract

The tool caller should treat `/api/tools/evaluate` as a gate: never perform a
destructive action on an `approval_required` response. Poll
`GET /api/approvals/{id}/status?agent=<agent-id>` with the agent bearer token.
After an administrator approves the request, call
`POST /api/approvals/{id}/consume` with that same agent ID. A successful response
contains a one-time permit bound to the exact action and target; it expires 15
minutes after the request and cannot be consumed again. The caller/runtime must
still enforce that permit before executing the action.

## Guarded runtime integration

Use `agent/trust_guard.py` as the smallest enforcement boundary for runtime
tool calls:

```python
from agent.trust_guard import ApprovalRequired, TrustGuard

guard = TrustGuard(
    base_url="https://<your-domain>",
    agent_id="<issued-agent-id>",
    agent_token="<issued-agent-token>",
)

try:
    guard.execute(
        tool="filesystem",
        action="delete",
        target="/srv/production/file",
        executor=lambda: delete_file("/srv/production/file"),
        sensitivity="production",
    )
except ApprovalRequired as pending:
    print(f"Waiting for approval: {pending.approval_id}")
```

After an administrator approves `approval_id`, execute it only through:

```python
guard.execute_approved(
    approval_id=pending.approval_id,
    tool="filesystem",
    action="delete",
    target="/srv/production/file",
    executor=lambda: delete_file("/srv/production/file"),
)
```

`execute_approved` consumes the permit atomically and verifies the permit before
calling the executor. Replay and mismatched agent/action/target calls fail
instead of invoking the protected operation.
