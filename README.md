# TRUST OS

TRUST OS is a Linux endpoint telemetry, AI action governance, incident, recovery,
and daily reporting control plane.

## Website and download

Visit [the TRUST OS website](https://dipeshmishra1.github.io/trust-os/) and
choose **Download .zip** for the latest source archive. TRUST OS is self-hosted;
the website is informational and does not provide a hosted console.
The homepage dashboard preview is an illustration, not live monitoring data.

## Install for one host

Requirements: Linux, Git, Docker Engine, the Docker Compose v2 plugin, Python 3,
and `curl`. The recommended install uses a shallow clone so the update helper
can pull new versions:

```bash
sudo git clone --depth 1 https://github.com/dipeshmishra1/trust-os.git /opt/trust-os
cd /opt/trust-os
sudo ./scripts/install.sh
```

You can also download the ZIP from the website, extract it under `/opt`, and
run `sudo ./scripts/install.sh` from the extracted `trust-os-main` directory.
The updater retrieves the latest public GitHub source archive when Git metadata
is not present.

The default install binds the web UI to `127.0.0.1:8080`; it is not exposed to
the public internet. The installer generates a unique admin token, stores it
with mode `0600` in `.env`, and prints it once. Open
`http://127.0.0.1:8080/#/app` on the host and sign in with that token. Keep
`.env` private; it contains the admin credential.

### Optional public HTTPS access

Point a DNS A/AAAA record at the host, ensure inbound ports 80 and 443 are
reachable, then set `TRUST_OS_DOMAIN` in `.env` to that hostname and run:

```bash
sudo ./scripts/install.sh --public
```

Caddy obtains and renews TLS certificates. The UI remains available through
the local port too. Open `https://<your-domain>/#/app` for the console. Do not
expose port 8080 directly to the internet.

## Enroll an endpoint agent

In the UI, open **Settings**, create a named agent, and copy its one-time token.
Run the agent on a Linux endpoint (the watched directory must exist):

```bash
python3 agent/trust_agent.py \
  --device '<issued-agent-id>' \
  --watch /path/to/monitor \
  --api http://<control-host>:8080 \
  --api-token '<issued-agent-token>'
```

For unattended use, install `deploy/trust-os-agent@.service` on the endpoint as
`/etc/systemd/system/trust-os-agent@.service`. Create the instance's protected
environment file at `/etc/trust-os/agent-<name>.env` with
`TRUST_OS_AGENT_ID`, `TRUST_OS_AGENT_TOKEN`, `TRUST_OS_API`, and
`TRUST_OS_WATCH_PATH`; keep it readable only by root. For example, on the
endpoint:

```bash
sudo useradd --system --home-dir /var/lib/trust-os-agent \
  --create-home --shell /usr/sbin/nologin trust-os-agent
sudo install -d -m 0750 /etc/trust-os
sudo install -m 0644 /opt/trust-os/deploy/trust-os-agent@.service \
  /etc/systemd/system/trust-os-agent@.service
sudo tee /etc/trust-os/agent-my-host.env >/dev/null <<'EOF'
TRUST_OS_AGENT_ID=<issued-agent-id>
TRUST_OS_AGENT_TOKEN=<issued-agent-token>
TRUST_OS_API=https://<your-domain>
TRUST_OS_WATCH_PATH=/path/to/monitor
EOF
sudo chmod 0600 /etc/trust-os/agent-my-host.env
sudo systemctl daemon-reload
sudo systemctl enable --now trust-os-agent@my-host
```

Ensure the watched folder exists and is readable by `trust-os-agent`. Revoke a
lost token from **Settings** and issue a replacement. The API stores only a
hash of each agent token.

## Backups, updates, and uninstall

Backups contain the SQLite database and snapshot archives. Run regularly and
copy the resulting `exports/` archive to separate secure storage:

```bash
sudo ./scripts/backup.sh
```

Keep backups protected: they may contain monitored-file snapshots. The update
script makes a backup, fetches the latest published package, and rebuilds the
containers while preserving your data volumes:

```bash
sudo ./scripts/update.sh
```

Uninstalling without deleting data stops and removes containers:
`sudo ./scripts/uninstall.sh`. To permanently delete the database, snapshots, and
TLS volumes, use `sudo ./scripts/uninstall.sh --purge` and confirm the prompt.
Neither option deletes `.env` or exported backups; remove those separately
after storing anything you need.

## Operating notes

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

## Development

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
