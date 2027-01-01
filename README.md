# TRUST OS MVP

TRUST OS is an MVP control plane for Linux endpoint telemetry, AI tool governance,
file recovery, incident timelines, and daily reporting.

## Start

```bash
cd trust-os
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

In another terminal:

```bash
cd trust-os/frontend
npm install
npm run dev -- --host 0.0.0.0
```

Docker:

```bash
docker compose up --build
```

Open `http://localhost:5173`.

## Demo flow

1. Start the backend.
2. Run `python agent/trust_agent.py --device demo-linux --watch ./demo-data --simulate-ransomware`.
3. Open Approvals and approve or deny the high-risk request.
4. Create a snapshot and perform a restore from the Recovery page.
5. Open Reports and generate a daily report.
