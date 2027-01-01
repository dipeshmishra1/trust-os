import hashlib
import hmac
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

DB_PATH = Path(os.getenv("TRUST_OS_DB", str(Path(__file__).resolve().parents[2] / "trust_os.db")))
SNAPSHOT_ROOT = Path(os.getenv("TRUST_OS_SNAPSHOT_ROOT", str(Path(__file__).resolve().parents[2] / "backups")))
SNAPSHOT_ROOT.mkdir(parents=True, exist_ok=True)

ADMIN_TOKEN = os.getenv("TRUST_OS_ADMIN_TOKEN", "")
AGENT_TOKEN = os.getenv("TRUST_OS_AGENT_TOKEN", "")
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("TRUST_OS_ALLOWED_ORIGINS", "http://localhost:5173").split(",")
    if origin.strip()
]
SNAPSHOT_ROOTS = [
    Path(root).resolve()
    for root in os.getenv("TRUST_OS_SNAPSHOT_ROOTS", "/tmp/trust-os").split(",")
    if root.strip()
]
bearer = HTTPBearer(auto_error=False)


def require_admin(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not ADMIN_TOKEN:
        return "development"
    token = credentials.credentials if credentials else ""
    if not hmac.compare_digest(token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="invalid admin token")
    return "admin"


def require_agent(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not AGENT_TOKEN:
        return "development"
    token = credentials.credentials if credentials else ""
    if hmac.compare_digest(token, AGENT_TOKEN) or (
        ADMIN_TOKEN and hmac.compare_digest(token, ADMIN_TOKEN)
    ):
        return "agent"
    raise HTTPException(status_code=401, detail="invalid agent token")


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY, name TEXT, platform TEXT, status TEXT,
            last_seen TEXT, coverage TEXT
        );
        CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY, device_id TEXT, kind TEXT, severity TEXT,
            title TEXT, detail TEXT, evidence TEXT, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY, agent TEXT, action TEXT, target TEXT,
            risk TEXT, reason TEXT, status TEXT, created_at TEXT,
            expires_at TEXT, decided_at TEXT
        );
        CREATE TABLE IF NOT EXISTS audit (
            id TEXT PRIMARY KEY, actor TEXT, action TEXT, result TEXT,
            detail TEXT, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS snapshots (
            id TEXT PRIMARY KEY, name TEXT, source TEXT, sha256 TEXT,
            status TEXT, created_at TEXT
        );
        """
    )
    conn.commit()
    conn.close()


def audit(actor: str, action: str, result: str, detail: dict):
    conn = db()
    conn.execute(
        "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), actor, action, result, json.dumps(detail), utcnow()),
    )
    conn.commit()
    conn.close()


def rows(table: str, limit: int = 100):
    conn = db()
    result = [dict(r) for r in conn.execute(
        f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT ?", (limit,)
    ).fetchall()]
    conn.close()
    return result


init_db()

app = FastAPI(title="TRUST OS MVP", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class DeviceIn(BaseModel):
    id: str
    name: str = "Linux workstation"
    platform: str = "linux"


class EventIn(BaseModel):
    device_id: str
    kind: str
    severity: str = "medium"
    title: str
    detail: str = ""
    evidence: dict = Field(default_factory=dict)


class ToolRequest(BaseModel):
    agent: str
    tool: str
    action: str
    target: str
    sensitivity: str = "normal"


class DecisionIn(BaseModel):
    decision: str
    approver: str = "admin"


class SnapshotIn(BaseModel):
    name: str
    source: str


class LoginIn(BaseModel):
    token: str


@app.post("/api/auth/login")
def login(login: LoginIn):
    if not ADMIN_TOKEN:
        return {"authenticated": True}
    if not hmac.compare_digest(login.token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="invalid admin token")
    return {"authenticated": True}


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "trust-os-mvp", "time": utcnow()}


@app.post("/api/devices/enroll")
def enroll(device: DeviceIn, role=Depends(require_agent)):
    conn = db()
    conn.execute(
        "INSERT OR REPLACE INTO devices VALUES (?, ?, ?, ?, ?, ?)",
        (device.id, device.name, device.platform, "online", utcnow(), "endpoint telemetry"),
    )
    conn.commit()
    conn.close()
    audit("system", "device.enroll", "allowed", device.model_dump())
    return {"id": device.id, "status": "enrolled"}


@app.post("/api/events")
def ingest_event(event: EventIn, role=Depends(require_agent)):
    conn = db()
    event_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            event_id,
            event.device_id,
            event.kind,
            event.severity,
            event.title,
            event.detail,
            json.dumps(event.evidence),
            utcnow(),
        ),
    )
    conn.execute(
        "UPDATE devices SET status='online', last_seen=? WHERE id=?",
        (utcnow(), event.device_id),
    )
    conn.commit()
    conn.close()
    audit(event.device_id, "event.ingest", "recorded", event.model_dump())
    return {"id": event_id, "accepted": True}


@app.post("/api/tools/evaluate")
def evaluate_tool(request: ToolRequest, role=Depends(require_agent)):
    destructive = request.action in {"delete", "bulk_delete", "deploy", "export", "write"}
    sensitive = request.sensitivity in {"secret", "production"}
    outside_sandbox = not request.target.startswith("/tmp/trust-os")

    if destructive and (sensitive or outside_sandbox):
        approval_id = str(uuid.uuid4())
        conn = db()
        conn.execute(
            "INSERT INTO approvals VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                approval_id,
                request.agent,
                f"{request.tool}:{request.action}",
                request.target,
                "critical",
                "Sensitive or outside-sandbox action requires approval",
                "pending",
                utcnow(),
                None,
                None,
            ),
        )
        conn.commit()
        conn.close()
        audit(request.agent, "tool.evaluate", "approval_required", request.model_dump())
        return {
            "decision": "approval_required",
            "risk": "critical",
            "approval_id": approval_id,
        }

    risk = "medium" if destructive else "low"
    audit(request.agent, "tool.evaluate", "allowed", request.model_dump())
    return {"decision": "allow", "risk": risk, "approval_id": None}


@app.post("/api/approvals/{approval_id}/decision")
def decide(approval_id: str, decision: DecisionIn, role=Depends(require_admin)):
    if decision.decision not in {"approved", "denied"}:
        raise HTTPException(400, "decision must be approved or denied")
    conn = db()
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "approval not found")
    if row["status"] != "pending":
        conn.close()
        raise HTTPException(409, "approval already decided")
    conn.execute(
        "UPDATE approvals SET status=?, decided_at=? WHERE id=?",
        (decision.decision, utcnow(), approval_id),
    )
    conn.commit()
    conn.close()
    audit(decision.approver, "approval.decision", decision.decision,
          {"approval_id": approval_id})
    return {"id": approval_id, "status": decision.decision}


@app.post("/api/snapshots")
def create_snapshot(snapshot: SnapshotIn, role=Depends(require_admin)):
    source = Path(snapshot.source)
    if not source.exists():
        raise HTTPException(404, "snapshot source does not exist")
    source = source.resolve()
    if not any(source == root or root in source.parents for root in SNAPSHOT_ROOTS):
        raise HTTPException(403, "snapshot source is outside the allowed recovery roots")
    snapshot_id = str(uuid.uuid4())
    destination = SNAPSHOT_ROOT / snapshot_id
    destination.mkdir(parents=True)
    if source.is_file():
        import shutil
        shutil.copy2(source, destination / source.name)
        digest_source = destination / source.name
    else:
        import shutil
        for item in source.rglob("*"):
            if item.is_file():
                target = destination / item.relative_to(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)
        digest_source = destination

    if digest_source.is_dir():
        hasher = hashlib.sha256()
        for file in sorted(p for p in digest_source.rglob("*") if p.is_file()):
            hasher.update(str(file.relative_to(digest_source)).encode())
            hasher.update(file.read_bytes())
        digest = hasher.hexdigest()
    else:
        digest = hashlib.sha256(digest_source.read_bytes()).hexdigest()

    conn = db()
    conn.execute(
        "INSERT INTO snapshots VALUES (?, ?, ?, ?, ?, ?)",
        (snapshot_id, snapshot.name, str(source), digest, "verified", utcnow()),
    )
    conn.commit()
    conn.close()
    audit("admin", "snapshot.create", "verified", {"snapshot_id": snapshot_id})
    return {"id": snapshot_id, "name": snapshot.name, "sha256": digest, "status": "verified"}


@app.post("/api/snapshots/{snapshot_id}/restore")
def restore_snapshot(snapshot_id: str, role=Depends(require_admin)):
    conn = db()
    row = conn.execute("SELECT * FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(404, "snapshot not found")
    source = SNAPSHOT_ROOT / snapshot_id
    target = Path(row["source"])
    target = target.resolve()
    if not any(target == root or root in target.parents for root in SNAPSHOT_ROOTS):
        raise HTTPException(403, "restore target is outside the allowed recovery roots")
    if not source.exists():
        raise HTTPException(404, "snapshot data missing")
    import shutil
    if target.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        for item in source.iterdir():
            if item.is_dir():
                shutil.copytree(item, target / item.name, dirs_exist_ok=True)
            else:
                shutil.copy2(item, target / item.name)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        file = next(source.iterdir())
        shutil.copy2(file, target)
    audit("admin", "snapshot.restore", "verified", {"snapshot_id": snapshot_id})
    return {"snapshot_id": snapshot_id, "status": "restored", "target": str(target)}


@app.post("/api/reports/daily")
def generate_daily_report(role=Depends(require_admin)):
    conn = db()
    devices = conn.execute("SELECT * FROM devices").fetchall()
    events = conn.execute("SELECT * FROM events").fetchall()
    approvals = conn.execute("SELECT * FROM approvals").fetchall()
    snapshots = conn.execute("SELECT * FROM snapshots").fetchall()
    conn.close()
    report = {
        "type": "daily",
        "generated_at": utcnow(),
        "coverage": {
            "devices": len(devices),
            "online_devices": sum(r["status"] == "online" for r in devices),
        },
        "security": {
            "events": len(events),
            "critical_events": sum(r["severity"] == "critical" for r in events),
            "pending_approvals": sum(r["status"] == "pending" for r in approvals),
        },
        "recovery": {"snapshots": len(snapshots), "verified": sum(r["status"] == "verified" for r in snapshots)},
    }
    audit("system", "report.generate", "success", {"type": "daily"})
    return report


@app.get("/api/dashboard")
def dashboard(role=Depends(require_admin)):
    conn = db()
    devices = [dict(r) for r in conn.execute("SELECT * FROM devices").fetchall()]
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM events ORDER BY created_at DESC LIMIT 10"
    ).fetchall()]
    approvals = [dict(r) for r in conn.execute(
        "SELECT * FROM approvals ORDER BY created_at DESC LIMIT 20"
    ).fetchall()]
    snapshots = [dict(r) for r in conn.execute(
        "SELECT * FROM snapshots ORDER BY created_at DESC LIMIT 20"
    ).fetchall()]
    conn.close()
    return {
        "devices": devices,
        "events": events,
        "approvals": approvals,
        "snapshots": snapshots,
        "audit_count": len(rows("audit")),
    }
