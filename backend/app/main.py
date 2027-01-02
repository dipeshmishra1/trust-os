import base64
import hashlib
import hmac
import json
import os
import shutil
import secrets
import sqlite3
import tarfile
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.background import BackgroundTask

DB_PATH = Path(os.getenv("TRUST_OS_DB", str(Path(__file__).resolve().parents[2] / "trust_os.db")))
SNAPSHOT_ROOT = Path(os.getenv("TRUST_OS_SNAPSHOT_ROOT", str(Path(__file__).resolve().parents[2] / "backups")))
SNAPSHOT_ROOT.mkdir(parents=True, exist_ok=True)

ADMIN_TOKEN = os.getenv("TRUST_OS_ADMIN_TOKEN", "")
AGENT_TOKEN = os.getenv("TRUST_OS_AGENT_TOKEN", "")
ENVIRONMENT = os.getenv("TRUST_OS_ENV", "development").lower()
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
APPROVAL_TTL = timedelta(minutes=15)


def validate_production_config():
    if ENVIRONMENT not in {"production", "prod"}:
        return
    if len(ADMIN_TOKEN) < 32 or "replace-with" in ADMIN_TOKEN:
        raise RuntimeError(
            "Production requires a non-placeholder TRUST_OS_ADMIN_TOKEN "
            "with at least 32 characters"
        )


validate_production_config()


def require_admin(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    if not ADMIN_TOKEN:
        if ENVIRONMENT in {"production", "prod"}:
            raise HTTPException(status_code=503, detail="admin authentication is not configured")
        return "development"
    token = credentials.credentials if credentials else ""
    if not hmac.compare_digest(token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="invalid admin token")
    return "admin"


def require_agent(credentials: HTTPAuthorizationCredentials = Depends(bearer)):
    token = credentials.credentials if credentials else ""
    if token:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        conn = db()
        row = conn.execute(
            "SELECT agent_id FROM agent_credentials WHERE token_hash=? AND revoked_at IS NULL",
            (token_hash,),
        ).fetchone()
        conn.close()
        if row:
            return row["agent_id"]
        if ENVIRONMENT not in {"production", "prod"} and AGENT_TOKEN and hmac.compare_digest(token, AGENT_TOKEN):
            return None
    elif ENVIRONMENT not in {"production", "prod"} and not AGENT_TOKEN:
        return None
    raise HTTPException(status_code=401, detail="invalid agent token")


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def new_approval_expiry():
    return (datetime.now(timezone.utc) + APPROVAL_TTL).isoformat()


def approval_status(conn, row):
    if row["status"] not in {"pending", "approved"}:
        return row["status"]
    if not row["expires_at"]:
        expires_at = new_approval_expiry()
        conn.execute(
            "UPDATE approvals SET expires_at=? WHERE id=? AND expires_at IS NULL",
            (expires_at, row["id"]),
        )
        return row["status"]
    expires_at = datetime.fromisoformat(row["expires_at"])
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= datetime.now(timezone.utc):
        conn.execute(
            """UPDATE approvals
               SET status='expired', decided_at=COALESCE(decided_at, ?)
               WHERE id=? AND status IN ('pending', 'approved')""",
            (utcnow(), row["id"]),
        )
        return "expired"
    return row["status"]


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
        CREATE TABLE IF NOT EXISTS agent_credentials (
            agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL, revoked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS audit (
            id TEXT PRIMARY KEY, actor TEXT, action TEXT, result TEXT,
            detail TEXT, created_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created_at_id ON audit(created_at DESC, id DESC);
        CREATE TABLE IF NOT EXISTS snapshots (
            id TEXT PRIMARY KEY, name TEXT, source TEXT, sha256 TEXT,
            status TEXT, created_at TEXT
        );
        """
    )
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(snapshots)")}
    if "source_kind" not in columns:
        conn.execute(
            "ALTER TABLE snapshots ADD COLUMN source_kind TEXT NOT NULL DEFAULT 'legacy'"
        )
    conn.commit()
    conn.close()


def snapshot_digest(root: Path, source_kind: str) -> str:
    if source_kind == "file":
        files = [path for path in root.iterdir() if path.is_file() and not path.is_symlink()]
        if len(files) != 1:
            raise ValueError("file snapshot must contain exactly one regular file")
        return hashlib.sha256(files[0].read_bytes()).hexdigest()

    hasher = hashlib.sha256()
    files = sorted(
        path for path in root.rglob("*")
        if path.is_file() and not path.is_symlink()
    )
    for path in files:
        hasher.update(str(path.relative_to(root)).encode())
        hasher.update(path.read_bytes())
    return hasher.hexdigest()


def is_allowed_snapshot_path(path: Path) -> bool:
    resolved = path.resolve()
    return any(resolved == root or root in resolved.parents for root in SNAPSHOT_ROOTS)


def audit(actor: str, action: str, result: str, detail: dict):
    conn = db()
    write_audit(conn, actor, action, result, detail)
    conn.commit()
    conn.close()


def write_audit(conn, actor: str, action: str, result: str, detail: dict):
    conn.execute(
        "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
        (str(uuid.uuid4()), actor, action, result, json.dumps(detail), utcnow()),
    )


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


class DeviceHeartbeatIn(BaseModel):
    id: str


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


class ApprovalConsumerIn(BaseModel):
    agent: str


class AgentCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)


@app.post("/api/auth/login")
def login(login: LoginIn):
    if not ADMIN_TOKEN:
        if ENVIRONMENT in {"production", "prod"}:
            raise HTTPException(status_code=503, detail="admin authentication is not configured")
        return {"authenticated": True}
    if not hmac.compare_digest(login.token, ADMIN_TOKEN):
        raise HTTPException(status_code=401, detail="invalid admin token")
    return {"authenticated": True}


@app.get("/api/health")
def health():
    return {"status": "healthy", "service": "trust-os-mvp", "time": utcnow()}


@app.get("/api/agents")
def list_agents(role=Depends(require_admin)):
    conn = db()
    agents = [
        dict(row)
        for row in conn.execute(
            "SELECT agent_id, name, created_at, revoked_at FROM agent_credentials ORDER BY created_at DESC"
        )
    ]
    conn.close()
    return agents


@app.post("/api/agents")
def create_agent(agent: AgentCreateIn, role=Depends(require_admin)):
    agent_id = f"agent-{uuid.uuid4().hex}"
    token = secrets.token_urlsafe(32)
    conn = db()
    conn.execute(
        "INSERT INTO agent_credentials VALUES (?, ?, ?, ?, NULL)",
        (agent_id, agent.name, hashlib.sha256(token.encode()).hexdigest(), utcnow()),
    )
    write_audit(conn, "admin", "agent.create", "created", {"agent_id": agent_id, "name": agent.name})
    conn.commit()
    conn.close()
    return {"id": agent_id, "name": agent.name, "token": token}


@app.delete("/api/agents/{agent_id}")
def revoke_agent(agent_id: str, role=Depends(require_admin)):
    conn = db()
    updated = conn.execute(
        "UPDATE agent_credentials SET revoked_at=? WHERE agent_id=? AND revoked_at IS NULL",
        (utcnow(), agent_id),
    )
    changed = updated.rowcount
    if changed == 1:
        write_audit(conn, "admin", "agent.revoke", "revoked", {"agent_id": agent_id})
    conn.commit()
    conn.close()
    if changed != 1:
        raise HTTPException(404, "active agent not found")
    return {"id": agent_id, "status": "revoked"}


@app.post("/api/devices/enroll")
def enroll(device: DeviceIn, agent_identity=Depends(require_agent)):
    if agent_identity and device.id != agent_identity:
        raise HTTPException(403, "device ID does not match the authenticated agent")
    conn = db()
    conn.execute(
        "INSERT OR REPLACE INTO devices VALUES (?, ?, ?, ?, ?, ?)",
        (device.id, device.name, device.platform, "online", utcnow(), "endpoint telemetry"),
    )
    conn.commit()
    conn.close()
    audit("system", "device.enroll", "allowed", device.model_dump())
    return {"id": device.id, "status": "enrolled"}


@app.post("/api/devices/heartbeat")
def heartbeat(device: DeviceHeartbeatIn, agent_identity=Depends(require_agent)):
    if agent_identity and device.id != agent_identity:
        raise HTTPException(403, "device ID does not match the authenticated agent")
    conn = db()
    updated = conn.execute(
        "UPDATE devices SET status='online', last_seen=? WHERE id=?",
        (utcnow(), device.id),
    )
    changed = updated.rowcount
    conn.commit()
    conn.close()
    if changed != 1:
        raise HTTPException(404, "device not enrolled")
    return {"id": device.id, "status": "online"}


@app.post("/api/events")
def ingest_event(event: EventIn, agent_identity=Depends(require_agent)):
    if agent_identity and event.device_id != agent_identity:
        raise HTTPException(403, "device ID does not match the authenticated agent")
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
def evaluate_tool(request: ToolRequest, agent_identity=Depends(require_agent)):
    if agent_identity and request.agent != agent_identity:
        raise HTTPException(403, "agent ID does not match the authenticated agent")
    destructive = request.action in {"delete", "bulk_delete", "deploy", "export", "write"}
    sensitive = request.sensitivity in {"secret", "production"}
    outside_sandbox = not is_allowed_snapshot_path(Path(request.target))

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
                new_approval_expiry(),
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
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row:
        conn.rollback()
        conn.close()
        raise HTTPException(404, "approval not found")
    status = approval_status(conn, row)
    if status != "pending":
        conn.commit()
        conn.close()
        raise HTTPException(409, f"approval is {status}")
    updated = conn.execute(
        "UPDATE approvals SET status=?, decided_at=? WHERE id=? AND status='pending'",
        (decision.decision, utcnow(), approval_id),
    )
    if updated.rowcount != 1:
        conn.rollback()
        conn.close()
        raise HTTPException(409, "approval already decided")
    write_audit(
        conn,
        decision.approver,
        "approval.decision",
        decision.decision,
        {"approval_id": approval_id},
    )
    conn.commit()
    conn.close()
    return {"id": approval_id, "status": decision.decision}


@app.get("/api/approvals/{approval_id}/status")
def get_approval_status(
    approval_id: str,
    agent: str = Query(min_length=1, max_length=128),
    agent_identity=Depends(require_agent),
):
    if agent_identity and agent != agent_identity:
        raise HTTPException(404, "approval not found")
    conn = db()
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row or row["agent"] != agent:
        conn.close()
        raise HTTPException(404, "approval not found")
    status = approval_status(conn, row)
    conn.commit()
    refreshed = conn.execute(
        "SELECT expires_at FROM approvals WHERE id=?", (approval_id,)
    ).fetchone()
    expires_at = refreshed["expires_at"]
    conn.close()
    return {"id": approval_id, "status": status, "expires_at": expires_at}


@app.post("/api/approvals/{approval_id}/consume")
def consume_approval(
    approval_id: str,
    consumer: ApprovalConsumerIn,
    agent_identity=Depends(require_agent),
):
    if agent_identity and consumer.agent != agent_identity:
        raise HTTPException(404, "approval not found")
    conn = db()
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    if not row or row["agent"] != consumer.agent:
        conn.rollback()
        conn.close()
        raise HTTPException(404, "approval not found")
    status = approval_status(conn, row)
    if status != "approved":
        conn.commit()
        conn.close()
        raise HTTPException(409, f"approval is {status}")
    updated = conn.execute(
        "UPDATE approvals SET status='consumed' WHERE id=? AND status='approved'",
        (approval_id,),
    )
    if updated.rowcount != 1:
        conn.rollback()
        conn.close()
        raise HTTPException(409, "approval already consumed")
    permit = {
        "approval_id": approval_id,
        "agent": row["agent"],
        "action": row["action"],
        "target": row["target"],
        "risk": row["risk"],
    }
    write_audit(conn, consumer.agent, "approval.consume", "allowed", permit)
    conn.commit()
    conn.close()
    return {"id": approval_id, "status": "consumed", "permit": permit}


@app.post("/api/snapshots")
def create_snapshot(snapshot: SnapshotIn, role=Depends(require_admin)):
    source = Path(snapshot.source)
    if not source.exists():
        raise HTTPException(404, "snapshot source does not exist")
    source = source.resolve()
    if not is_allowed_snapshot_path(source):
        raise HTTPException(403, "snapshot source is outside the allowed recovery roots")
    snapshot_id = str(uuid.uuid4())
    destination = SNAPSHOT_ROOT / snapshot_id
    destination.mkdir(parents=True)
    source_kind = "file" if source.is_file() else "directory"
    if source.is_file():
        import shutil
        shutil.copy2(source, destination / source.name)
    else:
        import shutil
        for item in source.rglob("*"):
            if item.is_symlink():
                continue
            if item.is_file():
                target = destination / item.relative_to(source)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, target)
    digest = snapshot_digest(destination, source_kind)

    conn = db()
    conn.execute(
        """INSERT INTO snapshots
           (id, name, source, sha256, status, created_at, source_kind)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (snapshot_id, snapshot.name, str(source), digest, "verified", utcnow(), source_kind),
    )
    conn.commit()
    conn.close()
    audit("admin", "snapshot.create", "verified", {"snapshot_id": snapshot_id})
    return {"id": snapshot_id, "name": snapshot.name, "sha256": digest, "status": "verified"}


@app.post("/api/snapshots/{snapshot_id}/restore")
def restore_snapshot(snapshot_id: str, role=Depends(require_admin)):
    try:
        uuid.UUID(snapshot_id)
    except ValueError:
        raise HTTPException(404, "snapshot not found") from None
    conn = db()
    row = conn.execute("SELECT * FROM snapshots WHERE id=?", (snapshot_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(404, "snapshot not found")
    source = SNAPSHOT_ROOT / snapshot_id
    target = Path(row["source"])
    if not is_allowed_snapshot_path(target):
        raise HTTPException(403, "restore target is outside the allowed recovery roots")
    if not source.exists():
        raise HTTPException(404, "snapshot data missing")
    source_kind = row["source_kind"]
    try:
        if source_kind == "legacy":
            directory_digest = snapshot_digest(source, "directory")
            source_kind = "directory"
            if not hmac.compare_digest(directory_digest, row["sha256"]):
                file_digest = snapshot_digest(source, "file")
                if not hmac.compare_digest(file_digest, row["sha256"]):
                    raise ValueError("legacy snapshot digest does not match")
                source_kind = "file"
            actual_digest = row["sha256"]
        else:
            actual_digest = snapshot_digest(source, source_kind)
    except (OSError, ValueError):
        audit("admin", "snapshot.restore", "integrity_failed", {"snapshot_id": snapshot_id})
        raise HTTPException(409, "snapshot integrity check failed") from None
    if not hmac.compare_digest(actual_digest, row["sha256"]):
        audit("admin", "snapshot.restore", "integrity_failed", {"snapshot_id": snapshot_id})
        raise HTTPException(409, "snapshot integrity check failed")

    import shutil
    if source_kind == "directory":
        target.mkdir(parents=True, exist_ok=True)
        for item in source.rglob("*"):
            if item.is_file() and not item.is_symlink():
                destination = target / item.relative_to(source)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(item, destination)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        file = next(item for item in source.iterdir() if item.is_file())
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


@app.post("/api/admin/backup")
def export_backup(role=Depends(require_admin)):
    temp_root = Path(tempfile.mkdtemp(prefix="trust-os-backup-"))
    archive_path = temp_root / "trust-os-backup.tar.gz"
    database_copy_path = temp_root / "trust-os.db"
    try:
        source_conn = db()
        backup_conn = sqlite3.connect(database_copy_path)
        try:
            source_conn.backup(backup_conn)
        finally:
            backup_conn.close()
            source_conn.close()

        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(database_copy_path, arcname="data/trust-os.db")
            if SNAPSHOT_ROOT.exists():
                for root, directories, files in os.walk(SNAPSHOT_ROOT, followlinks=False):
                    root_path = Path(root)
                    directories[:] = [
                        name for name in directories
                        if not (root_path / name).is_symlink()
                    ]
                    for name in directories:
                        directory = root_path / name
                        archive.add(directory, arcname=f"backups/{directory.relative_to(SNAPSHOT_ROOT)}", recursive=False)
                    for name in files:
                        item = root_path / name
                        if item.is_symlink() or not item.is_file():
                            continue
                        archive.add(item, arcname=f"backups/{item.relative_to(SNAPSHOT_ROOT)}", recursive=False)
        audit("admin", "backup.export", "success", {"database": True, "snapshots": True})
        return FileResponse(
            archive_path,
            media_type="application/gzip",
            filename=f"trust-os-backup-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.tar.gz",
            background=BackgroundTask(shutil.rmtree, temp_root, ignore_errors=True),
        )
    except Exception:
        shutil.rmtree(temp_root, ignore_errors=True)
        raise


@app.get("/api/dashboard")
def dashboard(role=Depends(require_admin)):
    conn = db()
    offline_before = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat()
    conn.execute(
        "UPDATE devices SET status='offline' WHERE status='online' AND last_seen<?",
        (offline_before,),
    )
    conn.commit()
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
    audit_count = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    conn.close()
    return {
        "devices": devices,
        "events": events,
        "approvals": approvals,
        "snapshots": snapshots,
        "audit_count": audit_count,
    }


@app.get("/api/audit")
def list_audit(
    limit: int = Query(default=100, ge=1, le=200),
    cursor: str | None = None,
    role=Depends(require_admin),
):
    cursor_values = None
    if cursor:
        try:
            encoded = cursor + "=" * (-len(cursor) % 4)
            cursor_values = json.loads(base64.urlsafe_b64decode(encoded))
            if (
                not isinstance(cursor_values, list)
                or len(cursor_values) != 2
                or not all(isinstance(value, str) for value in cursor_values)
            ):
                raise ValueError
            datetime.fromisoformat(cursor_values[0])
        except (ValueError, json.JSONDecodeError):
            raise HTTPException(400, "invalid audit cursor") from None

    conn = db()
    if cursor_values:
        result = conn.execute(
            """SELECT * FROM audit
               WHERE created_at < ? OR (created_at = ? AND id < ?)
               ORDER BY created_at DESC, id DESC LIMIT ?""",
            (cursor_values[0], cursor_values[0], cursor_values[1], limit + 1),
        ).fetchall()
    else:
        result = conn.execute(
            "SELECT * FROM audit ORDER BY created_at DESC, id DESC LIMIT ?",
            (limit + 1,),
        ).fetchall()
    total = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    conn.close()

    has_more = len(result) > limit
    items = [dict(row) for row in result[:limit]]
    next_cursor = None
    if has_more and items:
        next_cursor = base64.urlsafe_b64encode(
            json.dumps([items[-1]["created_at"], items[-1]["id"]]).encode()
        ).decode().rstrip("=")
    return {"items": items, "total": total, "next_cursor": next_cursor}
