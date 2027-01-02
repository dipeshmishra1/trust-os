import os
import io
import sqlite3
import tarfile
import pytest
import uuid

os.environ.setdefault("TRUST_OS_ADMIN_TOKEN", "test-admin-token")
os.environ.setdefault("TRUST_OS_AGENT_TOKEN", "test-agent-token")
os.environ.setdefault("TRUST_OS_DB", "/tmp/trust-os-test.db")
os.environ.setdefault("TRUST_OS_SNAPSHOT_ROOT", "/tmp/trust-os-test-snapshots")
os.environ.setdefault("TRUST_OS_SNAPSHOT_ROOTS", "/tmp/trust-os")

from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app import main as api_module


client = TestClient(app)
admin_headers = {"Authorization": "Bearer test-admin-token"}
agent_headers = {"Authorization": "Bearer test-agent-token"}


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_tool_policy_requires_approval_for_destructive_action():
    response = client.post("/api/tools/evaluate", headers=agent_headers, json={
        "agent": "test-agent",
        "tool": "filesystem",
        "action": "bulk_delete",
        "target": "/production",
        "sensitivity": "production",
    })
    assert response.status_code == 200
    assert response.json()["decision"] == "approval_required"


def test_safe_action_is_allowed():
    response = client.post("/api/tools/evaluate", headers=agent_headers, json={
        "agent": "test-agent",
        "tool": "filesystem",
        "action": "read",
        "target": "/tmp/trust-os/test",
        "sensitivity": "normal",
    })
    assert response.json()["decision"] == "allow"


def test_dashboard_requires_admin_authentication():
    response = client.get("/api/dashboard")
    assert response.status_code == 401


def test_audit_endpoint_is_admin_only_and_cursor_paginated():
    assert client.get("/api/audit").status_code == 401
    first = client.get("/api/audit?limit=1", headers=admin_headers)
    assert first.status_code == 200
    page = first.json()
    assert len(page["items"]) == 1
    assert page["total"] >= 2
    assert page["next_cursor"]

    next_page = client.get(
        "/api/audit",
        headers=admin_headers,
        params={"limit": 1, "cursor": page["next_cursor"]},
    )
    assert next_page.status_code == 200
    assert len(next_page.json()["items"]) == 1
    assert next_page.json()["items"][0]["id"] != page["items"][0]["id"]

    malformed = client.get(
        "/api/audit?cursor=not-valid",
        headers=admin_headers,
    )
    assert malformed.status_code == 400


def test_dashboard_audit_count_is_not_limited_to_latest_page():
    conn = api_module.db()
    conn.executemany(
        "INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?)",
        [
            (
                str(uuid.uuid4()),
                "test",
                "count",
                "recorded",
                "{}",
                "2000-01-01T00:00:00+00:00",
            )
            for _ in range(101)
        ],
    )
    expected = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    conn.commit()
    conn.close()

    dashboard = client.get("/api/dashboard", headers=admin_headers)
    assert dashboard.json()["audit_count"] == expected


def test_admin_backup_exports_consistent_database_archive(tmp_path, monkeypatch):
    assert client.post("/api/admin/backup").status_code == 401
    snapshot_root = tmp_path / "snapshots"
    snapshot_root.mkdir()
    (snapshot_root / "saved.txt").write_text("snapshot data")
    (snapshot_root / "linked.txt").symlink_to(snapshot_root / "saved.txt")
    monkeypatch.setattr(api_module, "SNAPSHOT_ROOT", snapshot_root)

    response = client.post("/api/admin/backup", headers=admin_headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/gzip"

    with tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz") as archive:
        assert "data/trust-os.db" in archive.getnames()
        assert "backups/saved.txt" in archive.getnames()
        assert "backups/linked.txt" not in archive.getnames()
        db_file = archive.extractfile("data/trust-os.db")
        assert db_file is not None
        backup_path = api_module.DB_PATH.parent / f"backup-test-{uuid.uuid4()}.db"
        backup_path.write_bytes(db_file.read())

    try:
        conn = sqlite3.connect(backup_path)
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='audit'"
        ).fetchone()
        conn.close()
    finally:
        backup_path.unlink(missing_ok=True)


def test_admin_can_access_dashboard():
    response = client.get("/api/dashboard", headers=admin_headers)
    assert response.status_code == 200


def test_admin_login_rejects_invalid_token():
    response = client.post("/api/auth/login", json={"token": "wrong"})
    assert response.status_code == 401


def test_agent_endpoint_requires_agent_authentication():
    response = client.post("/api/devices/enroll", json={
        "id": "unauthenticated-device",
        "name": "Unauthorized",
        "platform": "linux",
    })
    assert response.status_code == 401


def test_heartbeat_updates_device_and_dashboard_marks_stale_agents_offline():
    device_id = "heartbeat-test-device"
    enrolled = client.post(
        "/api/devices/enroll",
        headers=agent_headers,
        json={"id": device_id},
    )
    assert enrolled.status_code == 200

    conn = api_module.db()
    conn.execute(
        "UPDATE devices SET last_seen='2000-01-01T00:00:00+00:00' WHERE id=?",
        (device_id,),
    )
    conn.commit()
    conn.close()

    dashboard = client.get("/api/dashboard", headers=admin_headers)
    device = next(item for item in dashboard.json()["devices"] if item["id"] == device_id)
    assert device["status"] == "offline"

    heartbeat = client.post(
        "/api/devices/heartbeat",
        headers=agent_headers,
        json={"id": device_id},
    )
    assert heartbeat.status_code == 200
    refreshed = client.get("/api/dashboard", headers=admin_headers)
    device = next(item for item in refreshed.json()["devices"] if item["id"] == device_id)
    assert device["status"] == "online"


def test_snapshot_rejects_source_outside_allowed_roots():
    response = client.post(
        "/api/snapshots",
        headers=admin_headers,
        json={"name": "Forbidden snapshot", "source": "/etc"},
    )
    assert response.status_code == 403


def test_snapshot_restore_checks_integrity_before_copying(tmp_path, monkeypatch):
    source = tmp_path / "watched"
    source.mkdir()
    original = source / "important.txt"
    original.write_text("before")
    monkeypatch.setattr(api_module, "SNAPSHOT_ROOTS", [tmp_path.resolve()])

    created = client.post(
        "/api/snapshots",
        headers=admin_headers,
        json={"name": "integrity test", "source": str(source)},
    )
    assert created.status_code == 200
    snapshot_id = created.json()["id"]
    conn = api_module.db()
    conn.execute(
        "UPDATE snapshots SET source_kind='legacy' WHERE id=?",
        (snapshot_id,),
    )
    conn.commit()
    conn.close()

    original.write_text("after")
    restored = client.post(
        f"/api/snapshots/{snapshot_id}/restore",
        headers=admin_headers,
    )
    assert restored.status_code == 200
    assert original.read_text() == "before"

    original.write_text("must remain on tamper")
    (api_module.SNAPSHOT_ROOT / snapshot_id / "important.txt").write_text("tampered")
    rejected = client.post(
        f"/api/snapshots/{snapshot_id}/restore",
        headers=admin_headers,
    )
    assert rejected.status_code == 409
    assert original.read_text() == "must remain on tamper"


def test_sandbox_prefix_lookalike_requires_approval():
    response = client.post(
        "/api/tools/evaluate",
        headers=agent_headers,
        json={
            "agent": "test-agent",
            "tool": "filesystem",
            "action": "delete",
            "target": "/tmp/trust-os-escape/important.txt",
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "approval_required"


def test_production_requires_distinct_strong_tokens(monkeypatch):
    monkeypatch.setattr(api_module, "ENVIRONMENT", "production")
    monkeypatch.setattr(api_module, "ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setattr(api_module, "AGENT_TOKEN", "test-agent-token")
    with pytest.raises(RuntimeError, match="Production requires a non-placeholder"):
        api_module.validate_production_config()

    monkeypatch.setattr(api_module, "ADMIN_TOKEN", "a" * 40)
    monkeypatch.setattr(api_module, "AGENT_TOKEN", "b" * 40)
    api_module.validate_production_config()


def test_agent_tokens_bind_identity_and_can_be_revoked():
    response = client.post(
        "/api/agents",
        headers=admin_headers,
        json={"name": "production-agent-test"},
    )
    assert response.status_code == 200
    credentials = response.json()
    headers = {"Authorization": f"Bearer {credentials['token']}"}

    conn = api_module.db()
    stored = conn.execute(
        "SELECT token_hash FROM agent_credentials WHERE agent_id=?",
        (credentials["id"],),
    ).fetchone()
    conn.close()
    assert stored["token_hash"] != credentials["token"]

    allowed = client.post(
        "/api/tools/evaluate",
        headers=headers,
        json={
            "agent": credentials["id"],
            "tool": "filesystem",
            "action": "read",
            "target": "/tmp/trust-os/safe.txt",
        },
    )
    assert allowed.status_code == 200
    assert allowed.json()["decision"] == "allow"
    enrolled = client.post(
        "/api/devices/enroll",
        headers=headers,
        json={"id": credentials["id"]},
    )
    assert enrolled.status_code == 200
    spoofed_heartbeat = client.post(
        "/api/devices/heartbeat",
        headers=headers,
        json={"id": "different-device"},
    )
    assert spoofed_heartbeat.status_code == 403

    spoofed = client.post(
        "/api/tools/evaluate",
        headers=headers,
        json={
            "agent": "some-other-agent",
            "tool": "filesystem",
            "action": "read",
            "target": "/tmp/trust-os/safe.txt",
        },
    )
    assert spoofed.status_code == 403

    revoked = client.delete(
        f"/api/agents/{credentials['id']}",
        headers=admin_headers,
    )
    assert revoked.status_code == 200
    rejected = client.post(
        "/api/tools/evaluate",
        headers=headers,
        json={
            "agent": credentials["id"],
            "tool": "filesystem",
            "action": "read",
            "target": "/tmp/trust-os/safe.txt",
        },
    )
    assert rejected.status_code == 401


def test_admin_token_cannot_authenticate_as_agent():
    response = client.post(
        "/api/devices/enroll",
        headers=admin_headers,
        json={"id": "admin-as-agent", "platform": "linux"},
    )
    assert response.status_code == 401


def test_approval_is_agent_claim_scoped_and_consumed_once():
    created_agent = client.post(
        "/api/agents",
        headers=admin_headers,
        json={"name": "approval-lifecycle-agent"},
    ).json()
    agent_id = created_agent["id"]
    scoped_headers = {"Authorization": f"Bearer {created_agent['token']}"}
    created = client.post(
        "/api/tools/evaluate",
        headers=scoped_headers,
        json={
            "agent": agent_id,
            "tool": "filesystem",
            "action": "delete",
            "target": "/srv/production/data",
        },
    )
    approval_id = created.json()["approval_id"]

    pending = client.get(
        f"/api/approvals/{approval_id}/status",
        params={"agent": agent_id},
        headers=scoped_headers,
    )
    assert pending.status_code == 200
    assert pending.json()["status"] == "pending"

    wrong_agent = client.get(
        f"/api/approvals/{approval_id}/status",
        params={"agent": "different-agent"},
        headers=scoped_headers,
    )
    assert wrong_agent.status_code == 404

    approved = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"decision": "approved"},
    )
    assert approved.status_code == 200

    consumed = client.post(
        f"/api/approvals/{approval_id}/consume",
        headers=scoped_headers,
        json={"agent": agent_id},
    )
    assert consumed.status_code == 200
    assert consumed.json()["permit"] == {
        "approval_id": approval_id,
        "agent": agent_id,
        "action": "filesystem:delete",
        "target": "/srv/production/data",
        "risk": "critical",
    }

    replay = client.post(
        f"/api/approvals/{approval_id}/consume",
        headers=scoped_headers,
        json={"agent": agent_id},
    )
    assert replay.status_code == 409


def test_expired_approval_cannot_be_approved_or_consumed():
    created = client.post(
        "/api/tools/evaluate",
        headers=agent_headers,
        json={
            "agent": "expired-test-agent",
            "tool": "filesystem",
            "action": "write",
            "target": "/srv/production/config",
        },
    )
    approval_id = created.json()["approval_id"]
    conn = api_module.db()
    conn.execute(
        "UPDATE approvals SET expires_at=? WHERE id=?",
        ("2000-01-01T00:00:00+00:00", approval_id),
    )
    conn.commit()
    conn.close()

    status = client.get(
        f"/api/approvals/{approval_id}/status",
        params={"agent": "expired-test-agent"},
        headers=agent_headers,
    )
    assert status.status_code == 200
    assert status.json()["status"] == "expired"

    decision = client.post(
        f"/api/approvals/{approval_id}/decision",
        headers=admin_headers,
        json={"decision": "approved"},
    )
    assert decision.status_code == 409
