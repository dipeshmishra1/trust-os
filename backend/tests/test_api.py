import os
import pytest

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
    with pytest.raises(RuntimeError, match="Production requires distinct"):
        api_module.validate_production_config()

    monkeypatch.setattr(api_module, "ADMIN_TOKEN", "a" * 40)
    monkeypatch.setattr(api_module, "AGENT_TOKEN", "b" * 40)
    api_module.validate_production_config()


def test_admin_token_cannot_authenticate_as_agent():
    response = client.post(
        "/api/devices/enroll",
        headers=admin_headers,
        json={"id": "admin-as-agent", "platform": "linux"},
    )
    assert response.status_code == 401
