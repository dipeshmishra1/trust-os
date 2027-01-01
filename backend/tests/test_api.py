import os

os.environ.setdefault("TRUST_OS_ADMIN_TOKEN", "test-admin-token")
os.environ.setdefault("TRUST_OS_AGENT_TOKEN", "test-agent-token")
os.environ.setdefault("TRUST_OS_DB", "/tmp/trust-os-test.db")
os.environ.setdefault("TRUST_OS_SNAPSHOT_ROOT", "/tmp/trust-os-test-snapshots")
os.environ.setdefault("TRUST_OS_SNAPSHOT_ROOTS", "/tmp/trust-os")

from fastapi.testclient import TestClient
from backend.app.main import app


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
