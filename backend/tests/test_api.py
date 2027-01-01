from fastapi.testclient import TestClient
from backend.app.main import app


client = TestClient(app)


def test_health():
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_tool_policy_requires_approval_for_destructive_action():
    response = client.post("/api/tools/evaluate", json={
        "agent": "test-agent",
        "tool": "filesystem",
        "action": "bulk_delete",
        "target": "/production",
        "sensitivity": "production",
    })
    assert response.status_code == 200
    assert response.json()["decision"] == "approval_required"


def test_safe_action_is_allowed():
    response = client.post("/api/tools/evaluate", json={
        "agent": "test-agent",
        "tool": "filesystem",
        "action": "read",
        "target": "/tmp/trust-os/test",
        "sensitivity": "normal",
    })
    assert response.json()["decision"] == "allow"
