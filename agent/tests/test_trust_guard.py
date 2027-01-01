import pytest

from agent.trust_guard import (
    ApprovalDenied,
    ApprovalPermitMismatch,
    ApprovalRequired,
    TrustGuard,
)


class FakeGuard(TrustGuard):
    def __init__(self, responses):
        super().__init__("http://unused", "agent-test", "token")
        self.responses = responses
        self.calls = []

    def _request(self, method, path, payload=None, token=None):
        self.calls.append((method, path, payload))
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def test_execute_runs_low_risk_action_without_approval():
    guard = FakeGuard([{"decision": "allow", "risk": "low", "approval_id": None}])
    executed = guard.execute(
        "filesystem",
        "read",
        "/tmp/trust-os/file.txt",
        lambda: "result",
    )
    assert executed == "result"


def test_execute_returns_approval_request_for_destructive_action():
    guard = FakeGuard([{
        "decision": "approval_required",
        "risk": "critical",
        "approval_id": "approval-123",
    }])
    with pytest.raises(ApprovalRequired) as raised:
        guard.execute(
            "filesystem",
            "delete",
            "/srv/production/file",
            lambda: None,
            sensitivity="production",
        )
    assert raised.value.approval_id == "approval-123"


def test_execute_approved_rejects_target_mismatch_before_executor_runs():
    guard = FakeGuard([{
        "status": "consumed",
        "permit": {
            "approval_id": "approval-123",
            "agent": "agent-test",
            "action": "filesystem:delete",
            "target": "/srv/production/other",
            "risk": "critical",
        },
    }])
    with pytest.raises(ApprovalPermitMismatch):
        guard.execute_approved(
            "approval-123",
            "filesystem",
            "delete",
            "/srv/production/file",
            lambda: "should-not-run",
        )


def test_execute_approved_is_one_time_and_mismatch_checked():
    guard = FakeGuard([
        {
            "status": "consumed",
            "permit": {
                "approval_id": "approval-123",
                "agent": "agent-test",
                "action": "filesystem:delete",
                "target": "/srv/production/file",
                "risk": "critical",
            },
        },
        ApprovalDenied("approval is consumed"),
    ])
    assert guard.execute_approved(
        "approval-123",
        "filesystem",
        "delete",
        "/srv/production/file",
        lambda: "deleted",
    ) == "deleted"
    with pytest.raises(ApprovalDenied):
        guard.execute_approved(
            "approval-123",
            "filesystem",
            "delete",
            "/srv/production/file",
            lambda: "deleted-again",
        )
