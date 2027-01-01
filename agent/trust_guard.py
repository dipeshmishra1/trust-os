import json
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


class ApprovalRequired(Exception):
    def __init__(self, approval_id: str, risk: str):
        super().__init__("destructive action requires approval")
        self.approval_id = approval_id
        self.risk = risk


class ApprovalDenied(Exception):
    pass


class ApprovalPermitMismatch(Exception):
    pass


class TrustGuard:
    def __init__(self, base_url: str, agent_id: str, agent_token: str, timeout: int = 5):
        self.base_url = base_url.rstrip("/")
        self.agent_id = agent_id
        self.agent_token = agent_token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload=None, token=None):
        headers = {"Content-Type": "application/json"}
        bearer = token or self.agent_token
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(
            self.base_url + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                body = response.read()
                return json.loads(body) if body else {}
        except HTTPError as error:
            body = error.read().decode(errors="replace")
            try:
                detail = json.loads(body).get("detail", body)
            except json.JSONDecodeError:
                detail = body
            raise ApprovalDenied(
                f"TRUST OS request failed ({error.code}): {detail}"
            ) from error

    def evaluate(self, tool: str, action: str, target: str, sensitivity: str = "normal"):
        return self._request(
            "POST",
            "/api/tools/evaluate",
            {
                "agent": self.agent_id,
                "tool": tool,
                "action": action,
                "target": target,
                "sensitivity": sensitivity,
            },
        )

    def status(self, approval_id: str):
        query = urlencode({"agent": self.agent_id})
        return self._request(
            "GET",
            f"/api/approvals/{approval_id}/status?{query}",
        )

    def consume(self, approval_id: str):
        return self._request(
            "POST",
            f"/api/approvals/{approval_id}/consume",
            {"agent": self.agent_id},
        )

    def execute(self, tool: str, action: str, target: str, executor, sensitivity: str = "normal"):
        decision = self.evaluate(tool, action, target, sensitivity)
        if decision["decision"] == "allow":
            return executor()

        if decision["decision"] != "approval_required":
            raise ApprovalDenied(f"unrecognized TRUST OS decision: {decision['decision']}")

        approval_id = decision["approval_id"]
        raise ApprovalRequired(approval_id, decision["risk"])

    def execute_approved(self, approval_id: str, tool: str, action: str, target: str, executor):
        consumed = self.consume(approval_id)
        permit = consumed["permit"]
        expected_action = f"{tool}:{action}"
        if (
            permit["agent"] != self.agent_id
            or permit["action"] != expected_action
            or permit["target"] != target
        ):
            raise ApprovalPermitMismatch(
                "approval permit does not match the requested agent, action, and target"
            )
        return executor()
