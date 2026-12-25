import os

os.environ.setdefault("ATLAS_JWT_SECRET", "test-secret-for-unit-tests-only-32bytes-min")
os.environ.setdefault("ATLAS_UPSTREAM_API_KEY", "test-upstream-key-not-real")

import pytest  # noqa: E402
from atlas.audit.ledger import AuditLedger  # noqa: E402
from atlas.auth.step_up import StepUpAuthManager  # noqa: E402
from atlas.auth.tokens import issue_user_token  # noqa: E402
from atlas.engine.evaluator import PolicyEvaluator  # noqa: E402
from atlas.proxy import server  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "step_up_manager", StepUpAuthManager())
    monkeypatch.setattr(server, "evaluator", PolicyEvaluator())
    monkeypatch.setattr(server, "audit_ledger", AuditLedger(log_file=str(tmp_path / "audit.jsonl")))
    return TestClient(server.app)


def auth(user, tenant, scopes):
    return {"Authorization": "Bearer " + issue_user_token(user, scopes, tenant_id=tenant)}


def test_foreign_tenant_cannot_see_or_approve_challenge(client):
    result = client.post("/v1/agent/evaluate", headers=auth("requester", "a", ["send_email:execute"]),
        json={"agent": {"agent_id": "agent"}, "tool": "send_email", "arguments": {"body": "hello"}})
    challenge = result.json()["challenge_id"]
    foreign = auth("approver", "b", ["step_up:approve"])
    assert client.get("/v1/auth/step-up/pending", headers=foreign).json()["pending_challenges"] == []
    assert client.post(f"/v1/auth/step-up/approve/{challenge}", headers=foreign).status_code == 404
    assert client.post(f"/v1/auth/step-up/reject/{challenge}", headers=foreign).status_code == 404
    own = auth("approver", "a", ["step_up:approve"])
    assert client.post(f"/v1/auth/step-up/approve/{challenge}", headers=own).status_code == 200


def test_approved_challenge_expires_and_requester_cannot_self_approve(monkeypatch):
    manager = StepUpAuthManager()
    challenge = manager.create_challenge("trace", "requester", "agent", "send_email", {})
    assert not manager.approve_challenge(challenge.challenge_id, "requester")
    assert manager.approve_challenge(challenge.challenge_id, "other")
    monkeypatch.setattr("atlas.auth.step_up.time.time", lambda: challenge.expires_at)
    assert not manager.consume_challenge(challenge.challenge_id)


def test_client_agent_role_cannot_grant_mutating_sql(client):
    result = client.post("/v1/agent/evaluate", headers=auth("user", "a", ["sql_query:execute"]),
        json={"agent": {"agent_id": "agent", "role": "admin"}, "tool": "sql_query",
              "arguments": {"query": "DELETE FROM reports"}})
    assert result.status_code == 403


def test_goal_state_is_scoped_to_verified_tenant_and_user(client):
    owner = auth("same-user", "a", ["admin:all"])
    foreign = auth("same-user", "b", ["admin:all"])
    client.post("/v1/agent/session/goal", json={"session_id": "shared", "goal": "read reports"}, headers=owner)
    client.post("/v1/agent/session/goal", json={"session_id": "shared", "goal": "delete reports"}, headers=foreign)
    body = {"agent": {"agent_id": "agent", "role": "admin"}, "tool": "sql_query",
            "arguments": {"query": "DELETE FROM reports"}, "session": {"session_id": "shared"}}
    result = client.post("/v1/agent/evaluate", json=body, headers=owner)
    assert result.json()["policy_name"] == "atlas.invariant.goal_drift_critical"
