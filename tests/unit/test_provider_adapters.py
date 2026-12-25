import json
import os

os.environ.setdefault("ATLAS_JWT_SECRET", "test-secret-for-unit-tests-only-32bytes-min")
os.environ.setdefault("ATLAS_UPSTREAM_API_KEY", "test-upstream-key-not-real")

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from atlas.audit.ledger import AuditLedger  # noqa: E402
from atlas.auth.tokens import issue_user_token  # noqa: E402
from atlas.engine.evaluator import PolicyEvaluator  # noqa: E402
from atlas.proxy import server  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("ATLAS_ANTHROPIC_API_KEY", "synthetic-anthropic-key")
    monkeypatch.setattr(server, "evaluator", PolicyEvaluator())
    monkeypatch.setattr(server, "audit_ledger", AuditLedger(tmp_path / "audit.jsonl"))
    return TestClient(server.app)


def auth(scopes=None):
    return {"Authorization": "Bearer " + issue_user_token("provider-user",
        scopes if scopes is not None else ["chat:completions", "sql_query:execute"])}


@respx.mock
def test_responses_tool_calls_are_hardened_and_denied(client):
    route = respx.post("https://api.openai.com/v1/responses").mock(return_value=httpx.Response(200, json={
        "id": "resp_1", "status": "completed", "output": [
            {"type": "function_call", "call_id": "safe", "name": "sql_query", "arguments": '{"query":"SELECT 1","timeout":4}'},
            {"type": "function_call", "call_id": "unsafe", "name": "sql_query", "arguments": '{"query":"DROP TABLE reports"}'}]}))
    response = client.post("/v1/responses", json={"model": "test-model", "input": "show reports"}, headers=auth())
    assert response.status_code == 200
    calls = response.json()["output"]
    assert len(calls) == 1 and calls[0]["call_id"] == "safe"
    arguments = json.loads(calls[0]["arguments"])
    assert "LIMIT" in arguments["query"] and arguments["timeout"] == 4
    assert json.loads(route.calls.last.request.content)["store"] is False


@respx.mock
def test_anthropic_tool_use_is_gated(client):
    route = respx.post("https://api.anthropic.com/v1/messages").mock(return_value=httpx.Response(200, json={
        "id": "msg_1", "type": "message", "stop_reason": "tool_use", "content": [
            {"type": "tool_use", "id": "call_1", "name": "sql_query", "input": {"query": "DROP TABLE reports"}}]}))
    response = client.post("/v1/messages", json={"model": "test-model", "max_tokens": 100,
        "messages": [{"role": "user", "content": "show reports"}]}, headers=auth())
    assert response.status_code == 200
    assert response.json()["stop_reason"] == "end_turn"
    assert response.json()["content"][0]["type"] == "text"
    assert route.calls.last.request.headers["x-api-key"] == "synthetic-anthropic-key"


@pytest.mark.parametrize("extra", [{"tools": [{"type": "web_search", "name": "search"}]},
    {"previous_response_id": "uninspected"}, {"stream": True}, {"background": True}])
@respx.mock
def test_server_side_execution_and_uninspected_state_rejected(client, extra):
    response = client.post("/v1/responses", json={"model": "test-model", "input": "hello", **extra}, headers=auth())
    assert response.status_code == 400
    assert not respx.calls


@respx.mock
def test_provider_scope_required_before_spending_key(client):
    result = client.post("/v1/responses", json={"model": "test", "input": "hello"}, headers=auth([]))
    assert result.status_code == 403
    assert not respx.calls


def test_authzen_rewrite_requires_obligation_support_and_bound_subject(client):
    body = {"subject": {"type": "user", "id": "provider-user"}, "action": {"name": "execute"},
            "resource": {"type": "tool", "id": "sql_query", "properties": {"arguments": {"query": "SELECT 1"}}}}
    result = client.post("/access/v1/evaluation", json=body, headers=auth())
    assert result.status_code == 200 and result.json()["decision"] is False
    body["context"] = {"atlas_accept_modified_arguments": True}
    assert client.post("/access/v1/evaluation", json=body, headers=auth()).json()["decision"] is True
    body["subject"]["id"] = "someone-else"
    assert client.post("/access/v1/evaluation", json=body, headers=auth()).status_code == 403


@respx.mock
def test_text_only_model_requests_are_rate_limited(client, monkeypatch):
    monkeypatch.setenv("ATLAS_REQUEST_RATE_LIMIT", "1")
    respx.post("https://api.openai.com/v1/responses").mock(return_value=httpx.Response(200, json={"output": []}))
    body = {"model": "test", "input": "hello"}
    assert client.post("/v1/responses", json=body, headers=auth()).status_code == 200
    assert client.post("/v1/responses", json=body, headers=auth()).status_code == 429
    assert len(respx.calls) == 1
