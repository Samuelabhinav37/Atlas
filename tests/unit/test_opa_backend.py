import json

import httpx
import pytest
import respx
from atlas.engine.evaluator import PolicyEvaluator
from atlas.models import AgentIdentity, SessionState, UserIdentity


def evaluate(query="SELECT id FROM reports"):
    return PolicyEvaluator(policy_backend="opa").evaluate_tool_call(
        UserIdentity(user_id="user", scopes=["sql_query:execute"]), AgentIdentity(agent_id="agent"),
        "sql_query", {"query": query}, SessionState(session_id="s"))


@respx.mock
def test_opa_receives_hardened_arguments():
    route = respx.post("http://127.0.0.1:8181/v1/data/atlas/runtime/decision").mock(
        return_value=httpx.Response(200, json={"result": {"allow": True, "version": "atlas-runtime-v1"}}))
    decision = evaluate()
    assert decision.allowed and "LIMIT" in decision.modified_args["query"]
    assert "LIMIT" in json.loads(route.calls.last.request.content)["input"]["arguments"]["query"]


@respx.mock
def test_opa_cannot_override_native_security():
    decision = evaluate("DROP TABLE reports")
    assert not decision.allowed
    assert not respx.calls


@pytest.mark.parametrize("response", [
    httpx.Response(200, json={"result": {"allow": False, "version": "atlas-runtime-v1"}}),
    httpx.Response(200, json={}), httpx.Response(503),
    httpx.Response(200, json={"result": {"allow": "true", "version": "atlas-runtime-v1"}}),
    httpx.Response(200, json={"result": {"allow": True, "version": "wrong"}}),
])
@respx.mock
def test_opa_failures_deny(response):
    respx.post("http://127.0.0.1:8181/v1/data/atlas/runtime/decision").mock(return_value=response)
    assert not evaluate().allowed
