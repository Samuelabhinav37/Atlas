import json

import httpx
import respx
from atlas.engine.evaluator import PolicyEvaluator
from atlas.models import AgentIdentity, SessionState, UserIdentity
from atlas.telemetry.otlp import parse_traceparent, trace_context


@respx.mock
def test_real_otlp_http_export_preserves_parent_and_omits_payload(monkeypatch):
    monkeypatch.setenv("ATLAS_OTLP_TRACES_ENDPOINT", "https://collector.test/v1/traces")
    route = respx.post("https://collector.test/v1/traces").mock(return_value=httpx.Response(200, json={}))
    parent = ("1" * 32, "2" * 16, 1)
    token = trace_context.set(parent)
    try:
        decision = PolicyEvaluator().evaluate_tool_call(UserIdentity(user_id="private-user", scopes=[]),
            AgentIdentity(agent_id="private-agent"), "sql_query", {"query": "SELECT private_data"}, SessionState(session_id="s"))
    finally:
        trace_context.reset(token)
    assert not decision.allowed
    payload = json.loads(route.calls.last.request.content)
    span = payload["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert span["traceId"] == parent[0] and span["parentSpanId"] == parent[1]
    assert len(span["spanId"]) == 16
    assert int(span["endTimeUnixNano"]) >= int(span["startTimeUnixNano"])
    assert "private" not in json.dumps(payload)


@respx.mock
def test_telemetry_failure_does_not_allow_denied_action(monkeypatch):
    monkeypatch.setenv("ATLAS_OTLP_TRACES_ENDPOINT", "https://collector.test/v1/traces")
    respx.post("https://collector.test/v1/traces").mock(return_value=httpx.Response(503))
    decision = PolicyEvaluator().evaluate_tool_call(UserIdentity(user_id="user", scopes=[]),
        AgentIdentity(agent_id="agent"), "sql_query", {"query": "SELECT 1"}, SessionState(session_id="s"))
    assert not decision.allowed


def test_traceparent_validation():
    assert parse_traceparent("00-" + "1" * 32 + "-" + "2" * 16 + "-01") == ("1" * 32, "2" * 16, 1)
    assert parse_traceparent("00-" + "0" * 32 + "-" + "2" * 16 + "-01") is None
    assert parse_traceparent("malformed") is None
