import json
import os

import httpx
import pytest
import respx

os.environ.setdefault("ATLAS_JWT_SECRET", "test-secret-for-unit-tests-only-32bytes-min")
os.environ.setdefault("ATLAS_UPSTREAM_API_KEY", "test-upstream-key-not-real")

from atlas.audit.ledger import AuditLedger  # noqa: E402
from atlas.auth.tokens import issue_user_token  # noqa: E402
from atlas.engine.evaluator import PolicyEvaluator  # noqa: E402
from atlas.proxy import server  # noqa: E402
from atlas.proxy.chat_stream import ToolCallBuffer, sse  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


def chunk(delta, finish=None):
    return {"id": "chat-test", "model": "test", "created": 1,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}


def call_part(index, name=None, arguments="", call_id=None):
    part = {"index": index, "function": {"arguments": arguments}}
    if name:
        part.update(id=call_id or f"call_{index}", type="function")
        part["function"]["name"] = name
    return part


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "evaluator", PolicyEvaluator())
    monkeypatch.setattr(server, "audit_ledger", AuditLedger(log_file=str(tmp_path / "audit.jsonl")))
    return TestClient(server.app)


def send(client, frames, done=True):
    route = respx.post("https://api.openai.com/v1/chat/completions").mock(return_value=httpx.Response(
        200, headers={"Content-Type": "text/event-stream"},
        text="".join(sse(frame) for frame in frames) + (sse("[DONE]") if done else "")))
    token = issue_user_token(user_id="stream-user", scopes=["chat:completions", "sql_query:execute"])
    response = client.post("/v1/chat/completions", json={"stream": True,
        "messages": [{"role": "user", "content": "show reports"}]}, headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    assert json.loads(route.calls.last.request.content)["stream"] is True
    return [json.loads(line[6:]) if line[6:] != "[DONE]" else "[DONE]"
            for line in response.text.splitlines() if line.startswith("data: ")]


@respx.mock
def test_parallel_tool_fragments_are_gated_and_rewritten(client):
    frames = [chunk({"content": "Checking"}),
              chunk({"tool_calls": [call_part(0, "sql_query", '{"query":"SEL'),
                                    call_part(1, "sql_query", '{"query":"DROP TABLE users"}')]}),
              chunk({"tool_calls": [call_part(0, arguments='ECT id FROM reports","timeout":4}')]}),
              chunk({}, "tool_calls")]
    output = send(client, frames)
    assert output[0]["choices"][0]["delta"]["content"] == "Checking"
    emitted = [c for event in output if isinstance(event, dict) for choice in event.get("choices", [])
               for c in choice.get("delta", {}).get("tool_calls", [])]
    assert len(emitted) == 1
    assert emitted[0]["id"] == "call_0"
    args = json.loads(emitted[0]["function"]["arguments"])
    assert "LIMIT" in args["query"] and args["timeout"] == 4
    assert "DROP" not in json.dumps(output)
    assert output[-1] == "[DONE]"


@pytest.mark.parametrize("arguments,finish,done", [
    ('{"query":', "tool_calls", True),
    ('[]', "tool_calls", True),
    ('{"query":"SELECT 1"}', "length", True),
    ('{"query":"SELECT 1"}', "tool_calls", False),
    ('{"query":"SELECT 1"}', None, True),
])
@respx.mock
def test_incomplete_or_malformed_stream_releases_no_calls(client, arguments, finish, done):
    output = send(client, [chunk({"tool_calls": [call_part(0, "sql_query", arguments)]}),
                           chunk({}, finish)], done=done)
    assert output[-1]["error"]["type"] == "atlas_stream_error"
    assert "tool_calls" not in json.dumps(output)
    assert "[DONE]" not in output


def test_buffer_does_not_emit_tool_fragments_and_rejects_identity_change():
    buffer = ToolCallBuffer()
    assert buffer.accept(chunk({"tool_calls": [call_part(0, "sql_query", '{"query":')]})) is None
    with pytest.raises(ValueError, match="identity changed"):
        buffer.accept(chunk({"tool_calls": [call_part(0, "send_email", '{}')]}))


def test_buffer_rejects_duplicate_call_ids():
    buffer = ToolCallBuffer()
    buffer.accept(chunk({"tool_calls": [call_part(0, "sql_query", '{}', "same"),
                                         call_part(1, "sql_query", '{}', "same")]}, "tool_calls"))
    with pytest.raises(ValueError):
        buffer.complete()
