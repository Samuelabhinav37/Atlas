"""Streaming Chat Completions with a fail-closed tool-call buffer."""

import json

import httpx
from fastapi.responses import StreamingResponse


def sse(value):
    return "data: " + (value if isinstance(value, str) else json.dumps(value)) + "\n\n"


async def events(response):
    """Bound bytes before parsing lines, including a server that never sends LF."""
    pending = bytearray()
    data = []
    total = 0
    async for chunk in response.aiter_bytes():
        total += len(chunk)
        if total > 4 * 1024 * 1024:
            raise ValueError("Stream exceeds limit")
        pending.extend(chunk)
        while b"\n" in pending:
            line, _, rest = pending.partition(b"\n")
            pending = bytearray(rest)
            line = line.rstrip(b"\r")
            if not line:
                if data:
                    yield b"\n".join(data).decode("utf-8")
                    data = []
            elif line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" "))
            if sum(map(len, data)) > 262144:
                raise ValueError("SSE event exceeds limit")
        if len(pending) > 262144:
            raise ValueError("SSE line exceeds limit")
    if pending or data:
        raise ValueError("Truncated SSE frame")


class ToolCallBuffer:
    def __init__(self):
        self.calls = {}
        self.finished = None
        self.metadata = {}
        self.usage = None

    def accept(self, chunk):
        if not isinstance(chunk, dict) or "error" in chunk:
            raise ValueError("Invalid stream chunk")
        self.metadata = {key: chunk[key] for key in ("id", "created", "model") if key in chunk}
        self.metadata["object"] = "chat.completion.chunk"
        choices = chunk.get("choices", [])
        if not isinstance(choices, list) or len(choices) > 1:
            raise ValueError("Only a single completion choice is supported")
        if chunk.get("usage") is not None:
            self.usage = chunk["usage"]
        if not choices:
            return None
        choice = choices[0]
        if not isinstance(choice, dict) or choice.get("index") != 0 or self.finished is not None:
            raise ValueError("Invalid choice sequence")
        delta = choice.get("delta", {})
        if not isinstance(delta, dict) or "function_call" in delta:
            raise ValueError("Unsupported delta")
        calls = delta.get("tool_calls") or []
        if not isinstance(calls, list):
            raise ValueError("Invalid tool deltas")
        for part in calls:
            if not isinstance(part, dict):
                raise ValueError("Invalid tool delta")
            index = part.get("index")
            if type(index) is not int or not 0 <= index < 64:
                raise ValueError("Invalid tool index")
            call = self.calls.setdefault(index, {"id": None, "type": None, "function": {"name": None, "arguments": ""}})
            fn = part.get("function") or {}
            if not isinstance(fn, dict):
                raise ValueError("Invalid function delta")
            for target, key, value in ((call, "id", part.get("id")), (call, "type", part.get("type")),
                                       (call["function"], "name", fn.get("name"))):
                if value is not None:
                    if not isinstance(value, str) or (target[key] is not None and target[key] != value):
                        raise ValueError("Tool identity changed mid-stream")
                    target[key] = value
            arguments = fn.get("arguments") or ""
            if not isinstance(arguments, str):
                raise ValueError("Invalid argument delta")
            call["function"]["arguments"] += arguments
            if len(call["function"]["arguments"]) > 65536:
                raise ValueError("Tool arguments exceed limit")
        finish = choice.get("finish_reason")
        if finish is not None:
            self.finished = finish
        # Emit only known text fields. Never forward unknown action-bearing fields.
        safe_delta = {key: delta[key] for key in ("role", "content", "refusal") if key in delta}
        if safe_delta:
            return {**self.metadata, "choices": [{"index": 0, "delta": safe_delta, "finish_reason": None}]}
        return None

    def complete(self):
        if self.finished not in {"stop", "tool_calls", "length", "content_filter"}:
            raise ValueError("Missing completion terminator")
        if self.calls and self.finished != "tool_calls":
            raise ValueError("Incomplete tool calls")
        ids = set()
        for index in sorted(self.calls):
            call = self.calls[index]
            if not call["id"] or call["id"] in ids or call["type"] != "function" or not call["function"]["name"]:
                raise ValueError("Invalid complete tool call")
            ids.add(call["id"])
            args = json.loads(call["function"]["arguments"])
            if not isinstance(args, dict):
                raise ValueError("Tool arguments must be an object")
        return [self.calls[index] for index in sorted(self.calls)]


def stream_chat(url, api_key, payload, authorize):
    async def generate():
        buffer = ToolCallBuffer()
        try:
            async with (
                httpx.AsyncClient(timeout=30, follow_redirects=False, trust_env=False) as client,
                client.stream("POST", url, json={**payload, "stream": True},
                              headers={"Authorization": f"Bearer {api_key}"}) as response,
            ):
                if response.status_code != 200 or "text/event-stream" not in response.headers.get("content-type", ""):
                    raise ValueError("Upstream did not return a successful event stream")
                async for event in events(response):
                    if event == "[DONE]":
                        calls = buffer.complete()
                        allowed = []
                        blocked = []
                        for call in calls:
                            args = json.loads(call["function"]["arguments"])
                            decision = await authorize(call["function"]["name"], args)
                            if decision["allowed"]:
                                hardened = {**args, **(decision.get("modified_args") or {})}
                                allowed.append({**call, "index": len(allowed), "function": {
                                    **call["function"], "arguments": json.dumps(hardened)}})
                            else:
                                blocked.append({"tool_call_id": call["id"], "policy_name": decision["policy_name"]})
                        if allowed:
                            yield sse({**buffer.metadata, "choices": [{"index": 0,
                                "delta": {"tool_calls": allowed}, "finish_reason": None}]})
                        yield sse({**buffer.metadata, "choices": [{"index": 0, "delta": {},
                            "finish_reason": "tool_calls" if allowed else ("stop" if calls else buffer.finished)}],
                            "atlas_trace": {"blocked_tool_calls": blocked}})
                        if buffer.usage is not None:
                            yield sse({**buffer.metadata, "choices": [], "usage": buffer.usage})
                        yield sse("[DONE]")
                        return
                    safe = buffer.accept(json.loads(event))
                    if safe:
                        yield sse(safe)
            raise ValueError("Stream ended before DONE")
        except (httpx.HTTPError, ValueError, TypeError, KeyError, RecursionError):
            # Headers may already be sent; an explicit SSE error replaces a false
            # successful terminator. No buffered tool call escapes this path.
            yield sse({"error": {"type": "atlas_stream_error", "message": "Upstream stream could not be safely completed"}})

    return StreamingResponse(generate(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})
