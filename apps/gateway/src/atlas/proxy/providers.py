"""Bounded non-streaming native function-tool adapters.

Provider-hosted execution, remote MCP and provider-managed conversation state are
rejected: they would execute or reuse uninspected actions outside Atlas's gate.
"""

import copy
import json
import os
from urllib.parse import urlsplit

import httpx
from atlas.core.ir import CallSource, NormalizedToolCall
from fastapi import HTTPException

PROFILES = {
    "responses": {
        "url": "https://api.openai.com/v1/responses", "key": "ATLAS_UPSTREAM_API_KEY",
        "url_env": "ATLAS_RESPONSES_URL", "source": CallSource.OPENAI_RESPONSES,
        "fields": {"model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls",
                   "temperature", "max_output_tokens", "stream", "store", "session_id"},
        "items": "output", "call_type": "function_call", "args": "arguments", "id": "call_id",
    },
    "anthropic": {
        "url": "https://api.anthropic.com/v1/messages", "key": "ATLAS_ANTHROPIC_API_KEY",
        "url_env": "ATLAS_ANTHROPIC_MESSAGES_URL", "source": CallSource.ANTHROPIC,
        "fields": {"model", "messages", "system", "max_tokens", "tools", "tool_choice",
                   "temperature", "stream", "session_id"},
        "items": "content", "call_type": "tool_use", "args": "input", "id": "id",
    },
}


def prepare(provider, body):
    profile = PROFILES[provider]
    if not isinstance(body, dict) or set(body) - profile["fields"]:
        raise HTTPException(400, "Unsupported provider request fields")
    if body.get("stream") not in (None, False):
        raise HTTPException(400, "Native provider streaming is not supported; use Chat Completions streaming")
    if not isinstance(body.get("model"), str) or not body["model"]:
        raise HTTPException(400, "Model is required")
    payload = copy.deepcopy(body)
    payload.pop("session_id", None)
    tools = payload.get("tools", [])
    if not isinstance(tools, list) or len(tools) > 64:
        raise HTTPException(400, "Expected at most 64 function tools")
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            raise HTTPException(400, "Invalid function tool")
        if provider == "responses" and tool.get("type") != "function":
            raise HTTPException(400, "Only client-executed function tools are supported")
        if provider == "anthropic" and (tool.get("type") not in (None, "custom") or "allowed_callers" in tool):
            raise HTTPException(400, "Only ordinary client-executed tools are supported")
    if provider == "responses":
        payload["store"] = False
        if not isinstance(payload.get("input"), (str, list)):
            raise HTTPException(400, "Responses input must be text or a message list")
    elif not isinstance(payload.get("messages"), list) or type(payload.get("max_tokens")) is not int or payload["max_tokens"] <= 0:
        raise HTTPException(400, "Messages and a positive max_tokens are required")
    return payload


def inspect_input(payload, detector, scrubber):
    """Inspect text before provider egress, including tool-return content."""
    def walk(value, depth=0):
        if depth > 32:
            raise HTTPException(400, "Provider input exceeds nesting limit")
        if isinstance(value, str):
            if len(value) > 65536:
                raise HTTPException(400, "Provider input exceeds inspection limit")
            scan = detector.scan(value)
            if scan.is_suspicious and scan.confidence >= 0.9:
                raise HTTPException(400, "Provider input failed injection inspection")
            return value
        if isinstance(value, list):
            return [walk(item, depth + 1) for item in value]
        if isinstance(value, dict):
            result = {key: walk(item, depth + 1) for key, item in value.items()}
            if value.get("type") in ("function_call_output", "tool_result"):
                field = "output" if value["type"] == "function_call_output" else "content"
                raw = value.get(field, "")
                text = raw if isinstance(raw, str) else json.dumps(raw)
                if len(text) > 65536:
                    raise HTTPException(400, "Tool result exceeds inspection limit")
                result[field] = scrubber.scrub("provider_tool_result", text).sanitized_content
            return result
        return value
    return walk(payload)


async def proxy_provider(provider, body, authorize, detector, scrubber):
    profile = PROFILES[provider]
    payload = inspect_input(prepare(provider, body), detector, scrubber)
    key = os.getenv(profile["key"])
    if not key:
        raise HTTPException(503, "Provider credentials are not configured")
    url = os.getenv(profile["url_env"], profile["url"])
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise HTTPException(503, "Invalid provider endpoint configuration")
    headers = ({"x-api-key": key, "anthropic-version": "2023-06-01"} if provider == "anthropic"
               else {"Authorization": f"Bearer {key}"})
    try:
        async with (httpx.AsyncClient(timeout=30, follow_redirects=False, trust_env=False) as client,
                    client.stream("POST", url, json=payload, headers=headers) as response):
            if response.status_code != 200:
                raise ValueError("Provider failed")
            raw = bytearray()
            async for chunk in response.aiter_bytes():
                raw.extend(chunk)
                if len(raw) > 4 * 1024 * 1024:
                    raise ValueError("Provider response exceeds limit")
        result = json.loads(raw)
        if not isinstance(result, dict) or not isinstance(result.get(profile["items"]), list):
            raise ValueError("Invalid provider response")
        allowed = []
        blocked = []
        seen = set()
        for item in result[profile["items"]]:
            if not isinstance(item, dict):
                raise ValueError("Invalid response item")
            kind = item.get("type")
            if kind == profile["call_type"]:
                if ((provider == "responses" and result.get("status") != "completed")
                        or (provider == "anthropic" and result.get("stop_reason") != "tool_use")):
                    raise ValueError("Provider tool call is incomplete")
                args = item.get(profile["args"])
                if provider == "responses":
                    args = json.loads(args)
                if not isinstance(args, dict):
                    raise ValueError("Invalid tool arguments")
                call_id, name = item.get(profile["id"]), item.get("name")
                if not isinstance(call_id, str) or not call_id or call_id in seen or not isinstance(name, str) or not name:
                    raise ValueError("Invalid tool identity")
                seen.add(call_id)
                call = NormalizedToolCall(call_id=call_id, tool_name=name, arguments=args, source=profile["source"])
                decision = await authorize(call)
                if decision["allowed"]:
                    hardened = {**args, **(decision.get("modified_args") or {})}
                    allowed.append({**item, profile["args"]: json.dumps(hardened) if provider == "responses" else hardened})
                else:
                    blocked.append({"tool_call_id": call_id, "policy_name": decision["policy_name"]})
            elif kind in ({"message", "reasoning"} if provider == "responses" else {"text", "thinking", "redacted_thinking"}):
                allowed.append(item)
            else:
                raise ValueError("Unsupported provider action or response type")
        result[profile["items"]] = allowed
        result["atlas_trace"] = {"blocked_tool_calls": blocked}
        if provider == "anthropic" and blocked and not any(item.get("type") == "tool_use" for item in allowed):
            result["stop_reason"] = "end_turn"
            if not allowed:
                result["content"] = [{"type": "text", "text": "Atlas blocked the proposed tool action."}]
        return result
    except (httpx.HTTPError, ValueError, TypeError, RecursionError) as exc:
        raise HTTPException(502, "Provider response could not be safely processed") from exc
