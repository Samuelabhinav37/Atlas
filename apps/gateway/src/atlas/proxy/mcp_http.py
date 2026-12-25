"""Bounded JSON MCP gateway for an operator-configured stateless upstream.

This deliberately rejects stateful sessions, SSE and server-initiated requests;
those need a correlated bidirectional transport before they can be safely relayed.
"""

import json
import os
from urllib.parse import urlsplit

import httpx
from atlas.models import AgentIdentity, SessionState, UserIdentity
from atlas.proxy.mcp import MCPProxyInterceptor
from fastapi import HTTPException
from fastapi.responses import Response

SUPPORTED_VERSIONS = {"2025-03-26", "2025-06-18", "2025-11-25"}
METHOD_SCOPES = {
    "initialize": "mcp:connect",
    "notifications/initialized": "mcp:connect",
    "ping": "mcp:connect",
    "tools/list": "mcp:connect",
    "tools/call": "mcp:connect",
    "resources/list": "mcp:resources:read",
    "resources/templates/list": "mcp:resources:read",
    "resources/read": "mcp:resources:read",
    "prompts/list": "mcp:prompts:read",
    "prompts/get": "mcp:prompts:read",
    "completion/complete": "mcp:completion",
}
MAX_RESPONSE_BYTES = 1024 * 1024


async def forward_mcp(message, request, user: UserIdentity, interceptor: MCPProxyInterceptor):
    origin = request.headers.get("origin")
    allowed_origins = {s.strip() for s in os.getenv("ATLAS_MCP_ALLOWED_ORIGINS", "").split(",") if s.strip()}
    if origin is not None and origin not in allowed_origins:
        raise HTTPException(403, "MCP Origin is not allowed")
    if request.headers.get("mcp-session-id"):
        raise HTTPException(400, "Stateful MCP sessions are not supported")
    version = request.headers.get("mcp-protocol-version", "2025-03-26")
    if version not in SUPPORTED_VERSIONS:
        raise HTTPException(400, "Unsupported MCP protocol version")
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        raise HTTPException(400, "Expected one JSON-RPC 2.0 object; batches are unsupported")
    method = message.get("method")
    if not isinstance(method, str) or method not in METHOD_SCOPES:
        raise HTTPException(400, "Unsupported MCP method")
    message_id = message.get("id")
    notification = method == "notifications/initialized"
    if notification and "id" in message:
        raise HTTPException(400, "Initialized notification cannot contain an id")
    if not notification and (isinstance(message_id, bool) or not isinstance(message_id, (str, int))):
        raise HTTPException(400, "MCP request requires a string or integer id")
    params = message.get("params", {})
    if not isinstance(params, dict):
        raise HTTPException(400, "MCP params must be an object")
    scope = METHOD_SCOPES[method]
    if scope not in user.scopes and "admin:all" not in user.scopes:
        raise HTTPException(403, f"Caller lacks required scope: {scope}")
    if method == "initialize" and params.get("protocolVersion") not in SUPPORTED_VERSIONS:
        raise HTTPException(400, "Unsupported initialization protocol version")
    if method == "initialize":
        # This JSON profile does not relay any server-initiated requests.
        message["params"] = {**params, "capabilities": {}}
    if method == "tools/call":
        if not isinstance(params.get("name"), str) or not params["name"].strip():
            raise HTTPException(400, "Tool name is required")
        if not isinstance(params.get("arguments", {}), dict):
            raise HTTPException(400, "Tool arguments must be an object")
    upstream = os.getenv("ATLAS_MCP_UPSTREAM_URL", "")
    parsed = urlsplit(upstream)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise HTTPException(503, "A valid operator-configured MCP upstream is required")
    # Never accept a caller-selected upstream, role, or upstream credential.
    agent = AgentIdentity(agent_id="atlas_mcp", role="analyst")
    session = SessionState(session_id=json.dumps([user.tenant_id, user.user_id, "mcp"]))
    proceed, blocked = interceptor.process_request(message, user=user, agent=agent, session=session)
    if not proceed:
        return blocked
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    upstream_token = os.getenv("ATLAS_MCP_UPSTREAM_TOKEN")
    if upstream_token:
        headers["Authorization"] = f"Bearer {upstream_token}"
    try:
        async with (
            httpx.AsyncClient(timeout=30, follow_redirects=False, trust_env=False) as client,
            client.stream("POST", upstream, json=message, headers=headers) as response,
        ):
            if notification:
                if response.status_code not in {200, 202, 204}:
                    raise HTTPException(502, "MCP notification was not accepted")
                return Response(status_code=202)
            if response.status_code != 200:
                raise HTTPException(502, "MCP upstream returned an unsuccessful response")
            if response.headers.get("mcp-session-id"):
                raise HTTPException(502, "MCP upstream requires unsupported stateful sessions")
            if response.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                raise HTTPException(502, "MCP upstream must return JSON; SSE is not supported")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise HTTPException(502, "MCP response exceeds inspection limit")
        result = json.loads(body)
        if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
                or type(result.get("id")) is not type(message_id) or result.get("id") != message_id
                or "method" in result or (("result" in result) == ("error" in result))):
            raise ValueError("Uncorrelated MCP response")
        if method == "initialize" and isinstance(result.get("result"), dict):
            initialization = result["result"]
            if initialization.get("protocolVersion") not in SUPPORTED_VERSIONS:
                raise ValueError("Upstream negotiated an unsupported protocol")
            capabilities = initialization.get("capabilities", {})
            if not isinstance(capabilities, dict):
                raise ValueError("Invalid upstream capabilities")
            initialization["capabilities"] = {
                name: {} for name in ("tools", "resources", "prompts", "completions") if name in capabilities}
        return interceptor.process_response(params.get("name", method), result)
    except (httpx.HTTPError, ValueError, RecursionError) as exc:
        raise HTTPException(502, "MCP upstream response could not be safely processed") from exc
