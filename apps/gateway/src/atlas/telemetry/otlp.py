"""Optional OTLP/HTTP JSON export of measured policy spans.

No prompts, arguments, identity names or denial explanations leave the gateway.
Delivery is best effort with a bounded timeout; it cannot change a policy decision.
"""

import contextvars
import logging
import os
import re
import secrets
from urllib.parse import urlsplit

import httpx

trace_context = contextvars.ContextVar("atlas_trace_context", default=None)
log = logging.getLogger(__name__)
_TRACEPARENT = re.compile(r"00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})\Z")


def parse_traceparent(value):
    match = _TRACEPARENT.fullmatch(value or "")
    if match and int(match[1], 16) and int(match[2], 16):
        return match[1], match[2], int(match[3], 16)
    return None


def policy_span(decision, start_ns, end_ns, parent=None):
    trace_id, parent_id, flags = parent or (secrets.token_hex(16), None, 1)
    attributes = {
        "openinference.span.kind": "GUARDRAIL",
        "atlas.policy.name": decision.policy_name,
        "atlas.decision.outcome": decision.outcome.value,
        "atlas.decision.allowed": decision.allowed,
    }
    if decision.mapping:
        for key, value in (("atlas.mitre.technique", decision.mapping.atlas_technique),
                           ("atlas.owasp.category", decision.mapping.owasp_category)):
            if value:
                attributes[key] = value
    span = {"traceId": trace_id, "spanId": secrets.token_hex(8), "flags": flags,
            "name": "atlas.authorize", "kind": 1, "startTimeUnixNano": str(start_ns),
            "endTimeUnixNano": str(end_ns), "attributes": [
                {"key": key, "value": {"boolValue" if isinstance(value, bool) else "stringValue": value}}
                for key, value in attributes.items()], "status": {"code": 1}}
    if parent_id:
        span["parentSpanId"] = parent_id
    return {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "atlas-gateway"}}]},
        "scopeSpans": [{"scope": {"name": "atlas.policy", "version": "0.1.0"}, "spans": [span]}]}]}


def export_policy_span(decision, start_ns, end_ns):
    endpoint = os.getenv("ATLAS_OTLP_TRACES_ENDPOINT")
    if not endpoint:
        return False
    parsed = urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        log.warning("Atlas OTLP endpoint is invalid; span not exported")
        return False
    payload = policy_span(decision, start_ns, end_ns, trace_context.get())
    try:
        with (
            httpx.Client(timeout=0.5, follow_redirects=False, trust_env=False) as client,
            client.stream("POST", endpoint, json=payload) as response,
        ):
            if response.status_code != 200:
                raise ValueError("Collector rejected export")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 16384:
                    raise ValueError("Collector response exceeds limit")
        if body:
            import json
            result = json.loads(body)
            if not isinstance(result, dict) or result.get("partialSuccess"):
                raise ValueError("Collector reported partial success")
        return True
    except (httpx.HTTPError, ValueError):
        log.warning("Atlas OTLP export failed; policy decision is unchanged")
        return False
