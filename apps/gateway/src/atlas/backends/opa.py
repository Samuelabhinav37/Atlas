"""OPA adds deployment authorization after mandatory native security controls."""

import json
import os
from urllib.parse import urlsplit

import httpx

from atlas.models import DecisionOutcome, PolicyDecision


class OpaBackend:
    def __init__(self, baseline):
        self.baseline = baseline
        self.url = os.getenv("ATLAS_OPA_DECISION_URL", "http://127.0.0.1:8181/v1/data/atlas/runtime/decision")
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Invalid ATLAS_OPA_DECISION_URL")

    def evaluate(self, call, identity, session):
        baseline = self.baseline.evaluate(call, identity, session)
        if not baseline.allowed:
            return baseline
        payload = {"input": {"user": identity.user.model_dump(mode="json"),
            "agent": identity.agent.model_dump(mode="json"), "tool": call.tool_name,
            "arguments": {**call.arguments, **(baseline.modified_args or {})},
            "step_up_verified": identity.step_up_verified}}
        try:
            with (httpx.Client(timeout=2, follow_redirects=False, trust_env=False) as client,
                  client.stream("POST", self.url, json=payload) as response):
                if response.status_code != 200:
                    raise ValueError("OPA failed")
                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > 65536:
                        raise ValueError("OPA response exceeds limit")
            document = json.loads(body)
            result = document.get("result") if isinstance(document, dict) else None
            if (not isinstance(result, dict) or type(result.get("allow")) is not bool
                    or result.get("version") != "atlas-runtime-v1"):
                raise ValueError("Invalid OPA decision contract")
            if result["allow"]:
                return baseline.model_copy(update={"policy_name": "atlas.opa.allow"})
            return PolicyDecision(outcome=DecisionOutcome.DENY, allowed=False,
                policy_name="atlas.opa.deny", reasons=["Deployment policy denied the action"])
        except (httpx.HTTPError, ValueError, RecursionError):
            return PolicyDecision(outcome=DecisionOutcome.DENY, allowed=False,
                policy_name="atlas.opa.unavailable", reasons=["Deployment policy could not be verified"])
