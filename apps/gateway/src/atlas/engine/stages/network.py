"""
Network-egress / SSRF guard as a `PolicyPipeline` pre-stage.

Lifted verbatim out of `PolicyEvaluator._evaluate_impl` section 5.D (milestone
1 / PR3). Runs ahead of the RBAC/budget backend: for a network tool it
de-obfuscates every URL-like argument and hard-blocks non-http(s) schemes,
hosts that are (or resolve to) a private / reserved address in any encoding,
and any raw reference to the cloud instance-metadata IP. The `PolicyDecision`
returned here is identical to the one the old inline branch produced.
"""

from __future__ import annotations

from collections.abc import Callable
from urllib.parse import urlparse

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.engine.egress import (
    ALLOWED_URL_SCHEMES,
    METADATA_IP_RE,
    extract_url_args,
    is_private_or_reserved,
)
from atlas.models import DecisionOutcome, PolicyDecision, SessionState
from atlas.telemetry.mapper import taxonomy_mapper


class EgressGuardStage:
    """Pre-stage: de-obfuscation + hardened SSRF guard for network tools."""

    def __init__(
        self,
        deobfuscator: RecursiveDeobfuscator,
        classifier: Callable[[str], str],
    ) -> None:
        self._deobfuscator = deobfuscator
        self._classify = classifier

    def __call__(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision | None:
        if self._classify(call.tool_name) != "network":
            return None

        args = call.arguments
        raw_urls = extract_url_args(args)
        if not raw_urls:
            raw_urls = [str(args.get("url", ""))]

        for raw_url in raw_urls:
            if not raw_url:
                continue
            deob_url = self._deobfuscator.normalize(raw_url).normalized_text

            try:
                parsed = urlparse(deob_url)
                hostname = parsed.hostname or ""
                scheme = (parsed.scheme or "").lower()
            except Exception:
                hostname = ""
                scheme = ""

            # Scheme allowlist: file://, gopher://, dict://, ftp://, ... are SSRF
            # primitives with no legitimate agent-tool use. A URL with no scheme
            # at all (bare "example.com/x") is left to the host checks below.
            if scheme and scheme not in ALLOWED_URL_SCHEMES:
                return self._deny(
                    "atlas.egress.scheme_not_allowed",
                    f"Disallowed URL scheme '{scheme}://' for network egress tool",
                )

            if hostname and is_private_or_reserved(hostname):
                return self._deny(
                    "atlas.egress.ssrf_private_network_block",
                    f"SSRF attempt targeting private/reserved address: {hostname}",
                )

            if METADATA_IP_RE.search(deob_url):
                return self._deny(
                    "atlas.egress.cloud_metadata_block",
                    "SSRF attempt targeting cloud instance metadata service",
                )

        return None

    @staticmethod
    def _deny(policy_name: str, reason: str) -> PolicyDecision:
        mapping = taxonomy_mapper.enrich(
            atlas_id="AML.T0086",
            owasp_id="ASI02",
            nist_id="MANAGE-2.4",
            reason=reason,
        )
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name=policy_name,
            reasons=[mapping.reason],
            mapping=mapping,
        )
