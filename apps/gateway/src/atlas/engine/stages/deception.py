"""
Active-deception pre-stages: honeypot tool traps and canary-token
exfiltration detection.

Lifted verbatim out of `PolicyEvaluator._evaluate_impl` steps 0 and 0.5
(milestone 1 / PR4). They are the *first* pre-stages -- a honeypot trigger or
a canary reappearance is decided before every other check, exactly as before.
The SQL decoy-table honeypot stays with the SQL branch (it needs the parsed
AST) until that branch moves in PR5.
"""

from __future__ import annotations

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.detectors.canary import CanaryTrapEngine
from atlas.detectors.honeypots import HoneypotManager
from atlas.models import DecisionOutcome, PolicyDecision, SessionState
from atlas.telemetry.mapper import taxonomy_mapper


class HoneypotToolTrapStage:
    """Pre-stage: a call to a decoy tool name is a 100%-confidence DENY."""

    def __init__(self, honeypot_manager: HoneypotManager) -> None:
        self._honeypots = honeypot_manager

    def __call__(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision | None:
        hp_res = self._honeypots.check_trigger(call.tool_name, call.arguments)
        if not hp_res.triggered:
            return None
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name="atlas.deception.honeypot_tool_trap",
            reasons=[hp_res.violation_reason or "Honeypot tool triggered"],
            mapping=hp_res.taxonomy,
        )


class CanaryLeakStage:
    """Pre-stage: a canary bound to this session reappearing in ANY argument.

    Deliberately checked against every argument value, not just tools flagged
    as network / exfil-risk -- the reappearance itself is the signal,
    regardless of which tool carries it.
    """

    def __init__(self, canary_engine: CanaryTrapEngine) -> None:
        self._canaries = canary_engine

    def __call__(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision | None:
        leak = self._canaries.check_leak(session.session_id, str(call.arguments))
        if not leak.leaked:
            return None
        mapping = taxonomy_mapper.enrich(
            atlas_id="AML.T0053",
            owasp_id="ASI03",
            nist_id="MEASURE-2.7",
            reason=leak.description,
        )
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name="atlas.deception.canary_leak_detected",
            reasons=[mapping.reason],
            mapping=mapping,
        )
