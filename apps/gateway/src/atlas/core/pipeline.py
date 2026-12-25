"""
`PolicyPipeline` -- the mandatory, backend-independent evaluation path.

Final shape (reached incrementally across milestone 1):

    pre-stages   -> de-obfuscation, shell/SQL AST inspection + autonomous SQL
                    rewrite, filesystem containment, SSRF/egress guard, honeypot
                    and canary traps. These transform arguments or hard-block;
                    they run for every backend.
    backend      -> the RBAC/ABAC decision (PythonRulesBackend | OpaBackend | ...)
    post-stages  -> merge pre-stage arg rewrites onto the decision, attach
                    taxonomy, emit the telemetry span (milestone 4).

Milestone 1 / PR1: this is a straight pass-through to the backend. No stage
logic has been moved out of `PolicyEvaluator._evaluate_impl` yet, so behaviour
is byte-for-byte identical -- the seam simply exists and is load-bearing.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from atlas.core.identity import Identity
from atlas.core.interfaces.policy_backend import PolicyBackend
from atlas.core.ir import NormalizedToolCall
from atlas.models import DecisionOutcome, PolicyDecision, SessionState

# A stage may either short-circuit (return a PolicyDecision) or pass
# (return None). Signature kept permissive until PR2 defines the real contract.
Stage = Callable[[NormalizedToolCall, Identity, SessionState], PolicyDecision | None]


class PolicyPipeline:
    def __init__(
        self,
        backend: PolicyBackend,
        *,
        pre_stages: Sequence[Stage] | None = None,
        post_stages: Sequence[Stage] | None = None,
    ) -> None:
        self._backend = backend
        self._pre_stages: list[Stage] = list(pre_stages or [])
        self._post_stages: list[Stage] = list(post_stages or [])

    def evaluate(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision:
        if call.arguments_partial:
            return PolicyDecision(outcome=DecisionOutcome.DENY, allowed=False,
                policy_name="atlas.arguments.incomplete", reasons=["Partial tool arguments cannot be authorized"])
        for stage in self._pre_stages:
            decision = stage(call, identity, session)
            if decision is not None:
                return decision

        decision = self._backend.evaluate(call, identity, session)

        for stage in self._post_stages:
            override = stage(call, identity, session)
            if override is not None:
                return override
        return decision
