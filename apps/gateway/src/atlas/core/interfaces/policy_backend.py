"""
`PolicyBackend` -- the swappable authorization-decision engine.

The pipeline (`atlas.core.pipeline.PolicyPipeline`) always runs the argument
AST inspectors and the SQL rewriter itself, before and after the backend,
because those *transform or hard-block on the arguments* and no external PDP
(OPA, Cedar, a remote AuthZEN PDP) can express them. The backend owns the
RBAC/ABAC decision only: scopes, roles, delegation, step-up requirement,
budgets, goal drift.

`PythonRulesBackend` (default) keeps today's hardcoded Python rules.
`OpaBackend` / `CedarBackend` / `AuthZenRemoteBackend` arrive in milestone 5.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.models import PolicyDecision, SessionState


@runtime_checkable
class PolicyBackend(Protocol):
    def evaluate(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision: ...
