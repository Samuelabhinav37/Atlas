"""
`PythonRulesBackend` -- the default policy backend: today's hardcoded Python
rules, exactly as `PolicyEvaluator` has always run them.

In milestone 1 / PR1 it simply delegates to `PolicyEvaluator._evaluate_impl`
(the pre-refactor method body, renamed and otherwise untouched), so the
decision is provably identical. Later PRs move the RBAC/scope/role/budget/
goal-drift rules *into* this class and lift the argument AST inspectors +
rewriter out into `PolicyPipeline` pre/post stages.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.models import PolicyDecision, SessionState

if TYPE_CHECKING:
    from atlas.engine.evaluator import PolicyEvaluator


class PythonRulesBackend:
    """Wraps a `PolicyEvaluator` and exposes its decision behind `PolicyBackend`."""

    def __init__(self, evaluator: PolicyEvaluator) -> None:
        self._evaluator = evaluator

    def evaluate(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision:
        tool, args = call.to_legacy()
        return self._evaluator._evaluate_impl(
            identity.user,
            identity.agent,
            tool,
            args,
            session,
            identity.step_up_verified,
        )
