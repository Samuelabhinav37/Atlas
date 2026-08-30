"""
Shell-command AST inspection as a `PolicyPipeline` pre-stage.

Lifted verbatim out of `PolicyEvaluator._evaluate_impl` section 5.A (milestone
1 / PR2). It now runs *ahead* of the RBAC/budget backend rather than after it:
a shell tool call whose command bashlex flags as unsafe (destructive ``rm``,
``nc -e``, pipe-to-shell, ...) is a hard DENY regardless of scope or budget.
The `PolicyDecision` returned here is identical to the one the old inline
branch produced.
"""

from __future__ import annotations

from collections.abc import Callable

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.engine.shell_inspector import ShellASTInspector
from atlas.models import DecisionOutcome, PolicyDecision, SessionState
from atlas.telemetry.mapper import taxonomy_mapper


class ShellASTStage:
    """Pre-stage: bashlex AST inspection of a shell tool's command argument.

    `classifier` is injected (rather than imported) so the tool -> inspector
    class mapping stays owned by `atlas.engine.evaluator` and its env-reload
    tests keep working without this module participating in an import cycle.
    """

    def __init__(
        self,
        inspector: ShellASTInspector,
        classifier: Callable[[str], str],
    ) -> None:
        self._inspector = inspector
        self._classify = classifier

    def __call__(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision | None:
        if self._classify(call.tool_name) != "shell":
            return None

        raw_cmd = str(call.arguments.get("command", call.arguments.get("cmd", "")))
        shell_res = self._inspector.inspect(raw_cmd)
        if shell_res.is_safe:
            return None

        mapping = taxonomy_mapper.enrich(
            atlas_id="AML.T0086",
            owasp_id="ASI05",
            nist_id="MANAGE-2.4",
            reason=f"Shell AST security violation: {shell_res.violation_reason}",
        )
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name="atlas.shell.ast_execution_guard",
            reasons=[mapping.reason],
            mapping=mapping,
        )
