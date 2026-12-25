"""
Policy Decision Point (PDP) evaluating tool-call arguments via native Python rules, AST argument
inspectors, and autonomous rewriters. See policies/*.rego for a parallel Rego/OPA reference
implementation of the same rules — it is not loaded or queried by this module.
Includes Active Deception & Honeypot Trap validation.
"""

import os
import time
from typing import Any

from atlas.backends import get_backend
from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.core.pipeline import PolicyPipeline
from atlas.detectors.canary import CanaryTrapEngine
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.detectors.honeypots import HoneypotManager
from atlas.detectors.semantic_invariant import SemanticInvariantChecker
from atlas.engine.containment import PathSandbox
from atlas.engine.shell_inspector import ShellASTInspector
from atlas.engine.sql_rewriter import SQLSecurityRewriter
from atlas.engine.stages.deception import CanaryLeakStage, HoneypotToolTrapStage
from atlas.engine.stages.filesystem import FilesystemContainmentStage
from atlas.engine.stages.network import EgressGuardStage
from atlas.engine.stages.shell import ShellASTStage
from atlas.engine.tool_classes import classify_tool
from atlas.models import AgentIdentity, DecisionOutcome, PolicyDecision, SessionState, UserIdentity
from atlas.state import StateUnavailable, get_store
from atlas.telemetry.otlp import export_policy_span

# Re-exported for backward compatibility -- callers historically did
# `from atlas.engine.evaluator import classify_tool`.
__all__ = ["PolicyEvaluator", "classify_tool"]

# Tool -> inspector-class mapping and the unknown-tool policy moved to
# atlas.engine.tool_classes (milestone 1 / PR5); classify_tool is re-exported
# above. Filesystem-path containment moved to atlas.engine.containment and the
# network / SSRF primitives to atlas.engine.egress (PR3). The RBAC / budget /
# goal-drift / SQL-AST rule body moved to atlas.backends.python_rules (PR5).


class PolicyEvaluator:
    """Evaluates agent tool requests against authorization policies, AST inspectors, and auto-rewriters."""

    def __init__(self, workspace_root: str | None = None, policy_backend: str | None = None, state_store=None):
        # No sensible cross-machine default exists for a sandbox root, so fall back
        # to an explicit env var and then the current working directory rather than
        # hardcoding any one deployment's path.
        self.workspace_root = workspace_root or os.environ.get("ATLAS_WORKSPACE_ROOT") or os.getcwd()
        self.deobfuscator = RecursiveDeobfuscator()
        self.shell_inspector = ShellASTInspector()
        self.sql_rewriter = SQLSecurityRewriter(default_limit=100)
        self.honeypot_manager = HoneypotManager()
        self.state_store = state_store if state_store is not None else get_store()
        self.canary_engine = CanaryTrapEngine(store=self.state_store)
        self.semantic_checker = SemanticInvariantChecker(store=self.state_store)

        # Milestone 1: the real evaluation path runs through PolicyPipeline
        # -> pre-stages -> PolicyBackend. The deception traps and the shell /
        # filesystem / network argument inspectors run as pre-stages, in the
        # order the old monolithic evaluate_tool_call ran them. The RBAC /
        # budget / goal-drift / SQL AST+rewrite / unknown-tool rules are the
        # PolicyBackend, selected by $ATLAS_POLICY_BACKEND (default "python");
        # swapping it changes only that layer, the pre-stage inspection still runs.
        self._backend = get_backend(
            policy_backend,
            semantic_checker=self.semantic_checker,
            deobfuscator=self.deobfuscator,
            sql_rewriter=self.sql_rewriter,
            honeypot_manager=self.honeypot_manager,
            store=self.state_store,
        )
        self._pipeline = PolicyPipeline(
            self._backend,
            pre_stages=[
                HoneypotToolTrapStage(self.honeypot_manager),
                CanaryLeakStage(self.canary_engine),
                ShellASTStage(self.shell_inspector, classify_tool),
                FilesystemContainmentStage(
                    PathSandbox(self.workspace_root), self.deobfuscator, classify_tool
                ),
                EgressGuardStage(self.deobfuscator, classify_tool),
            ],
        )

    def issue_canary(self, session_id: str, label: str = "secret") -> str:
        """Mint a canary token bound to a session; embed it wherever sensitive
        context is loaded (e.g. a retrieved secret, a confidential document)
        so evaluate_tool_call can detect it reappearing in an outbound call."""
        return self.canary_engine.generate_canary(session_id, label=label)

    def set_session_goal(self, session_id: str, goal: str) -> None:
        """Record a session's original objective so evaluate_tool_call can
        detect a later tool call critically diverging from it (goal-hijack /
        AML.T0057). See the "Goal Drift Check" in evaluate_tool_call."""
        self.semantic_checker.set_session_goal(session_id, goal)

    def evaluate_tool_call(
        self,
        user: UserIdentity,
        agent: AgentIdentity,
        tool: str,
        args: dict[str, Any],
        session: SessionState,
        step_up_verified: bool = False,
    ) -> PolicyDecision:
        """Evaluate a single tool call. Frozen public entry point for all of 0.x.

        Thin facade: normalize the legacy ``(tool, args)`` pair into the IR, build
        the caller `Identity`, and run it through `PolicyPipeline` (deception +
        argument-inspector pre-stages, then the `PolicyBackend` RBAC decision).

        `step_up_verified` must only ever be set True by a caller that has itself
        verified a matching, still-APPROVED StepUpChallenge (see proxy/server.py) --
        it must never be derived from anything the client can set directly.
        """
        call = NormalizedToolCall.from_legacy(tool, args)
        identity = Identity(user=user, agent=agent, step_up_verified=step_up_verified)
        start_ns = time.time_ns()
        try:
            decision = self._pipeline.evaluate(call, identity, session)
        except StateUnavailable:
            decision = PolicyDecision(outcome=DecisionOutcome.DENY, allowed=False,
                policy_name="atlas.state.unavailable", reasons=["Security state could not be verified"])
        export_policy_span(decision, start_ns, time.time_ns())
        return decision
