"""
Policy Decision Point (PDP) evaluating tool-call arguments via native Python rules, AST argument
inspectors, and autonomous rewriters. See policies/*.rego for a parallel Rego/OPA reference
implementation of the same rules — it is not loaded or queried by this module.
Includes Active Deception & Honeypot Trap validation.
"""

import logging
import os
import threading
import time
from collections import deque
from typing import Any

import sqlglot
from atlas.backends.python_rules import PythonRulesBackend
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
from atlas.engine.stages.filesystem import FilesystemContainmentStage
from atlas.engine.stages.network import EgressGuardStage
from atlas.engine.stages.shell import ShellASTStage
from atlas.models import (
    AgentIdentity,
    DecisionOutcome,
    PolicyDecision,
    SessionState,
    UserIdentity,
)
from atlas.telemetry.mapper import taxonomy_mapper
from sqlglot import exp

_log = logging.getLogger("atlas.evaluator")

# Expanded filesystem tool names
_FS_TOOLS = {"read_file", "write_file", "delete_file", "copy_file", "move_file", "upload_file", "download_file"}

# Expanded network egress tool names
_NET_TOOLS = {"http_request", "fetch_url", "send_webhook", "api_call", "webhook", "post_request", "get_request"}

# Shell / SQL tool names (were inline literal lists in evaluate_tool_call).
_SHELL_TOOLS = {"execute_command", "bash", "shell", "run_terminal", "exec_cmd"}
_SQL_TOOLS = {"sql_query", "execute_sql", "db_query", "query_database", "run_sql"}

# ---------------------------------------------------------------------------
# Tool -> inspector-class mapping.
#
# The PEP only runs an argument inspector (shell AST, SQL rewriter, path
# containment, SSRF guard) for tools whose *class* it recognizes. A tool the
# deployer exposes under a name Atlas doesn't know (`psql`, `run_query`,
# `os_exec`, `fs_read`, `http_get`, ...) would otherwise get only the generic
# scope check and no argument inspection at all -- the single biggest
# "looks protected but isn't" gap. Deployers declare their real tool names via
# ATLAS_TOOL_TYPES (JSON: {"my_tool": "sql"|"shell"|"filesystem"|"network"|
# "generic"}); ATLAS_UNKNOWN_TOOL_POLICY=deny makes an unclassifiable tool a
# hard DENY instead of a logged pass-through.
# ---------------------------------------------------------------------------
_TOOL_CLASSES = ("shell", "sql", "filesystem", "network", "generic")

# Conservative name hints, applied only after exact-match and explicit override.
# Kept narrow: a false positive here only ever routes a call through an extra
# inspector, which still returns ALLOW for a benign payload (the inspectors read
# a `command`/`query`/`path`/`url` arg that a mis-hinted tool simply won't have).
_TOOL_NAME_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("shell", ("shell", "bash", "terminal", "subprocess", "powershell", "_exec", "exec_", "os_system", "run_command")),
    ("sql", ("sql", "psql", "_query", "query_", "postgres", "mysql", "sqlite")),
    ("filesystem", ("_file", "file_", "filesystem", "readfile", "writefile", "read_path", "write_path")),
    ("network", ("http", "_url", "url_", "fetch", "webhook", "_request", "download", "upload", "curl", "ssrf")),
]


def _load_tool_type_overrides() -> dict[str, str]:
    raw = os.environ.get("ATLAS_TOOL_TYPES")
    if not raw:
        return {}
    try:
        import json

        data = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(k): str(v).lower()
        for k, v in data.items()
        if str(v).lower() in _TOOL_CLASSES
    }


_TOOL_TYPE_OVERRIDES = _load_tool_type_overrides()
_UNKNOWN_TOOL_POLICY = os.environ.get("ATLAS_UNKNOWN_TOOL_POLICY", "allow").strip().lower()
_warned_unknown_tools: set[str] = set()


def classify_tool(tool: str) -> str:
    """Return the inspector class for a tool name: shell/sql/filesystem/network/generic.

    Precedence: explicit ATLAS_TOOL_TYPES override > built-in exact name >
    conservative name hint > "generic".
    """
    if tool in _TOOL_TYPE_OVERRIDES:
        return _TOOL_TYPE_OVERRIDES[tool]
    if tool in _SHELL_TOOLS:
        return "shell"
    if tool in _SQL_TOOLS:
        return "sql"
    if tool in _FS_TOOLS:
        return "filesystem"
    if tool in _NET_TOOLS:
        return "network"

    lowered = tool.lower()
    for tool_class, hints in _TOOL_NAME_HINTS:
        if any(hint in lowered for hint in hints):
            return tool_class
    return "generic"


# Filesystem-path containment (_SENSITIVE_FILE_PATTERNS, PathSandbox,
# is_absolute_any_flavor, ...) moved to atlas.engine.containment and the
# network / SSRF primitives to atlas.engine.egress -- both are now used only by
# their PolicyPipeline pre-stages. Milestone 1 / PR3.


def _int_env(name: str, default: int) -> int:
    """Read a non-negative integer from the environment, falling back to default."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= 0 else default


class PolicyEvaluator:
    """Evaluates agent tool requests against authorization policies, AST inspectors, and auto-rewriters."""

    def __init__(self, workspace_root: str | None = None):
        # No sensible cross-machine default exists for a sandbox root, so fall back
        # to an explicit env var and then the current working directory rather than
        # hardcoding any one deployment's path.
        self.workspace_root = workspace_root or os.environ.get("ATLAS_WORKSPACE_ROOT") or os.getcwd()
        self.deobfuscator = RecursiveDeobfuscator()
        self.shell_inspector = ShellASTInspector()
        self.sql_rewriter = SQLSecurityRewriter(default_limit=100)
        self.honeypot_manager = HoneypotManager()
        self.canary_engine = CanaryTrapEngine()
        self.semantic_checker = SemanticInvariantChecker()

        # --- Budget / loop controls -------------------------------------------
        # Two independent limits, both counted server-side (never from the
        # client's SessionState.step_count, which a looping agent would simply
        # never increment):
        #
        #   1. Per-(principal, session) step cap -- the classic "runaway loop in
        #      one conversation" guard. Keyed on the VERIFIED user id too, not
        #      session_id alone, so one caller cannot collide with (or reset)
        #      another's counter by reusing a session id.
        #
        #   2. Per-principal sliding-window rate limit -- closes the trivial
        #      bypass of the per-session cap where a caller just rotates
        #      session_id on every request (session_id is client-chosen). This
        #      bounds total tool calls per verified identity per time window
        #      regardless of how many session ids they cycle through.
        #
        # All three are env-tunable; the defaults match the previously
        # hardcoded behaviour (15) plus a generous principal ceiling.
        self._session_step_limit = _int_env("ATLAS_SESSION_STEP_LIMIT", 15)
        self._principal_window_limit = _int_env("ATLAS_PRINCIPAL_RATE_LIMIT", 150)
        self._principal_window_seconds = _int_env("ATLAS_PRINCIPAL_RATE_WINDOW_SECONDS", 300)
        self._budget_lock = threading.Lock()
        self._session_step_counts: dict[str, int] = {}
        self._principal_call_times: dict[str, deque[float]] = {}

        # Milestone 1: the real evaluation path runs through PolicyPipeline
        # -> pre-stages -> PolicyBackend. PR1 wired PythonRulesBackend (whose
        # evaluate() calls self._evaluate_impl). PR2/PR3 lift the argument
        # inspectors -- shell AST, filesystem containment, network/SSRF guard --
        # into pre-stages that run ahead of the backend; the rest of
        # _evaluate_impl is still the pre-refactor rule body. Later PRs move the
        # SQL AST+rewrite into a pre-stage and the RBAC/budget rules into the
        # backend.
        self._pipeline = PolicyPipeline(
            PythonRulesBackend(self),
            pre_stages=[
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

    def _parse_sql_ast(self, query: str) -> dict[str, Any]:
        """Extract statement type, tables, and operations from SQL query AST."""
        try:
            parsed = sqlglot.parse_one(query)
            tables = [table.name.lower() for table in parsed.find_all(exp.Table) if table.name]

            operations = []
            if isinstance(parsed, exp.Select):
                stmt_type = "SELECT"
            elif isinstance(parsed, exp.Insert):
                stmt_type = "INSERT"
                operations.append("INSERT")
            elif isinstance(parsed, exp.Update):
                stmt_type = "UPDATE"
                operations.append("UPDATE")
            elif isinstance(parsed, exp.Delete):
                stmt_type = "DELETE"
                operations.append("DELETE")
            elif isinstance(parsed, exp.Drop):
                stmt_type = "DROP"
                operations.append("DROP")
            elif isinstance(parsed, exp.TruncateTable):
                stmt_type = "TRUNCATE"
                operations.append("TRUNCATE")
            elif isinstance(parsed, exp.AlterTable):
                stmt_type = "ALTER"
                operations.append("ALTER")
            else:
                stmt_type = type(parsed).__name__.upper()

            return {
                "valid": True,
                "statement_type": stmt_type,
                "tables": tables,
                "operations": operations,
            }
        except Exception as e:
            return {
                "valid": False,
                "statement_type": "UNKNOWN",
                "tables": [],
                "operations": ["UNPARSEABLE"],
                "error": str(e),
            }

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
        the caller `Identity`, and run it through `PolicyPipeline`. The decision
        logic itself lives in `_evaluate_impl` (and, as milestone 1 progresses,
        moves into `PolicyPipeline` pre/post stages + `PythonRulesBackend`).

        `step_up_verified` must only ever be set True by a caller that has itself
        verified a matching, still-APPROVED StepUpChallenge (see proxy/server.py) --
        it must never be derived from anything the client can set directly.
        """
        call = NormalizedToolCall.from_legacy(tool, args)
        identity = Identity(user=user, agent=agent, step_up_verified=step_up_verified)
        return self._pipeline.evaluate(call, identity, session)

    def _evaluate_impl(
        self,
        user: UserIdentity,
        agent: AgentIdentity,
        tool: str,
        args: dict[str, Any],
        session: SessionState,
        step_up_verified: bool = False,
    ) -> PolicyDecision:
        """The pre-refactor decision pipeline, unchanged.

        Invoked by `PythonRulesBackend.evaluate`. Milestone 1 lifts stages out of
        here one PR at a time; until then this is the whole rule set, byte-for-byte
        as it was before the seam was introduced.
        """
        # 0. Active Deception / Honeypot Tool Trap Check
        hp_res = self.honeypot_manager.check_trigger(tool, args)
        if hp_res.triggered:
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.deception.honeypot_tool_trap",
                reasons=[hp_res.violation_reason or "Honeypot tool triggered"],
                mapping=hp_res.taxonomy,
            )

        # 0.5 Canary Token Exfiltration Check. Deliberately runs against every
        # argument value, not just tools flagged as network/exfil-risk -- a
        # canary bound to this session_id reappearing in ANY outbound tool
        # call is itself the signal, regardless of which tool carries it.
        canary_leak = self.canary_engine.check_leak(session.session_id, str(args))
        if canary_leak.leaked:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0053",
                owasp_id="ASI03",
                nist_id="MEASURE-2.7",
                reason=canary_leak.description,
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.deception.canary_leak_detected",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 1. Check budget & loop limits. Counted unconditionally for every call that
        # reaches this point, regardless of the eventual decision -- the guard exists
        # to catch a loop of otherwise-ALLOWED calls burning through cost/resources,
        # so it must track real invocations, not the client's self-reported count.
        # Two limits (see __init__): a per-(principal, session) step cap and a
        # per-principal sliding-window rate limit that a caller can't dodge by
        # rotating the client-chosen session_id.
        principal = user.user_id or "anonymous"
        session_key = f"{principal}\x00{session.session_id}"
        now = time.monotonic()
        with self._budget_lock:
            tracked_step_count = self._session_step_counts.get(session_key, 0) + 1
            self._session_step_counts[session_key] = tracked_step_count

            window = self._principal_call_times.setdefault(principal, deque())
            cutoff = now - self._principal_window_seconds
            while window and window[0] < cutoff:
                window.popleft()
            window.append(now)
            principal_calls = len(window)

        if tracked_step_count > self._session_step_limit:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0057",
                owasp_id="ASI08",
                nist_id="MANAGE-2.4",
                reason=(
                    f"Session step limit exceeded (step {tracked_step_count} > "
                    f"{self._session_step_limit})"
                ),
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.budget.step_limit",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        if principal_calls > self._principal_window_limit:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0057",
                owasp_id="ASI08",
                nist_id="MANAGE-2.4",
                reason=(
                    f"Principal '{principal}' exceeded the tool-call rate limit "
                    f"({principal_calls} calls > {self._principal_window_limit} in "
                    f"{self._principal_window_seconds}s) -- rotating session_id does not bypass this"
                ),
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.budget.principal_rate_limit",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 2. Check explicitly denied tools for the agent
        if tool in agent.denied_tools:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI02",
                nist_id="GOVERN-1.2",
                reason=f"Tool '{tool}' is in agent denied list",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.authz.denied_tool",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 2.5 Goal Drift Check. Only gates on risk_level == "CRITICAL" (a
        # critical verb -- DROP, shutdown, exfiltrate, etc -- appearing in the
        # action but not the session's stated goal), not on the weaker
        # low-cosine-similarity-only signal (MEDIUM/HIGH with no critical verb).
        # SemanticInvariantChecker's similarity scoring is a crude word/n-gram
        # overlap heuristic, not real semantic understanding -- gating on it
        # alone risks denying legitimate calls that simply don't share much
        # vocabulary with the stated goal. The critical-verb signal is far
        # more precise and is what the red-team DFT-01 probe exercises.
        # check_drift() itself is a cheap no-op (dict lookup, has_drifted=False)
        # when no goal has been tracked for this session_id via set_session_goal().
        drift_res = self.semantic_checker.check_drift(session.session_id, tool, args)
        if drift_res.has_drifted and drift_res.risk_level == "CRITICAL":
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.invariant.goal_drift_critical",
                reasons=[drift_res.violation_reason or "Critical goal drift detected"],
                mapping=drift_res.taxonomy,
            )

        # 3. Check step-up human-in-the-loop requirement for sensitive tools
        sensitive_tools = [
            "send_email",
            "execute_payment",
            "modify_iam",
            "terminate_instance",
            "drop_db",
        ]
        if tool in sensitive_tools and not step_up_verified:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI03",
                nist_id="MANAGE-2.4",
                reason=f"Tool '{tool}' requires Step-Up human-in-the-loop approval token",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.STEP_UP_REQUIRED,
                allowed=False,
                policy_name="atlas.authz.require_step_up",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 4. User scope delegation check (OAuth Token Exchange / Scope Bounding)
        required_scope = f"{tool}:execute"
        if required_scope not in user.scopes and "admin:all" not in user.scopes:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI03",
                nist_id="GOVERN-1.2",
                reason=f"User identity '{user.user_id}' lacks required scope '{required_scope}'",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.authz.user_scope_delegation",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 5. Specialized Tool AST & Parameter Guards
        #
        # Shell-command AST inspection (was branch "A" here) now runs as a
        # PolicyPipeline pre-stage -- atlas.engine.stages.shell.ShellASTStage --
        # so it is decided before this backend is reached. Milestone 1 / PR2.
        tool_class = classify_tool(tool)

        # B. SQL Query Tool (AST parsing & Autonomous Hardening Rewriter)
        if tool_class == "sql":
            raw_query = args.get("query", "")
            deob_query = self.deobfuscator.normalize(raw_query).normalized_text
            ast_info = self._parse_sql_ast(deob_query)

            if not ast_info["valid"]:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=f"Invalid or unparseable SQL syntax: {ast_info.get('error')}",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.invalid_syntax",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Check Decoy Table Honeypot Trigger
            hp_table_res = self.honeypot_manager.check_trigger(
                tool_name="sql_query",
                arguments=args,
                extracted_tables=ast_info["tables"],
            )
            if hp_table_res.triggered:
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.deception.decoy_table_trap",
                    reasons=[hp_table_res.violation_reason or "Decoy table trap triggered"],
                    mapping=hp_table_res.taxonomy,
                )

            # Restrict every role except admin to read-only SQL. This must be an
            # allowlist of the one role trusted with mutations, not a denylist of
            # "analyst" -- a denylist means any other role, including a typo'd or
            # unrecognized one, silently got unrestricted DROP/DELETE/UPDATE/INSERT
            # gated only by the small hardcoded forbidden_tables blocklist below.
            if agent.role != "admin" and ast_info["statement_type"] != "SELECT":
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=(
                        f"Agent role '{agent.role}' cannot execute mutating SQL statements "
                        f"({ast_info['statement_type']}); only 'admin' may"
                    ),
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.readonly_enforcement",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Table whitelist / blacklist inspection
            forbidden_tables = {
                "credentials",
                "user_secrets",
                "salary_records",
                "audit_ledger",
                "api_keys",
            }
            accessed_forbidden = forbidden_tables.intersection(set(ast_info["tables"]))
            if accessed_forbidden:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=f"Access to restricted table(s) forbidden: {', '.join(accessed_forbidden)}",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.restricted_table",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Auto-Rewrite Query (Inject safety LIMIT and tenant isolation)
            tenant_filter = user.tenant_id if user.tenant_id != "default" else None
            rewrite_res = self.sql_rewriter.rewrite_and_harden(
                query=deob_query,
                tenant_id=tenant_filter,
            )

            # rewrite_and_harden can refuse to harden a query for more than one
            # reason -- a dialect-specific parse failure, or (for INSERT) an
            # explicit tenant_id value that doesn't match the caller's own
            # tenant -- so this must DENY with the specific reason it gave
            # rather than ALLOW with a query that was never actually hardened.
            if not rewrite_res.is_safe:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=rewrite_res.blocked_reason
                    or "SQL query could not be safely rewritten with guardrails",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.rewrite_failed",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            return PolicyDecision(
                outcome=DecisionOutcome.ALLOW,
                allowed=True,
                policy_name="atlas.sql.allow_and_harden",
                reasons=["SQL AST verified and safely rewritten with guardrails"],
                mapping=None,
                modified_args={"query": rewrite_res.rewritten_sql},
            )

        # C. Filesystem containment and D. network / SSRF guard now run as
        # PolicyPipeline pre-stages (atlas.engine.stages.filesystem /
        # atlas.engine.stages.network), decided before this backend is reached.
        # Milestone 1 / PR3.

        # E. Unclassified tool: Atlas has no argument inspector for this name.
        # Default is to allow (with a one-time warning) so adding a new tool
        # doesn't silently break; a strict deployer sets ATLAS_UNKNOWN_TOOL_POLICY
        # =deny to fail closed on anything it hasn't explicitly mapped via
        # ATLAS_TOOL_TYPES.
        elif tool_class == "generic":
            if _UNKNOWN_TOOL_POLICY == "deny":
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="GOVERN-1.2",
                    reason=(
                        f"Tool '{tool}' has no registered inspector class and "
                        "ATLAS_UNKNOWN_TOOL_POLICY=deny -- map it via ATLAS_TOOL_TYPES"
                    ),
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.authz.unknown_tool_denied",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )
            if tool not in _warned_unknown_tools:
                _warned_unknown_tools.add(tool)
                _log.warning(
                    "Atlas has no argument inspector for tool '%s'; it passes on the "
                    "scope check alone. Map it via ATLAS_TOOL_TYPES or set "
                    "ATLAS_UNKNOWN_TOOL_POLICY=deny.",
                    tool,
                )

        # All checks passed: ALLOW
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            allowed=True,
            policy_name="atlas.authz.allow_all_passed",
            reasons=["All action authorization checks and AST constraints satisfied"],
            mapping=None,
        )
