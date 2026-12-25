"""
`PythonRulesBackend` -- the default policy backend: Atlas's native Python
RBAC / budget / goal-drift / SQL-AST / unknown-tool rules.

As of milestone 1 / PR5 the rule body lives here (it used to be
`PolicyEvaluator._evaluate_impl`). It runs *after* the `PolicyPipeline`
pre-stages, which already handled the deception traps and the shell /
filesystem / network argument inspectors. Swapping this class for another
`PolicyBackend` (e.g. an OPA-backed one) changes only this RBAC/ABAC layer;
the pre-stage argument inspection still runs.

The stateful collaborators (budget counters, semantic checker, de-obfuscator,
SQL rewriter, honeypot manager) are injected by `PolicyEvaluator` so this
class does not import the evaluator.
"""

from __future__ import annotations

import json
import os
import threading
import time
from collections import deque
from typing import Any

import sqlglot
from sqlglot import exp

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.detectors.honeypots import HoneypotManager
from atlas.detectors.semantic_invariant import SemanticInvariantChecker
from atlas.engine.sql_rewriter import SQLSecurityRewriter
from atlas.engine.tool_classes import UNKNOWN_TOOL_POLICY, _warned_unknown_tools, classify_tool, log
from atlas.models import DecisionOutcome, PolicyDecision, SessionState
from atlas.telemetry.mapper import taxonomy_mapper

# Tools that always require a verified human-in-the-loop step-up approval.
_SENSITIVE_TOOLS = ("send_email", "execute_payment", "modify_iam", "terminate_instance", "drop_db")

# SQL tables an agent tool call may never touch, whatever its role.
_FORBIDDEN_SQL_TABLES = {"credentials", "user_secrets", "salary_records", "audit_ledger", "api_keys"}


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


class PythonRulesBackend:
    """Atlas's native RBAC / budget / goal-drift / SQL rules behind `PolicyBackend`."""

    def __init__(
        self,
        *,
        semantic_checker: SemanticInvariantChecker,
        deobfuscator: RecursiveDeobfuscator,
        sql_rewriter: SQLSecurityRewriter,
        honeypot_manager: HoneypotManager,
        store=None,
    ) -> None:
        self._semantic_checker = semantic_checker
        self._deobfuscator = deobfuscator
        self._sql_rewriter = sql_rewriter
        self._honeypot_manager = honeypot_manager
        self._store = store

        # --- Budget / loop controls -----------------------------------------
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
        #      session_id on every request (session_id is client-chosen).
        #
        # All are env-tunable; the defaults match the previously hardcoded
        # behaviour (15) plus a generous principal ceiling. Milestone 4 moves
        # this state into a shared StateStore for multi-worker deployments.
        self._session_step_limit = _int_env("ATLAS_SESSION_STEP_LIMIT", 15)
        self._principal_window_limit = _int_env("ATLAS_PRINCIPAL_RATE_LIMIT", 150)
        self._principal_window_seconds = _int_env("ATLAS_PRINCIPAL_RATE_WINDOW_SECONDS", 300)
        self._budget_lock = threading.Lock()
        self._session_step_counts: dict[str, int] = {}
        self._principal_call_times: dict[str, deque[float]] = {}

    # ------------------------------------------------------------------ #

    def evaluate(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision:
        user = identity.user
        agent = identity.agent
        tool = call.tool_name
        args = call.arguments
        step_up_verified = identity.step_up_verified

        # 1. Budget & loop limits. Counted unconditionally for every call that
        # reaches this point, regardless of the eventual decision -- the guard
        # exists to catch a loop of otherwise-ALLOWED calls burning through
        # cost/resources, so it must track real invocations, not the client's
        # self-reported count.
        principal = json.dumps([user.tenant_id, user.user_id or "anonymous"])
        session_key = f"{principal}\x00{session.session_id}"
        if self._store is None:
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

        if self._store is not None:
            def count(existing):
                state = existing or {"sessions": {}, "calls": []}
                now_wall = time.time()
                state["sessions"] = {key: value for key, value in state["sessions"].items()
                                     if value[1] > now_wall - 86400}
                if session_key not in state["sessions"] and len(state["sessions"]) >= 10000:
                    from atlas.state import StateUnavailable
                    raise StateUnavailable("Principal session limit exceeded")
                previous = state["sessions"].get(session_key, [0, now_wall])
                state["sessions"][session_key] = [min(previous[0] + 1, self._session_step_limit + 1), now_wall]
                state["calls"] = [stamp for stamp in state["calls"] if stamp >= now_wall - self._principal_window_seconds]
                if len(state["calls"]) <= self._principal_window_limit:
                    state["calls"].append(now_wall)
                return state
            state = self._store.update("budgets", principal, count)
            tracked_step_count = state["sessions"][session_key][0]
            principal_calls = len(state["calls"])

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

        # 2. Explicitly denied tools for the agent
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
        # low-cosine-similarity-only signal. check_drift() is a cheap no-op
        # when no goal has been tracked for this session_id.
        drift_res = self._semantic_checker.check_drift(session.session_id, tool, args)
        if drift_res.has_drifted and drift_res.risk_level == "CRITICAL":
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.invariant.goal_drift_critical",
                reasons=[drift_res.violation_reason or "Critical goal drift detected"],
                mapping=drift_res.taxonomy,
            )

        # 3. Step-up human-in-the-loop requirement for sensitive tools
        if (tool in _SENSITIVE_TOOLS and not step_up_verified
                and (f"{tool}:execute" in user.scopes or "admin:all" in user.scopes)):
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

        # 5. SQL Query Tool (AST parsing & Autonomous Hardening Rewriter).
        # Shell / filesystem / network inspection already ran as pre-stages.
        tool_class = classify_tool(tool)
        if tool_class == "sql":
            return self._evaluate_sql(user, agent, args)

        # 6. Unclassified tool: Atlas has no argument inspector for this name.
        # Default is to allow (with a one-time warning) so adding a new tool
        # doesn't silently break; ATLAS_UNKNOWN_TOOL_POLICY=deny fails closed.
        if tool_class == "generic":
            if UNKNOWN_TOOL_POLICY == "deny":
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
                log.warning(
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

    # ------------------------------------------------------------------ #

    def _evaluate_sql(self, user, agent, args: dict[str, Any]) -> PolicyDecision:
        raw_query = args.get("query", "")
        deob_query = self._deobfuscator.normalize(raw_query).normalized_text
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

        # Decoy Table Honeypot Trigger (needs the parsed table list, so it
        # stays with the SQL rules rather than the tool-name honeypot pre-stage).
        hp_table_res = self._honeypot_manager.check_trigger(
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

        # Restrict every role except admin to read-only SQL. Allowlist of the
        # one role trusted with mutations, not a denylist -- an unrecognized
        # role must not silently get unrestricted DROP/DELETE/UPDATE/INSERT.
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

        accessed_forbidden = _FORBIDDEN_SQL_TABLES.intersection(set(ast_info["tables"]))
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

        # Auto-Rewrite Query (inject safety LIMIT and tenant isolation).
        tenant_filter = user.tenant_id if user.tenant_id != "default" else None
        rewrite_res = self._sql_rewriter.rewrite_and_harden(query=deob_query, tenant_id=tenant_filter)

        # rewrite_and_harden can refuse to harden -- a dialect-specific parse
        # failure, or an INSERT whose explicit tenant_id doesn't match the
        # caller's -- so DENY with its reason rather than ALLOW an unhardened query.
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

    @staticmethod
    def _parse_sql_ast(query: str) -> dict[str, Any]:
        """Extract statement type, tables, and operations from a SQL query AST."""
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
