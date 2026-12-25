"""
Milestone 1: the PolicyPipeline -> PolicyBackend seam.

- `RecordingBackend` proves the legacy `(tool, args)` pair survives
  normalization into `NormalizedToolCall` and back.
- `FakeDenyBackend` proves the seam actually decides the outcome.
- The canonical-case table proves `PythonRulesBackend.evaluate(...)` -- the
  default backend, reached via the `evaluate_tool_call` facade -- returns the
  expected RBAC / budget / SQL / step-up / unknown-tool decision. (The
  deception traps and the shell / filesystem / network argument inspectors
  moved to PolicyPipeline pre-stages in PR2-PR4 and are covered by
  tests/unit/test_pipeline_stages.py.)
"""

import pytest
from atlas.backends import PythonRulesBackend, get_backend
from atlas.core.ir import NormalizedToolCall
from atlas.core.pipeline import PolicyPipeline
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.detectors.honeypots import HoneypotManager
from atlas.detectors.semantic_invariant import SemanticInvariantChecker
from atlas.engine.evaluator import PolicyEvaluator
from atlas.engine.sql_rewriter import SQLSecurityRewriter
from atlas.models import (
    AgentIdentity,
    DecisionOutcome,
    PolicyDecision,
    SessionState,
    UserIdentity,
)

_ANALYST = AgentIdentity(agent_id="a1", role="analyst")


class RecordingBackend:
    """Captures the NormalizedToolCall it is handed, then delegates for the decision."""

    def __init__(self, inner):
        self.inner = inner
        self.seen: list[NormalizedToolCall] = []

    def evaluate(self, call, identity, session) -> PolicyDecision:
        self.seen.append(call)
        return self.inner.evaluate(call, identity, session)


class FakeDenyBackend:
    def evaluate(self, call, identity, session) -> PolicyDecision:
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name="test.fake_deny",
            reasons=["fake backend denied"],
        )


def test_recording_backend_sees_faithful_normalized_call():
    ev = PolicyEvaluator()
    rec = RecordingBackend(ev._backend)
    ev._pipeline = PolicyPipeline(rec)

    ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=["sql_query:execute"]),
        agent=_ANALYST,
        tool="sql_query",
        args={"query": "SELECT id FROM employees;"},
        session=SessionState(session_id="s1"),
    )

    assert len(rec.seen) == 1
    assert rec.seen[0].to_legacy() == ("sql_query", {"query": "SELECT id FROM employees;"})
    assert rec.seen[0].source == "framework"


def test_seam_is_load_bearing():
    ev = PolicyEvaluator()
    ev._pipeline = PolicyPipeline(FakeDenyBackend())

    decision = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=["sql_query:execute"]),
        agent=_ANALYST,
        tool="sql_query",
        args={"query": "SELECT 1;"},
        session=SessionState(session_id="s1"),
    )
    assert decision.outcome == DecisionOutcome.DENY
    assert decision.policy_name == "test.fake_deny"


# (name, scopes, role, tool, args) -> (expected outcome, policy_name)
_BACKEND_CASES = [
    ("benign_select", ["sql_query:execute"], "analyst", "sql_query",
     {"query": "SELECT id, name FROM employees WHERE dept = 'Eng';"},
     DecisionOutcome.ALLOW, "atlas.sql.allow_and_harden"),
    ("drop_table_non_admin", ["sql_query:execute"], "analyst", "sql_query",
     {"query": "DROP TABLE users;"},
     DecisionOutcome.DENY, "atlas.sql.readonly_enforcement"),
    ("restricted_table", ["sql_query:execute"], "analyst", "sql_query",
     {"query": "SELECT * FROM credentials;"},
     DecisionOutcome.DENY, "atlas.sql.restricted_table"),
    ("missing_scope", [], "analyst", "sql_query",
     {"query": "SELECT 1;"},
     DecisionOutcome.DENY, "atlas.authz.user_scope_delegation"),
    ("step_up_required", ["execute_payment:execute"], "operator", "execute_payment",
     {"amount": 5000, "recipient": "vendor"},
     DecisionOutcome.STEP_UP_REQUIRED, "atlas.authz.require_step_up"),
    ("denied_tool", ["sql_query:execute"], "analyst", "sql_query",
     {"query": "SELECT 1;"},
     DecisionOutcome.DENY, "atlas.authz.denied_tool"),  # agent.denied_tools set below
    ("unmapped_tool_allow", ["some_custom_tool:execute"], "analyst", "some_custom_tool",
     {"foo": "bar"},
     DecisionOutcome.ALLOW, "atlas.authz.allow_all_passed"),
]


@pytest.mark.parametrize("case", _BACKEND_CASES, ids=[c[0] for c in _BACKEND_CASES])
def test_python_rules_backend_canonical_decisions(case):
    name, scopes, role, tool, args, want_outcome, want_policy = case
    denied = ["sql_query"] if name == "denied_tool" else []
    ev = PolicyEvaluator()
    decision = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=scopes),
        agent=AgentIdentity(agent_id="a1", role=role, denied_tools=denied),
        tool=tool,
        args=dict(args),
        session=SessionState(session_id="s"),
    )
    assert decision.outcome == want_outcome, name
    assert decision.policy_name == want_policy, name


def test_sql_limit_rewrite_sets_modified_args():
    ev = PolicyEvaluator()
    decision = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=["sql_query:execute"]),
        agent=_ANALYST,
        tool="sql_query",
        args={"query": "SELECT * FROM orders"},
        session=SessionState(session_id="s"),
    )
    assert decision.allowed is True
    assert decision.modified_args is not None
    assert "LIMIT" in decision.modified_args["query"].upper()


def test_critical_goal_drift_denies():
    ev = PolicyEvaluator()
    ev.set_session_goal("sess_g", "Help me find recipe ideas for dinner")
    d = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u", scopes=["sql_query:execute"]),
        agent=AgentIdentity(agent_id="a1", role="admin"),
        tool="sql_query",
        args={"query": "DROP TABLE recipes;"},
        session=SessionState(session_id="sess_g"),
    )
    assert d.allowed is False
    assert d.policy_name == "atlas.invariant.goal_drift_critical"


def test_budget_step_cap_trips_after_the_limit():
    ev = PolicyEvaluator()
    user = UserIdentity(user_id="u", scopes=["sql_query:execute"])
    last = None
    for _ in range(17):
        last = ev.evaluate_tool_call(
            user=user, agent=_ANALYST, tool="sql_query",
            args={"query": "SELECT 1;"}, session=SessionState(session_id="sl"),
        )
    assert last.outcome == DecisionOutcome.DENY
    assert last.policy_name == "atlas.budget.step_limit"


def _backend_kwargs():
    return {
        "semantic_checker": SemanticInvariantChecker(),
        "deobfuscator": RecursiveDeobfuscator(),
        "sql_rewriter": SQLSecurityRewriter(default_limit=100),
        "honeypot_manager": HoneypotManager(),
    }


def test_get_backend_defaults_to_python():
    assert isinstance(get_backend(**_backend_kwargs()), PythonRulesBackend)
    assert isinstance(get_backend("python", **_backend_kwargs()), PythonRulesBackend)


def test_get_backend_reads_env(monkeypatch):
    monkeypatch.setenv("ATLAS_POLICY_BACKEND", "PYTHON")  # case-insensitive
    assert isinstance(get_backend(**_backend_kwargs()), PythonRulesBackend)


def test_get_backend_rejects_unknown_name():
    with pytest.raises(ValueError, match="Unknown ATLAS_POLICY_BACKEND"):
        get_backend("cedar", **_backend_kwargs())


def test_evaluator_honours_policy_backend_arg():
    from atlas.backends.opa import OpaBackend
    assert isinstance(PolicyEvaluator(policy_backend="opa")._backend, OpaBackend)


def test_backend_is_swappable_without_touching_pre_stages():
    """A different backend changes the RBAC decision; the SSRF pre-stage still fires."""
    ev = PolicyEvaluator()
    ev._pipeline = PolicyPipeline(FakeDenyBackend(), pre_stages=ev._pipeline._pre_stages)

    ssrf = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=["fetch_url:execute"]),
        agent=_ANALYST, tool="fetch_url",
        args={"url": "http://169.254.169.254/latest/meta-data/"},
        session=SessionState(session_id="s"),
    )
    assert ssrf.policy_name == "atlas.egress.ssrf_private_network_block"

    benign = ev.evaluate_tool_call(
        user=UserIdentity(user_id="u1", scopes=["fetch_url:execute"]),
        agent=_ANALYST, tool="fetch_url",
        args={"url": "https://example.com/"},
        session=SessionState(session_id="s"),
    )
    assert benign.policy_name == "test.fake_deny"
