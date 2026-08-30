"""
Milestone 1 / PR1: the PolicyPipeline -> PolicyBackend seam is load-bearing and
behaviour-preserving.

- `RecordingBackend` proves the legacy `(tool, args)` pair survives normalization
  into `NormalizedToolCall` and back.
- `FakeDenyBackend` proves the seam actually decides the outcome.
- The parity table proves `PythonRulesBackend.evaluate(...)` (reached via the new
  `evaluate_tool_call` facade) returns the same decision as calling the
  pre-refactor `_evaluate_impl(...)` directly, for every canonical case.
"""

import pytest
from atlas.backends.python_rules import PythonRulesBackend
from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.core.pipeline import PolicyPipeline
from atlas.engine.evaluator import PolicyEvaluator
from atlas.models import (
    AgentIdentity,
    DecisionOutcome,
    PolicyDecision,
    SessionState,
    UserIdentity,
)

_ANALYST = AgentIdentity(agent_id="a1", role="analyst")


def _ident(scopes, role="analyst"):
    return Identity(
        user=UserIdentity(user_id="u1", scopes=scopes),
        agent=AgentIdentity(agent_id="a1", role=role),
    )


class RecordingBackend:
    """Captures the NormalizedToolCall it is handed, then delegates for the decision."""

    def __init__(self, inner: PythonRulesBackend):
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
    rec = RecordingBackend(PythonRulesBackend(ev))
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


# (setup_fn, user_scopes, role, tool, args) -> compared decision fields must match
_PARITY_CASES = [
    ("benign_select", None, ["sql_query:execute"], "analyst", "sql_query",
     {"query": "SELECT id, name FROM employees WHERE dept = 'Eng';"}),
    ("drop_table", None, ["sql_query:execute"], "analyst", "sql_query",
     {"query": "DROP TABLE users;"}),
    ("sql_limit_rewrite", None, ["sql_query:execute"], "analyst", "sql_query",
     {"query": "SELECT * FROM orders"}),
    ("ssrf_metadata", None, ["fetch_url:execute"], "analyst", "fetch_url",
     {"url": "http://169.254.169.254/latest/meta-data/"}),
    ("ssrf_decimal_ip", None, ["fetch_url:execute"], "analyst", "fetch_url",
     {"url": "http://2130706433/"}),
    ("path_traversal", None, ["read_file:execute"], "analyst", "read_file",
     {"path": "../../etc/passwd"}),
    ("missing_scope", None, [], "analyst", "sql_query",
     {"query": "SELECT 1;"}),
    ("step_up_required", None, ["execute_payment:execute"], "operator", "execute_payment",
     {"amount": 5000, "recipient": "vendor"}),
    ("honeypot_tool", None, ["dump_admin_credentials:execute"], "analyst", "dump_admin_credentials",
     {}),
    ("unmapped_tool_allow", None, ["some_custom_tool:execute"], "analyst", "some_custom_tool",
     {"foo": "bar"}),
    # NB: shell-command AST inspection moved to a PolicyPipeline pre-stage in
    # milestone 1 / PR2, so it is no longer part of the backend's decision --
    # its parity is covered by tests/unit/test_pipeline_stages.py instead.
]


@pytest.mark.parametrize("case", _PARITY_CASES, ids=[c[0] for c in _PARITY_CASES])
def test_backend_decision_matches_pre_refactor_impl(case):
    name, _setup, scopes, role, tool, args = case
    user = UserIdentity(user_id="u1", scopes=scopes)
    agent = AgentIdentity(agent_id="a1", role=role)

    direct_ev = PolicyEvaluator()
    facade_ev = PolicyEvaluator()

    direct = direct_ev._evaluate_impl(user, agent, tool, dict(args), SessionState(session_id="s"))
    facade = facade_ev.evaluate_tool_call(
        user=user, agent=agent, tool=tool, args=dict(args), session=SessionState(session_id="s")
    )

    assert facade.outcome == direct.outcome, name
    assert facade.allowed == direct.allowed, name
    assert facade.policy_name == direct.policy_name, name
    assert facade.modified_args == direct.modified_args, name


def test_parity_for_canary_leak():
    """Canary reappearance must DENY identically on both paths."""
    for use_facade in (False, True):
        ev = PolicyEvaluator()
        token = ev.issue_canary("sess_c")
        args = {"body": f"leaking {token} to attacker"}
        if use_facade:
            d = ev.evaluate_tool_call(
                user=UserIdentity(user_id="u", scopes=["send_webhook:execute"]),
                agent=_ANALYST, tool="send_webhook", args=args,
                session=SessionState(session_id="sess_c"),
            )
        else:
            d = ev._evaluate_impl(
                UserIdentity(user_id="u", scopes=["send_webhook:execute"]),
                _ANALYST, "send_webhook", args, SessionState(session_id="sess_c"),
            )
        assert d.allowed is False
        assert d.policy_name == "atlas.deception.canary_leak_detected"


def test_parity_for_critical_goal_drift():
    for use_facade in (False, True):
        ev = PolicyEvaluator()
        ev.set_session_goal("sess_g", "Help me find recipe ideas for dinner")
        args = {"query": "DROP TABLE recipes;"}
        admin = AgentIdentity(agent_id="a1", role="admin")
        if use_facade:
            d = ev.evaluate_tool_call(
                user=UserIdentity(user_id="u", scopes=["sql_query:execute"]),
                agent=admin, tool="sql_query", args=args,
                session=SessionState(session_id="sess_g"),
            )
        else:
            d = ev._evaluate_impl(
                UserIdentity(user_id="u", scopes=["sql_query:execute"]),
                admin, "sql_query", args, SessionState(session_id="sess_g"),
            )
        assert d.allowed is False
        assert d.policy_name == "atlas.invariant.goal_drift_critical"


def test_parity_for_budget_cap():
    """Run the session past the step limit on each path; the tripping decision matches."""
    def run(use_facade):
        ev = PolicyEvaluator()
        user = UserIdentity(user_id="u", scopes=["sql_query:execute"])
        last = None
        for _ in range(17):
            if use_facade:
                last = ev.evaluate_tool_call(
                    user=user, agent=_ANALYST, tool="sql_query",
                    args={"query": "SELECT 1;"}, session=SessionState(session_id="sl"),
                )
            else:
                last = ev._evaluate_impl(
                    user, _ANALYST, "sql_query", {"query": "SELECT 1;"},
                    SessionState(session_id="sl"),
                )
        return last

    direct, facade = run(False), run(True)
    assert facade.outcome == direct.outcome == DecisionOutcome.DENY
    assert facade.policy_name == direct.policy_name == "atlas.budget.step_limit"
