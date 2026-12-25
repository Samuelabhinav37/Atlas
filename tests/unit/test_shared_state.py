from concurrent.futures import ThreadPoolExecutor

from atlas.auth.step_up import StepUpAuthManager
from atlas.engine.evaluator import PolicyEvaluator
from atlas.models import AgentIdentity, SessionState, UserIdentity
from atlas.state import MemoryStore, StateUnavailable


def test_separate_workers_share_budget_and_goal(monkeypatch):
    monkeypatch.setenv("ATLAS_SESSION_STEP_LIMIT", "2")
    state = MemoryStore()
    workers = [PolicyEvaluator(state_store=state), PolicyEvaluator(state_store=state)]
    user = UserIdentity(user_id="user", scopes=["sql_query:execute"])
    agent = AgentIdentity(agent_id="agent")
    session = SessionState(session_id="shared")
    for worker in workers:
        assert worker.evaluate_tool_call(user, agent, "sql_query", {"query": "SELECT 1"}, session).allowed
    assert workers[0].evaluate_tool_call(user, agent, "sql_query", {"query": "SELECT 1"}, session).policy_name == "atlas.budget.step_limit"
    workers[0].set_session_goal("goal", "read reports")
    assert workers[1].semantic_checker.check_drift("goal", "sql_query", {"query": "DROP TABLE reports"}).risk_level == "CRITICAL"


def test_workers_share_canaries():
    state = MemoryStore()
    first, second = PolicyEvaluator(state_store=state), PolicyEvaluator(state_store=state)
    token = first.issue_canary("shared")
    decision = second.evaluate_tool_call(UserIdentity(user_id="user", scopes=["send_email:execute"]),
        AgentIdentity(agent_id="agent"), "send_email", {"body": token}, SessionState(session_id="shared"))
    assert decision.policy_name == "atlas.deception.canary_leak_detected"


def test_concurrent_workers_consume_approval_exactly_once():
    state = MemoryStore()
    workers = [StepUpAuthManager(store=state) for _ in range(8)]
    challenge = workers[0].create_challenge("trace", "requester", "agent", "send_email", {}, tenant_id="a")
    assert workers[1].get_challenge(challenge.challenge_id).tenant_id == "a"
    assert workers[1].approve_challenge(challenge.challenge_id, "approver")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda worker: worker.consume_challenge(challenge.challenge_id), workers))
    assert sum(results) == 1
    assert workers[0].get_challenge(challenge.challenge_id).status == "CONSUMED"


def test_state_failure_denies_without_memory_fallback():
    class BrokenStore:
        def get(self, *args):
            raise StateUnavailable("offline")
    decision = PolicyEvaluator(state_store=BrokenStore()).evaluate_tool_call(
        UserIdentity(user_id="user", scopes=["sql_query:execute"]), AgentIdentity(agent_id="agent"),
        "sql_query", {"query": "SELECT 1"}, SessionState(session_id="s"))
    assert not decision.allowed
    assert decision.policy_name == "atlas.state.unavailable"
