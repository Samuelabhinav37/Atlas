"""Opt-in tests against disposable services from compose.test.yaml."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from atlas.auth.step_up import StepUpAuthManager
from atlas.engine.evaluator import PolicyEvaluator
from atlas.models import AgentIdentity, SessionState, UserIdentity
from atlas.state import RedisStore


@pytest.fixture
def store():
    url = os.getenv("ATLAS_TEST_REDIS_URL")
    if not url:
        pytest.skip("Set ATLAS_TEST_REDIS_URL to a disposable Redis")
    # Unique namespace; no FLUSHDB, no access to another run's records.
    return RedisStore(url, prefix="atlas-test-" + uuid.uuid4().hex)


def test_redis_cross_client_approval_consumption(store):
    second = RedisStore(os.environ["ATLAS_TEST_REDIS_URL"], prefix=store.prefix)
    first, other = StepUpAuthManager(store=store), StepUpAuthManager(store=second)
    challenge = first.create_challenge("trace", "requester", "agent", "send_email", {}, tenant_id="a")
    assert other.get_challenge(challenge.challenge_id).tenant_id == "a"
    assert other.approve_challenge(challenge.challenge_id, "approver")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda i: (first if i % 2 else other).consume_challenge(challenge.challenge_id), range(8)))
    assert sum(results) == 1
    assert other.get_challenge(challenge.challenge_id).status == "CONSUMED"


def test_redis_recreated_worker_retains_budget_goal_and_canary(store, monkeypatch):
    monkeypatch.setenv("ATLAS_SESSION_STEP_LIMIT", "1")
    first = PolicyEvaluator(state_store=store)
    user = UserIdentity(user_id="u", scopes=["sql_query:execute"])
    agent, session = AgentIdentity(agent_id="a"), SessionState(session_id="s")
    first.set_session_goal("s", "read reports")
    canary = first.issue_canary("s")
    assert first.evaluate_tool_call(user, agent, "sql_query", {"query": "SELECT 1"}, session).allowed
    recreated = PolicyEvaluator(state_store=RedisStore(os.environ["ATLAS_TEST_REDIS_URL"], prefix=store.prefix))
    assert recreated.canary_engine.check_leak("s", canary).leaked
    assert recreated.semantic_checker.check_drift("s", "sql_query", {"query": "DROP TABLE reports"}).risk_level == "CRITICAL"
    assert recreated.evaluate_tool_call(user, agent, "sql_query", {"query": "SELECT 1"}, session).policy_name == "atlas.budget.step_limit"


def test_real_opa_allows_hardened_sql(monkeypatch):
    url = os.getenv("ATLAS_TEST_OPA_URL")
    if not url:
        pytest.skip("Set ATLAS_TEST_OPA_URL to a disposable OPA")
    monkeypatch.setenv("ATLAS_OPA_DECISION_URL", url)
    decision = PolicyEvaluator(policy_backend="opa").evaluate_tool_call(
        UserIdentity(user_id="u", scopes=["sql_query:execute"]), AgentIdentity(agent_id="a"),
        "sql_query", {"query": "SELECT id FROM reports"}, SessionState(session_id="s"))
    assert decision.allowed and decision.policy_name == "atlas.opa.allow"
    assert "LIMIT" in decision.modified_args["query"]
