"""Real two-worker gateway with disposable Redis and a fresh audit ledger."""

import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest
from atlas.audit.ledger import AuditLedger
from atlas.auth.tokens import issue_user_token


def test_two_workers_share_security_state_and_audit(tmp_path, monkeypatch):
    redis_url = os.getenv("ATLAS_TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("Set ATLAS_TEST_REDIS_URL to a disposable Redis")
    secret = "synthetic-multiworker-test-secret-32-bytes"
    monkeypatch.setenv("ATLAS_JWT_SECRET", secret)
    monkeypatch.setenv("ATLAS_JWT_ALGORITHM", "HS256")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    ledger_path = tmp_path / "audit.jsonl"
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "apps/gateway/src"),
        "ATLAS_STATE_BACKEND": "redis", "ATLAS_REDIS_URL": redis_url,
        "ATLAS_STATE_PREFIX": "atlas-workers-test-" + uuid.uuid4().hex,
        "ATLAS_SESSION_STEP_LIMIT": "2", "ATLAS_AUDIT_LOG": str(ledger_path),
        "ATLAS_AUDIT_HMAC_SECRET": "synthetic-audit-test-key", "ATLAS_POLICY_BACKEND": "python"}
    process = subprocess.Popen([sys.executable, "-m", "uvicorn", "atlas.proxy.server:app",
        "--host", "127.0.0.1", "--port", str(port), "--workers", "2", "--log-level", "warning"],
        env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        start_new_session=os.name != "nt")
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                if httpx.get(url + "/v1/health", timeout=1, trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if process.poll() is not None:
                pytest.fail("Disposable gateway exited before becoming healthy")
            time.sleep(0.2)
        else:
            pytest.fail("Disposable gateway failed readiness deadline")
        token = issue_user_token("requester", ["sql_query:execute", "send_email:execute"], tenant_id="a")
        headers = {"Authorization": f"Bearer {token}"}
        body = {"agent": {"agent_id": "a"}, "tool": "sql_query", "arguments": {"query": "SELECT 1"},
                "session": {"session_id": "shared-session"}}
        results = [httpx.post(url + "/v1/agent/evaluate", json=body, headers=headers, timeout=5,
                              trust_env=False).json() for _ in range(4)]
        assert [result["allowed"] for result in results] == [True, True, False, False]
        challenge = httpx.post(url + "/v1/agent/evaluate", headers=headers, timeout=5, trust_env=False,
            json={"agent": {"agent_id": "a"}, "tool": "send_email", "arguments": {"body": "synthetic"}}).json()
        approver = issue_user_token("approver", ["step_up:approve"], tenant_id="a")
        approved = httpx.post(url + "/v1/auth/step-up/approve/" + challenge["challenge_id"],
            headers={"Authorization": f"Bearer {approver}"}, timeout=5, trust_env=False)
        assert approved.status_code == 200
    finally:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            import signal
            os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=10)
    monkeypatch.setenv("ATLAS_AUDIT_HMAC_SECRET", "synthetic-audit-test-key")
    valid, count, message = AuditLedger(ledger_path).verify_ledger()
    assert valid, message
    assert count == 5
