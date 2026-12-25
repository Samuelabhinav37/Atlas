"""
Step-Up Human-In-The-Loop (HITL) Approval and Challenge Manager.
Enforces OWASP ASI03 (Identity & Privilege Abuse) and ASI09 (Human-Agent Trust).
"""

import secrets
import threading
import time
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class ChallengeStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


@dataclass
class StepUpChallenge:
    challenge_id: str
    trace_id: str
    user_id: str
    agent_id: str
    tool_name: str
    arguments: dict[str, Any]
    tenant_id: str = "default"
    status: ChallengeStatus = ChallengeStatus.PENDING
    created_at: int = field(default_factory=lambda: int(time.time()))
    expires_at: int = field(default_factory=lambda: int(time.time()) + 600)  # 10 min TTL
    resolved_by: str | None = None
    transition_id: str | None = None


class StepUpAuthManager:
    """Tracks and resolves asynchronous human-in-the-loop approval challenges for sensitive agent actions."""

    def __init__(self, store=None):
        self._store = store
        self._challenges: dict[str, StepUpChallenge] = {}
        # Serializes the check-then-transition in approve/reject/consume so two
        # concurrent requests can't both act on one PENDING/APPROVED challenge
        # (e.g. double-spending a single human approval across replayed calls).
        self._lock = threading.Lock()

    def create_challenge(
        self,
        trace_id: str,
        user_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        ttl_seconds: int = 600,
        tenant_id: str = "default",
    ) -> StepUpChallenge:
        """Create a new pending human approval challenge."""
        now = int(time.time())
        challenge_id = f"chl_{secrets.token_hex(6)}"

        challenge = StepUpChallenge(
            challenge_id=challenge_id,
            trace_id=trace_id,
            user_id=user_id,
            agent_id=agent_id,
            tool_name=tool_name,
            arguments=arguments,
            tenant_id=tenant_id,
            status=ChallengeStatus.PENDING,
            created_at=now,
            expires_at=now + ttl_seconds,
            resolved_by=None,
        )
        if self._store is not None:
            self._store.update("challenges", challenge_id, lambda _: asdict(challenge), ttl=max(1, ttl_seconds))
        else:
            self._challenges[challenge_id] = challenge
        return challenge

    def get_challenge(self, challenge_id: str) -> StepUpChallenge | None:
        """Retrieve challenge and update status if expired."""
        if self._store is not None:
            value = self._store.get("challenges", challenge_id)
            challenge = StepUpChallenge(**value) if value else None
        else:
            challenge = self._challenges.get(challenge_id)
        if not challenge:
            return None

        if challenge.status in (ChallengeStatus.PENDING, ChallengeStatus.APPROVED) and int(time.time()) >= challenge.expires_at:
            challenge.status = ChallengeStatus.EXPIRED

        return challenge

    def approve_challenge(self, challenge_id: str, approver_id: str) -> bool:
        """Approve a pending human-in-the-loop challenge."""
        if self._store is not None:
            return self._transition(challenge_id, ChallengeStatus.PENDING, ChallengeStatus.APPROVED, approver_id)
        with self._lock:
            challenge = self.get_challenge(challenge_id)
            if not challenge or challenge.status != ChallengeStatus.PENDING or challenge.user_id == approver_id:
                return False

            challenge.status = ChallengeStatus.APPROVED
            challenge.resolved_by = approver_id
            return True

    def reject_challenge(self, challenge_id: str, approver_id: str) -> bool:
        """Reject a pending human-in-the-loop challenge."""
        if self._store is not None:
            return self._transition(challenge_id, ChallengeStatus.PENDING, ChallengeStatus.REJECTED, approver_id)
        with self._lock:
            challenge = self.get_challenge(challenge_id)
            if not challenge or challenge.status != ChallengeStatus.PENDING:
                return False

            challenge.status = ChallengeStatus.REJECTED
            challenge.resolved_by = approver_id
            return True

    def consume_challenge(self, challenge_id: str) -> bool:
        """Atomically transition an APPROVED challenge to CONSUMED.

        Must be called exactly once, at the moment a challenge's approval is actually
        relied on to authorize an action -- this ensures a single human approval can
        authorize exactly one action rather than being replayable across many. The
        lock makes the check-then-set genuinely atomic against concurrent callers.
        """
        if self._store is not None:
            return self._transition(challenge_id, ChallengeStatus.APPROVED, ChallengeStatus.CONSUMED)
        with self._lock:
            challenge = self.get_challenge(challenge_id)
            if not challenge or challenge.status != ChallengeStatus.APPROVED:
                return False
            challenge.status = ChallengeStatus.CONSUMED
            return True

    def get_pending_challenges(self) -> list[StepUpChallenge]:
        """Return all active pending challenges that have not expired."""
        now = int(time.time())
        pending = []
        challenges = ([StepUpChallenge(**value) for value in self._store.values("challenges") if value]
                      if self._store is not None else self._challenges.values())
        for challenge in challenges:
            if challenge.status == ChallengeStatus.PENDING:
                if now >= challenge.expires_at:
                    challenge.status = ChallengeStatus.EXPIRED
                else:
                    pending.append(challenge)
        return sorted(pending, key=lambda c: c.created_at, reverse=True)

    def _transition(self, challenge_id, expected, target, approver=None):
        # The random transition ID distinguishes this request from a competing
        # worker that committed the same status first. The callback may retry.
        transition_id = secrets.token_hex(16)
        def transition(value):
            if (not value or value["status"] != expected or time.time() >= value["expires_at"]
                    or (target == ChallengeStatus.APPROVED and value["user_id"] == approver)):
                return value
            return {**value, "status": target, "resolved_by": approver or value.get("resolved_by"),
                    "transition_id": transition_id}
        value = self._store.update("challenges", challenge_id, transition)
        return bool(value and value.get("transition_id") == transition_id)
