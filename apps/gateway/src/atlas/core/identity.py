"""
Caller identity value object for policy evaluation.

Bundles the two identities a decision is made against -- the human/user whose
authority is being exercised, and the agent workload doing the exercising --
plus the one piece of per-request auth state the evaluator needs
(`step_up_verified`, which the transport sets only after it has itself verified
a matching approved step-up challenge; see proxy/server.py).

`spiffe_id` / delegation binding land here in later milestones (workload
identity); for now `AgentIdentity` already carries an unused `spiffe_id` field.
"""

from __future__ import annotations

from dataclasses import dataclass

from atlas.models import AgentIdentity, UserIdentity


@dataclass(frozen=True)
class Identity:
    user: UserIdentity
    agent: AgentIdentity
    step_up_verified: bool = False
