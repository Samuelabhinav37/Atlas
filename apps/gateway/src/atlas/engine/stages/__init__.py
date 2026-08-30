"""
`PolicyPipeline` pre/post stage implementations.

A stage is any callable ``(NormalizedToolCall, Identity, SessionState) ->
PolicyDecision | None`` (see `atlas.core.pipeline.Stage`). Pre-stages run for
every backend, before the RBAC/ABAC decision: they either hard-block on the
arguments themselves (return a `PolicyDecision`) or pass (`None`). A policy
decision point (OPA/Cedar) cannot express argument-level AST inspection or
autonomous rewrites, so these never delegate.

Milestone 1 lifts them out of `PolicyEvaluator._evaluate_impl` one at a time;
each is byte-for-byte the decision that code produced.
"""
