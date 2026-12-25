"""
Policy-decision backends (implementations of ``atlas.core.interfaces.PolicyBackend``).

Milestone 1 ships ``PythonRulesBackend`` -- Atlas's native Python rule set --
plus the ``get_backend()`` factory and the ``ATLAS_POLICY_BACKEND`` env switch
(only ``"python"`` is valid so far). The ``OpaBackend`` / ``CedarBackend``
implementations land in milestone 5; add them to ``_BACKENDS`` there.
"""

from __future__ import annotations

import os

from atlas.backends.opa import OpaBackend
from atlas.backends.python_rules import PythonRulesBackend
from atlas.core.interfaces.policy_backend import PolicyBackend
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.detectors.honeypots import HoneypotManager
from atlas.detectors.semantic_invariant import SemanticInvariantChecker
from atlas.engine.sql_rewriter import SQLSecurityRewriter

__all__ = ["PythonRulesBackend", "get_backend"]

_DEFAULT_BACKEND = "python"
_KNOWN_BACKENDS = ("python", "opa")


def get_backend(
    name: str | None = None,
    *,
    semantic_checker: SemanticInvariantChecker,
    deobfuscator: RecursiveDeobfuscator,
    sql_rewriter: SQLSecurityRewriter,
    honeypot_manager: HoneypotManager,
    store=None,
) -> PolicyBackend:
    """Return the configured `PolicyBackend`.

    `name` defaults to ``$ATLAS_POLICY_BACKEND`` and then ``"python"``. The
    collaborators are the shared detector instances `PolicyEvaluator` also hands
    to the pipeline pre-stages; a stateless PDP backend (OPA/Cedar) will simply
    ignore the ones it does not need.
    """
    resolved = (name or os.environ.get("ATLAS_POLICY_BACKEND") or _DEFAULT_BACKEND).strip().lower()

    if resolved in _KNOWN_BACKENDS:
        baseline = PythonRulesBackend(
            semantic_checker=semantic_checker,
            deobfuscator=deobfuscator,
            sql_rewriter=sql_rewriter,
            honeypot_manager=honeypot_manager,
            store=store,
        )
        return OpaBackend(baseline) if resolved == "opa" else baseline

    raise ValueError(
        f"Unknown ATLAS_POLICY_BACKEND {resolved!r}; known backends: {', '.join(_KNOWN_BACKENDS)}"
    )
