"""
Policy-decision backends (implementations of ``atlas.core.interfaces.PolicyBackend``).

Milestone 1 ships only ``PythonRulesBackend`` -- today's hardcoded Python rule
set, wrapped behind the interface. The ``get_backend()`` factory + the
``ATLAS_POLICY_BACKEND`` env switch, and the ``OpaBackend`` / ``CedarBackend``
implementations, land in milestone 5.
"""

from atlas.backends.python_rules import PythonRulesBackend

__all__ = ["PythonRulesBackend"]
