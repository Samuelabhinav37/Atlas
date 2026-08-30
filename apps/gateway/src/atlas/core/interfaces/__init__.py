"""
Protocol seams for Atlas's swappable backends.

Each file here is a ``typing.Protocol`` with no runtime dependency on its
implementations. Implementations live outside this package (``atlas.backends``
for policy decisions, ``atlas.state`` for the state store, ``atlas.audit.sinks``
for external ledger sinks, ``atlas.auth.signer`` for token signing). Milestone 1
implements only ``PolicyBackend``; the rest are placeholders referenced by later
milestones.
"""
