"""
Atlas shared, transport-independent core.

This package holds the pieces every deployment mode (library, gateway, MCP
proxy, sidecar) shares: the normalized tool-call IR, the caller identity value
object, the policy-evaluation pipeline, and the interface protocols that
swappable backends implement.

Import rule: nothing under ``atlas.core`` may import from ``atlas.proxy`` (or any
other transport package). This keeps the core a candidate for extraction into a
standalone package later without a refactor.

Only ``atlas.core.ir`` is re-exported here -- it has no intra-atlas dependencies,
so importing it from ``atlas.models`` cannot create an import cycle. Import
``PolicyPipeline`` / the interface protocols from their own submodules.
"""

from atlas.core.ir import (
    CallSource,
    NormalizedToolCall,
    NormalizedToolResult,
    ResultPart,
    TaintLabel,
)

__all__ = [
    "CallSource",
    "NormalizedToolCall",
    "NormalizedToolResult",
    "ResultPart",
    "TaintLabel",
]
