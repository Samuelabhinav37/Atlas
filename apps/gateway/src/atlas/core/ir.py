"""
Normalized tool-call intermediate representation (IR).

Every transport Atlas terminates -- the OpenAI-compatible reverse proxy, the
Anthropic / Gemini adapters, the MCP JSON-RPC proxy, the Python SDK decorator --
speaks a different wire format for "the model wants to call this tool with these
arguments" and "here is what the tool returned". This module is the single
internal shape they all convert to before policy evaluation, and back from
afterwards.

`evaluate_tool_call(tool: str, args: dict)` -- the historical entry point -- is
the lowest common denominator: it loses the call id, provenance, streaming
state, and result taint that later milestones (streaming interception, MCP,
taint tracking) need. `NormalizedToolCall.from_legacy` / `.to_legacy` bridge the
two during the transition; new code should build the IR directly.

This module has no intra-atlas imports on purpose (see atlas.core.__init__).
"""

from __future__ import annotations

import secrets
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class CallSource(StrEnum):
    """Where a normalized tool call originated -- which wire format produced it."""

    OPENAI_CHAT = "openai_chat"
    OPENAI_RESPONSES = "openai_responses"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    MCP = "mcp"
    FRAMEWORK = "framework"


class ResultPartKind(StrEnum):
    TEXT = "text"
    JSON = "json"
    IMAGE = "image"
    AUDIO = "audio"
    RESOURCE_LINK = "resource_link"
    EMBEDDED = "embedded"


class TaintLabel(BaseModel):
    """Provenance + trust of a piece of data flowing through the control plane.

    Populated but not yet enforced as of milestone 1 -- milestone 6 uses it for
    data-flow ("tainted email body must not become a send_email argument")
    checks. `policies` names the flow classes this value must not enter, e.g.
    ``{"no_network_egress", "no_send_email"}``.
    """

    origin: str = "user"
    trust: str = "trusted"  # "trusted" | "untrusted"
    policies: set[str] = Field(default_factory=set)
    derived_from: list[str] = Field(default_factory=list)  # provenance chain of call_ids


class ResultPart(BaseModel):
    kind: ResultPartKind = ResultPartKind.TEXT
    value: Any = None
    mime: str | None = None
    uri: str | None = None


class NormalizedToolCall(BaseModel):
    """A model-proposed (or framework-issued) tool invocation, normalized.

    `arguments_partial` is True only mid-stream, before a provider's tool-call
    delta has closed; the policy pipeline buffers until it flips False. See
    milestone 2 (streaming interception).
    """

    call_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    arguments_partial: bool = False
    source: CallSource = CallSource.FRAMEWORK
    server_origin: str | None = None  # MCP server URL / provider -- cross-source name collision
    schema_ref: str | None = None  # hash of the inputSchema seen at list time (rug-pull detection)
    parent_call_id: str | None = None  # sub-agent / MRTR chains

    @classmethod
    def from_legacy(cls, tool: str, args: dict[str, Any] | None = None) -> NormalizedToolCall:
        """Wrap the historical ``(tool: str, args: dict)`` pair as a NormalizedToolCall.

        Used by the ``PolicyEvaluator.evaluate_tool_call`` compatibility facade
        and by ``AtlasGuard`` / ``MCPProxyInterceptor`` so existing callers keep
        working unchanged while the internal path moves to the IR.
        """
        return cls(
            call_id=f"legacy_{secrets.token_hex(6)}",
            tool_name=tool,
            arguments=dict(args or {}),
            source=CallSource.FRAMEWORK,
        )

    def to_legacy(self) -> tuple[str, dict[str, Any]]:
        """Return the ``(tool_name, arguments)`` pair the legacy rule code expects."""
        return self.tool_name, self.arguments


class NormalizedToolResult(BaseModel):
    """A tool's return value, normalized, with a taint label on the whole result."""

    call_id: str
    parts: list[ResultPart] = Field(default_factory=list)
    is_error: bool = False
    taint: TaintLabel = Field(default_factory=TaintLabel)
