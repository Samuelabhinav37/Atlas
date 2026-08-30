"""
Tool -> inspector-class mapping and the unknown-tool policy.

The PEP only runs an argument inspector (shell AST, SQL rewriter, path
containment, SSRF guard) for tools whose *class* it recognizes. A tool the
deployer exposes under a name Atlas doesn't know (`psql`, `run_query`,
`os_exec`, `fs_read`, `http_get`, ...) would otherwise get only the generic
scope check and no argument inspection at all -- the single biggest
"looks protected but isn't" gap. Deployers declare their real tool names via
ATLAS_TOOL_TYPES (JSON: {"my_tool": "sql"|"shell"|"filesystem"|"network"|
"generic"}); ATLAS_UNKNOWN_TOOL_POLICY=deny makes an unclassifiable tool a
hard DENY instead of a logged pass-through.

Split out of `atlas.engine.evaluator` (milestone 1 / PR5) so the
PolicyPipeline pre-stages and PythonRulesBackend can classify a tool without
importing the evaluator. `atlas.engine.evaluator` re-exports `classify_tool`.
"""

from __future__ import annotations

import logging
import os

log = logging.getLogger("atlas.evaluator")

# Expanded filesystem tool names
_FS_TOOLS = {"read_file", "write_file", "delete_file", "copy_file", "move_file", "upload_file", "download_file"}

# Expanded network egress tool names
_NET_TOOLS = {"http_request", "fetch_url", "send_webhook", "api_call", "webhook", "post_request", "get_request"}

# Shell / SQL tool names (were inline literal lists in evaluate_tool_call).
_SHELL_TOOLS = {"execute_command", "bash", "shell", "run_terminal", "exec_cmd"}
_SQL_TOOLS = {"sql_query", "execute_sql", "db_query", "query_database", "run_sql"}

_TOOL_CLASSES = ("shell", "sql", "filesystem", "network", "generic")

# Conservative name hints, applied only after exact-match and explicit override.
# Kept narrow: a false positive here only ever routes a call through an extra
# inspector, which still returns ALLOW for a benign payload (the inspectors read
# a `command`/`query`/`path`/`url` arg that a mis-hinted tool simply won't have).
_TOOL_NAME_HINTS: list[tuple[str, tuple[str, ...]]] = [
    ("shell", ("shell", "bash", "terminal", "subprocess", "powershell", "_exec", "exec_", "os_system", "run_command")),
    ("sql", ("sql", "psql", "_query", "query_", "postgres", "mysql", "sqlite")),
    ("filesystem", ("_file", "file_", "filesystem", "readfile", "writefile", "read_path", "write_path")),
    ("network", ("http", "_url", "url_", "fetch", "webhook", "_request", "download", "upload", "curl", "ssrf")),
]


def _load_tool_type_overrides() -> dict[str, str]:
    raw = os.environ.get("ATLAS_TOOL_TYPES")
    if not raw:
        return {}
    try:
        import json

        data = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(k): str(v).lower()
        for k, v in data.items()
        if str(v).lower() in _TOOL_CLASSES
    }


_TOOL_TYPE_OVERRIDES = _load_tool_type_overrides()
UNKNOWN_TOOL_POLICY = os.environ.get("ATLAS_UNKNOWN_TOOL_POLICY", "allow").strip().lower()
_warned_unknown_tools: set[str] = set()


def classify_tool(tool: str) -> str:
    """Return the inspector class for a tool name: shell/sql/filesystem/network/generic.

    Precedence: explicit ATLAS_TOOL_TYPES override > built-in exact name >
    conservative name hint > "generic".
    """
    if tool in _TOOL_TYPE_OVERRIDES:
        return _TOOL_TYPE_OVERRIDES[tool]
    if tool in _SHELL_TOOLS:
        return "shell"
    if tool in _SQL_TOOLS:
        return "sql"
    if tool in _FS_TOOLS:
        return "filesystem"
    if tool in _NET_TOOLS:
        return "network"

    lowered = tool.lower()
    for tool_class, hints in _TOOL_NAME_HINTS:
        if any(hint in lowered for hint in hints):
            return tool_class
    return "generic"
