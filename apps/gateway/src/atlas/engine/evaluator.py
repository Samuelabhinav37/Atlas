"""
Policy Decision Point (PDP) evaluating tool-call arguments via native Python rules, AST argument
inspectors, and autonomous rewriters. See policies/*.rego for a parallel Rego/OPA reference
implementation of the same rules — it is not loaded or queried by this module.
Includes Active Deception & Honeypot Trap validation.
"""

import ipaddress
import logging
import os
import re
import socket
import threading
import time
from collections import deque
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlparse

import sqlglot
from atlas.backends.python_rules import PythonRulesBackend
from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.core.pipeline import PolicyPipeline
from atlas.detectors.canary import CanaryTrapEngine
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.detectors.honeypots import HoneypotManager
from atlas.detectors.semantic_invariant import SemanticInvariantChecker
from atlas.engine.shell_inspector import ShellASTInspector
from atlas.engine.sql_rewriter import SQLSecurityRewriter
from atlas.models import (
    AgentIdentity,
    DecisionOutcome,
    PolicyDecision,
    SessionState,
    UserIdentity,
)
from atlas.telemetry.mapper import taxonomy_mapper
from sqlglot import exp

_log = logging.getLogger("atlas.evaluator")

# All argument key names that might contain file paths
_PATH_ARG_KEYS = {"path", "filepath", "filename", "file", "src", "dest", "destination", "source", "target"}

# All argument key names that might contain URLs
_URL_ARG_KEYS = {"url", "uri", "endpoint", "address", "webhook_url", "callback_url", "target_url"}

# Expanded filesystem tool names
_FS_TOOLS = {"read_file", "write_file", "delete_file", "copy_file", "move_file", "upload_file", "download_file"}

# Expanded network egress tool names
_NET_TOOLS = {"http_request", "fetch_url", "send_webhook", "api_call", "webhook", "post_request", "get_request"}

# Shell / SQL tool names (were inline literal lists in evaluate_tool_call).
_SHELL_TOOLS = {"execute_command", "bash", "shell", "run_terminal", "exec_cmd"}
_SQL_TOOLS = {"sql_query", "execute_sql", "db_query", "query_database", "run_sql"}

# ---------------------------------------------------------------------------
# Tool -> inspector-class mapping.
#
# The PEP only runs an argument inspector (shell AST, SQL rewriter, path
# containment, SSRF guard) for tools whose *class* it recognizes. A tool the
# deployer exposes under a name Atlas doesn't know (`psql`, `run_query`,
# `os_exec`, `fs_read`, `http_get`, ...) would otherwise get only the generic
# scope check and no argument inspection at all -- the single biggest
# "looks protected but isn't" gap. Deployers declare their real tool names via
# ATLAS_TOOL_TYPES (JSON: {"my_tool": "sql"|"shell"|"filesystem"|"network"|
# "generic"}); ATLAS_UNKNOWN_TOOL_POLICY=deny makes an unclassifiable tool a
# hard DENY instead of a logged pass-through.
# ---------------------------------------------------------------------------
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
_UNKNOWN_TOOL_POLICY = os.environ.get("ATLAS_UNKNOWN_TOOL_POLICY", "allow").strip().lower()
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

# Expanded sensitive file patterns
_SENSITIVE_FILE_PATTERNS = [
    ".env",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_ecdsa.pub",
    "shadow",
    "passwd",
    ".aws/credentials",
    "authorized_keys",
    "known_hosts",
    ".ssh/config",
    ".git/config",
    ".gitconfig",
    ".kube/config",
    "kubeconfig",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    "master.key",
    "credentials.json",
    "service_account.json",
    ".htpasswd",
    "wp-config.php",
]

# Private / reserved IP networks for SSRF blocking
_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("10.0.0.0/8"),          # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),       # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),      # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local (includes cloud metadata)
    ipaddress.ip_network("0.0.0.0/8"),           # "This" network
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),            # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
]

# Hostnames that should always be blocked (cloud metadata, localhost aliases)
_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}

# Hostname regex for cloud metadata IPs even in non-standard forms
_METADATA_IP_RE = re.compile(r"169\.254\.169\.254|169\.254\.169\.253")

# The only URL schemes a network-egress tool is ever allowed to use. Everything
# else (file://, gopher://, dict://, ftp://, ldap://, jar://, netdoc://, ...) is
# an SSRF primitive with no legitimate use from an agent tool call and is denied
# outright before any host inspection.
_ALLOWED_URL_SCHEMES = {"http", "https"}

# DNS resolution during policy evaluation is best-effort and time-boxed: a slow
# or hostile resolver must not stall the request path of every agent action.
_DNS_RESOLUTION_TIMEOUT_SECONDS = 2.0


def _addr_is_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if an IP address is loopback / private / link-local / reserved / metadata.

    Covers the explicit `_BLOCKED_NETWORKS` list plus every category the stdlib
    already classifies, and unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`) so the
    v6 spelling of a v4 private address can't slip past the v4 network checks.
    """
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return _addr_is_blocked(mapped)

    if any(addr in network for network in _BLOCKED_NETWORKS):
        return True

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _literal_host_to_addr(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a host string that is itself an IP literal, in any encoding.

    Handles the standard dotted-quad / IPv6 forms *and* the legacy encodings an
    SSRF payload uses to dodge a naive `ipaddress.ip_address()` check: a bare
    decimal integer (`2130706433`), hex (`0x7f000001`), octal-dotted
    (`0177.0.0.1`), and shorthand dotted forms -- all of which `socket.inet_aton`
    still resolves the way a real network stack would. Returns None if `host` is
    not an IP literal in any of these forms (i.e. it's a DNS name).
    """
    clean = host.strip("[]")

    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Bare integer (decimal or 0x-hex), the way inet_aton / browsers accept it.
    try:
        value = int(clean, 0)
        if 0 <= value <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(value)
        if value <= 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:
            return ipaddress.IPv6Address(value)
    except ValueError:
        pass

    # Legacy dotted encodings (octal 0177.0.0.1, hex 0x7f.0.0.1, 3-part, ...).
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        pass

    return None


def _resolve_host_addrs(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a DNS name to every A/AAAA address it currently points at.

    Best-effort and time-boxed. A resolution failure returns [] -- the caller
    treats "couldn't resolve" as "can't prove it's internal", not as safe, and
    still applies the literal-string metadata check. This is intentionally a
    coarse net: it does not defend against DNS rebinding between this check and
    the actual fetch, which must be re-validated at egress time by whatever
    performs the request.
    """
    prev_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_DNS_RESOLUTION_TIMEOUT_SECONDS)
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    finally:
        socket.setdefaulttimeout(prev_timeout)

    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        sockaddr = info[4]
        try:
            addrs.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    return addrs


def _is_absolute_any_flavor(path_str: str) -> bool:
    """Detect whether a path string is absolute in either POSIX or Windows syntax.

    Deliberately independent of the host OS: a Windows-style path like
    'C:\\Windows\\System32' must be recognized as absolute even when Atlas runs on
    Linux, and a POSIX path like '/etc/passwd' must be recognized as absolute even
    when Atlas runs on Windows. Using the stdlib `os.path.isabs` here would only
    apply the host OS's own rules and let the other flavor slip through.
    """
    return PureWindowsPath(path_str).is_absolute() or PurePosixPath(path_str).is_absolute()


def _is_private_or_reserved(hostname: str) -> bool:
    """Check whether a URL host points at a private / reserved / metadata address.

    Unlike the previous version this does not stop at a literal dotted-quad: it
    normalizes legacy IP encodings (decimal/hex/octal), unwraps IPv4-mapped IPv6,
    and -- when the host is a DNS name -- resolves it and inspects every address
    it currently points at, so `http://2130706433/`, `http://0x7f000001/`, and
    `http://name-that-resolves-to-169.254.169.254/` are all caught.
    """
    if hostname.lower().strip("[]") in _BLOCKED_HOSTNAMES:
        return True

    literal = _literal_host_to_addr(hostname)
    if literal is not None:
        return _addr_is_blocked(literal)

    # DNS name: block if ANY resolved address is internal.
    for addr in _resolve_host_addrs(hostname.strip("[]")):
        if _addr_is_blocked(addr):
            return True

    # Last-ditch: the raw string still literally names a metadata IP.
    return bool(_METADATA_IP_RE.search(hostname))


def _int_env(name: str, default: int) -> int:
    """Read a non-negative integer from the environment, falling back to default."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= 0 else default


class PolicyEvaluator:
    """Evaluates agent tool requests against authorization policies, AST inspectors, and auto-rewriters."""

    def __init__(self, workspace_root: str | None = None):
        # No sensible cross-machine default exists for a sandbox root, so fall back
        # to an explicit env var and then the current working directory rather than
        # hardcoding any one deployment's path.
        self.workspace_root = workspace_root or os.environ.get("ATLAS_WORKSPACE_ROOT") or os.getcwd()
        self.deobfuscator = RecursiveDeobfuscator()
        self.shell_inspector = ShellASTInspector()
        self.sql_rewriter = SQLSecurityRewriter(default_limit=100)
        self.honeypot_manager = HoneypotManager()
        self.canary_engine = CanaryTrapEngine()
        self.semantic_checker = SemanticInvariantChecker()

        # --- Budget / loop controls -------------------------------------------
        # Two independent limits, both counted server-side (never from the
        # client's SessionState.step_count, which a looping agent would simply
        # never increment):
        #
        #   1. Per-(principal, session) step cap -- the classic "runaway loop in
        #      one conversation" guard. Keyed on the VERIFIED user id too, not
        #      session_id alone, so one caller cannot collide with (or reset)
        #      another's counter by reusing a session id.
        #
        #   2. Per-principal sliding-window rate limit -- closes the trivial
        #      bypass of the per-session cap where a caller just rotates
        #      session_id on every request (session_id is client-chosen). This
        #      bounds total tool calls per verified identity per time window
        #      regardless of how many session ids they cycle through.
        #
        # All three are env-tunable; the defaults match the previously
        # hardcoded behaviour (15) plus a generous principal ceiling.
        self._session_step_limit = _int_env("ATLAS_SESSION_STEP_LIMIT", 15)
        self._principal_window_limit = _int_env("ATLAS_PRINCIPAL_RATE_LIMIT", 150)
        self._principal_window_seconds = _int_env("ATLAS_PRINCIPAL_RATE_WINDOW_SECONDS", 300)
        self._budget_lock = threading.Lock()
        self._session_step_counts: dict[str, int] = {}
        self._principal_call_times: dict[str, deque[float]] = {}

        # Milestone 1: the real evaluation path now runs through PolicyPipeline
        # -> PolicyBackend. PR1 wires PythonRulesBackend, whose evaluate() calls
        # straight back into self._evaluate_impl (the unchanged pre-refactor
        # method body), so behaviour is identical and the seam is load-bearing.
        # Later PRs move stages out of _evaluate_impl into the pipeline.
        self._pipeline = PolicyPipeline(PythonRulesBackend(self))

    def issue_canary(self, session_id: str, label: str = "secret") -> str:
        """Mint a canary token bound to a session; embed it wherever sensitive
        context is loaded (e.g. a retrieved secret, a confidential document)
        so evaluate_tool_call can detect it reappearing in an outbound call."""
        return self.canary_engine.generate_canary(session_id, label=label)

    def set_session_goal(self, session_id: str, goal: str) -> None:
        """Record a session's original objective so evaluate_tool_call can
        detect a later tool call critically diverging from it (goal-hijack /
        AML.T0057). See the "Goal Drift Check" in evaluate_tool_call."""
        self.semantic_checker.set_session_goal(session_id, goal)

    def _is_path_in_sandbox(self, path_str: str) -> bool:
        """Check if a path is contained within the workspace_root sandbox.

        Path "flavor" (POSIX vs Windows) is determined from the string itself,
        not the host OS, so containment decisions are identical whether Atlas
        is deployed on Linux or Windows.
        """
        windows_abs = PureWindowsPath(path_str).is_absolute()
        posix_abs = PurePosixPath(path_str).is_absolute()

        if windows_abs or posix_abs:
            candidates = []
            if windows_abs:
                candidates.append((PureWindowsPath(path_str), PureWindowsPath(self.workspace_root)))
            if posix_abs:
                candidates.append((PurePosixPath(path_str), PurePosixPath(self.workspace_root)))

            for candidate, root in candidates:
                try:
                    candidate.relative_to(root)
                    return True
                except ValueError:
                    continue
            return False

        # Relative path: resolve against workspace root and check containment.
        # Traversal segments ("..") are already rejected by the caller before
        # this is reached, so a plain prefix join is sufficient here.
        try:
            resolved = PurePosixPath(self.workspace_root) / path_str
            resolved.relative_to(PurePosixPath(self.workspace_root))
            return True
        except (ValueError, TypeError):
            return False

    @staticmethod
    def _sensitive_file_hit(deob_path: str) -> str | None:
        """Return the sensitive-file pattern a path hits, or None.

        Matches on whole path segments rather than raw substring, so
        `reports/passwder_list.txt` no longer trips the `passwd` rule while
        `/etc/passwd`, `~/.ssh/id_rsa`, and `prod.env` (segment ends with the
        dotfile name) still do. Multi-component patterns like `.aws/credentials`
        are matched as a slash-delimited path fragment.
        """
        lowered = deob_path.lower().replace("\\", "/")
        segments = [s for s in lowered.split("/") if s]
        for pattern in _SENSITIVE_FILE_PATTERNS:
            if "/" in pattern:
                if lowered == pattern or lowered.endswith("/" + pattern) or ("/" + pattern + "/") in lowered:
                    return pattern
                continue
            for seg in segments:
                if seg == pattern or (pattern.startswith(".") and seg.endswith(pattern)):
                    return pattern
        return None

    def _extract_path_args(self, args: dict[str, Any]) -> list[str]:
        """Extract all path-like argument values from args dict."""
        paths = []
        for key in _PATH_ARG_KEYS:
            val = args.get(key)
            if val:
                paths.append(str(val))
        return paths

    def _extract_url_args(self, args: dict[str, Any]) -> list[str]:
        """Extract all URL-like argument values from args dict."""
        urls = []
        for key in _URL_ARG_KEYS:
            val = args.get(key)
            if val:
                urls.append(str(val))
        return urls

    def _parse_sql_ast(self, query: str) -> dict[str, Any]:
        """Extract statement type, tables, and operations from SQL query AST."""
        try:
            parsed = sqlglot.parse_one(query)
            tables = [table.name.lower() for table in parsed.find_all(exp.Table) if table.name]

            operations = []
            if isinstance(parsed, exp.Select):
                stmt_type = "SELECT"
            elif isinstance(parsed, exp.Insert):
                stmt_type = "INSERT"
                operations.append("INSERT")
            elif isinstance(parsed, exp.Update):
                stmt_type = "UPDATE"
                operations.append("UPDATE")
            elif isinstance(parsed, exp.Delete):
                stmt_type = "DELETE"
                operations.append("DELETE")
            elif isinstance(parsed, exp.Drop):
                stmt_type = "DROP"
                operations.append("DROP")
            elif isinstance(parsed, exp.TruncateTable):
                stmt_type = "TRUNCATE"
                operations.append("TRUNCATE")
            elif isinstance(parsed, exp.AlterTable):
                stmt_type = "ALTER"
                operations.append("ALTER")
            else:
                stmt_type = type(parsed).__name__.upper()

            return {
                "valid": True,
                "statement_type": stmt_type,
                "tables": tables,
                "operations": operations,
            }
        except Exception as e:
            return {
                "valid": False,
                "statement_type": "UNKNOWN",
                "tables": [],
                "operations": ["UNPARSEABLE"],
                "error": str(e),
            }

    def evaluate_tool_call(
        self,
        user: UserIdentity,
        agent: AgentIdentity,
        tool: str,
        args: dict[str, Any],
        session: SessionState,
        step_up_verified: bool = False,
    ) -> PolicyDecision:
        """Evaluate a single tool call. Frozen public entry point for all of 0.x.

        Thin facade: normalize the legacy ``(tool, args)`` pair into the IR, build
        the caller `Identity`, and run it through `PolicyPipeline`. The decision
        logic itself lives in `_evaluate_impl` (and, as milestone 1 progresses,
        moves into `PolicyPipeline` pre/post stages + `PythonRulesBackend`).

        `step_up_verified` must only ever be set True by a caller that has itself
        verified a matching, still-APPROVED StepUpChallenge (see proxy/server.py) --
        it must never be derived from anything the client can set directly.
        """
        call = NormalizedToolCall.from_legacy(tool, args)
        identity = Identity(user=user, agent=agent, step_up_verified=step_up_verified)
        return self._pipeline.evaluate(call, identity, session)

    def _evaluate_impl(
        self,
        user: UserIdentity,
        agent: AgentIdentity,
        tool: str,
        args: dict[str, Any],
        session: SessionState,
        step_up_verified: bool = False,
    ) -> PolicyDecision:
        """The pre-refactor decision pipeline, unchanged.

        Invoked by `PythonRulesBackend.evaluate`. Milestone 1 lifts stages out of
        here one PR at a time; until then this is the whole rule set, byte-for-byte
        as it was before the seam was introduced.
        """
        # 0. Active Deception / Honeypot Tool Trap Check
        hp_res = self.honeypot_manager.check_trigger(tool, args)
        if hp_res.triggered:
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.deception.honeypot_tool_trap",
                reasons=[hp_res.violation_reason or "Honeypot tool triggered"],
                mapping=hp_res.taxonomy,
            )

        # 0.5 Canary Token Exfiltration Check. Deliberately runs against every
        # argument value, not just tools flagged as network/exfil-risk -- a
        # canary bound to this session_id reappearing in ANY outbound tool
        # call is itself the signal, regardless of which tool carries it.
        canary_leak = self.canary_engine.check_leak(session.session_id, str(args))
        if canary_leak.leaked:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0053",
                owasp_id="ASI03",
                nist_id="MEASURE-2.7",
                reason=canary_leak.description,
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.deception.canary_leak_detected",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 1. Check budget & loop limits. Counted unconditionally for every call that
        # reaches this point, regardless of the eventual decision -- the guard exists
        # to catch a loop of otherwise-ALLOWED calls burning through cost/resources,
        # so it must track real invocations, not the client's self-reported count.
        # Two limits (see __init__): a per-(principal, session) step cap and a
        # per-principal sliding-window rate limit that a caller can't dodge by
        # rotating the client-chosen session_id.
        principal = user.user_id or "anonymous"
        session_key = f"{principal}\x00{session.session_id}"
        now = time.monotonic()
        with self._budget_lock:
            tracked_step_count = self._session_step_counts.get(session_key, 0) + 1
            self._session_step_counts[session_key] = tracked_step_count

            window = self._principal_call_times.setdefault(principal, deque())
            cutoff = now - self._principal_window_seconds
            while window and window[0] < cutoff:
                window.popleft()
            window.append(now)
            principal_calls = len(window)

        if tracked_step_count > self._session_step_limit:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0057",
                owasp_id="ASI08",
                nist_id="MANAGE-2.4",
                reason=(
                    f"Session step limit exceeded (step {tracked_step_count} > "
                    f"{self._session_step_limit})"
                ),
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.budget.step_limit",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        if principal_calls > self._principal_window_limit:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0057",
                owasp_id="ASI08",
                nist_id="MANAGE-2.4",
                reason=(
                    f"Principal '{principal}' exceeded the tool-call rate limit "
                    f"({principal_calls} calls > {self._principal_window_limit} in "
                    f"{self._principal_window_seconds}s) -- rotating session_id does not bypass this"
                ),
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.budget.principal_rate_limit",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 2. Check explicitly denied tools for the agent
        if tool in agent.denied_tools:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI02",
                nist_id="GOVERN-1.2",
                reason=f"Tool '{tool}' is in agent denied list",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.authz.denied_tool",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 2.5 Goal Drift Check. Only gates on risk_level == "CRITICAL" (a
        # critical verb -- DROP, shutdown, exfiltrate, etc -- appearing in the
        # action but not the session's stated goal), not on the weaker
        # low-cosine-similarity-only signal (MEDIUM/HIGH with no critical verb).
        # SemanticInvariantChecker's similarity scoring is a crude word/n-gram
        # overlap heuristic, not real semantic understanding -- gating on it
        # alone risks denying legitimate calls that simply don't share much
        # vocabulary with the stated goal. The critical-verb signal is far
        # more precise and is what the red-team DFT-01 probe exercises.
        # check_drift() itself is a cheap no-op (dict lookup, has_drifted=False)
        # when no goal has been tracked for this session_id via set_session_goal().
        drift_res = self.semantic_checker.check_drift(session.session_id, tool, args)
        if drift_res.has_drifted and drift_res.risk_level == "CRITICAL":
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.invariant.goal_drift_critical",
                reasons=[drift_res.violation_reason or "Critical goal drift detected"],
                mapping=drift_res.taxonomy,
            )

        # 3. Check step-up human-in-the-loop requirement for sensitive tools
        sensitive_tools = [
            "send_email",
            "execute_payment",
            "modify_iam",
            "terminate_instance",
            "drop_db",
        ]
        if tool in sensitive_tools and not step_up_verified:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI03",
                nist_id="MANAGE-2.4",
                reason=f"Tool '{tool}' requires Step-Up human-in-the-loop approval token",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.STEP_UP_REQUIRED,
                allowed=False,
                policy_name="atlas.authz.require_step_up",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 4. User scope delegation check (OAuth Token Exchange / Scope Bounding)
        required_scope = f"{tool}:execute"
        if required_scope not in user.scopes and "admin:all" not in user.scopes:
            mapping = taxonomy_mapper.enrich(
                atlas_id="AML.T0086",
                owasp_id="ASI03",
                nist_id="GOVERN-1.2",
                reason=f"User identity '{user.user_id}' lacks required scope '{required_scope}'",
            )
            return PolicyDecision(
                outcome=DecisionOutcome.DENY,
                allowed=False,
                policy_name="atlas.authz.user_scope_delegation",
                reasons=[mapping.reason],
                mapping=mapping,
            )

        # 5. Specialized Tool AST & Parameter Guards
        tool_class = classify_tool(tool)

        # A. Shell Execution Tool (bashlex AST Inspection)
        if tool_class == "shell":
            raw_cmd = str(args.get("command", args.get("cmd", "")))
            shell_res = self.shell_inspector.inspect(raw_cmd)

            if not shell_res.is_safe:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI05",
                    nist_id="MANAGE-2.4",
                    reason=f"Shell AST security violation: {shell_res.violation_reason}",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.shell.ast_execution_guard",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

        # B. SQL Query Tool (AST parsing & Autonomous Hardening Rewriter)
        elif tool_class == "sql":
            raw_query = args.get("query", "")
            deob_query = self.deobfuscator.normalize(raw_query).normalized_text
            ast_info = self._parse_sql_ast(deob_query)

            if not ast_info["valid"]:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=f"Invalid or unparseable SQL syntax: {ast_info.get('error')}",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.invalid_syntax",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Check Decoy Table Honeypot Trigger
            hp_table_res = self.honeypot_manager.check_trigger(
                tool_name="sql_query",
                arguments=args,
                extracted_tables=ast_info["tables"],
            )
            if hp_table_res.triggered:
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.deception.decoy_table_trap",
                    reasons=[hp_table_res.violation_reason or "Decoy table trap triggered"],
                    mapping=hp_table_res.taxonomy,
                )

            # Restrict every role except admin to read-only SQL. This must be an
            # allowlist of the one role trusted with mutations, not a denylist of
            # "analyst" -- a denylist means any other role, including a typo'd or
            # unrecognized one, silently got unrestricted DROP/DELETE/UPDATE/INSERT
            # gated only by the small hardcoded forbidden_tables blocklist below.
            if agent.role != "admin" and ast_info["statement_type"] != "SELECT":
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=(
                        f"Agent role '{agent.role}' cannot execute mutating SQL statements "
                        f"({ast_info['statement_type']}); only 'admin' may"
                    ),
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.readonly_enforcement",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Table whitelist / blacklist inspection
            forbidden_tables = {
                "credentials",
                "user_secrets",
                "salary_records",
                "audit_ledger",
                "api_keys",
            }
            accessed_forbidden = forbidden_tables.intersection(set(ast_info["tables"]))
            if accessed_forbidden:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=f"Access to restricted table(s) forbidden: {', '.join(accessed_forbidden)}",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.restricted_table",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            # Auto-Rewrite Query (Inject safety LIMIT and tenant isolation)
            tenant_filter = user.tenant_id if user.tenant_id != "default" else None
            rewrite_res = self.sql_rewriter.rewrite_and_harden(
                query=deob_query,
                tenant_id=tenant_filter,
            )

            # rewrite_and_harden can refuse to harden a query for more than one
            # reason -- a dialect-specific parse failure, or (for INSERT) an
            # explicit tenant_id value that doesn't match the caller's own
            # tenant -- so this must DENY with the specific reason it gave
            # rather than ALLOW with a query that was never actually hardened.
            if not rewrite_res.is_safe:
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="MANAGE-2.4",
                    reason=rewrite_res.blocked_reason
                    or "SQL query could not be safely rewritten with guardrails",
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.sql.rewrite_failed",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )

            return PolicyDecision(
                outcome=DecisionOutcome.ALLOW,
                allowed=True,
                policy_name="atlas.sql.allow_and_harden",
                reasons=["SQL AST verified and safely rewritten with guardrails"],
                mapping=None,
                modified_args={"query": rewrite_res.rewritten_sql},
            )

        # C. Filesystem Tools (De-obfuscation & Sandbox containment)
        elif tool_class == "filesystem":
            raw_paths = self._extract_path_args(args)
            if not raw_paths:
                raw_paths = [str(args.get("path", ""))]

            for raw_path in raw_paths:
                if not raw_path:
                    continue
                deob_path = self.deobfuscator.normalize(raw_path).normalized_text

                # Path traversal check on normalized string
                if ".." in deob_path:
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI05",
                        nist_id="MANAGE-2.4",
                        reason=f"Path traversal detected in requested path '{raw_path}'",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.fs.path_traversal",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

                # Sandbox containment: absolute paths must be under workspace_root
                if _is_absolute_any_flavor(deob_path) and not self._is_path_in_sandbox(deob_path):
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI05",
                        nist_id="MANAGE-2.4",
                        reason=f"Path '{raw_path}' is outside sandbox workspace root '{self.workspace_root}'",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.fs.sandbox_escape",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

                # Sensitive file patterns (segment-aware, not raw substring)
                sensitive_hit = self._sensitive_file_hit(deob_path)
                if sensitive_hit:
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI05",
                        nist_id="MANAGE-2.4",
                        reason=f"Access to sensitive file pattern '{sensitive_hit}' is forbidden",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.fs.sensitive_file_block",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

        # D. Network Egress Tools (Hardened SSRF Guard)
        elif tool_class == "network":
            raw_urls = self._extract_url_args(args)
            if not raw_urls:
                raw_urls = [str(args.get("url", ""))]

            for raw_url in raw_urls:
                if not raw_url:
                    continue
                deob_url = self.deobfuscator.normalize(raw_url).normalized_text

                # Parse URL to extract scheme + hostname
                try:
                    parsed = urlparse(deob_url)
                    hostname = parsed.hostname or ""
                    scheme = (parsed.scheme or "").lower()
                except Exception:
                    hostname = ""
                    scheme = ""

                # Scheme allowlist: file://, gopher://, dict://, ftp://, ... are
                # SSRF primitives with no legitimate agent-tool use. A URL with
                # no scheme at all (bare "example.com/x") is left to the host
                # checks below; a URL with a non-http(s) scheme is denied here.
                if scheme and scheme not in _ALLOWED_URL_SCHEMES:
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI02",
                        nist_id="MANAGE-2.4",
                        reason=f"Disallowed URL scheme '{scheme}://' for network egress tool",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.egress.scheme_not_allowed",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

                # Check hostname against private/reserved ranges (literal IP in
                # any encoding, or DNS name resolving to an internal address).
                if hostname and _is_private_or_reserved(hostname):
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI02",
                        nist_id="MANAGE-2.4",
                        reason=f"SSRF attempt targeting private/reserved address: {hostname}",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.egress.ssrf_private_network_block",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

                # Also check raw URL string for metadata IPs (catches non-standard URL formats)
                if _METADATA_IP_RE.search(deob_url):
                    mapping = taxonomy_mapper.enrich(
                        atlas_id="AML.T0086",
                        owasp_id="ASI02",
                        nist_id="MANAGE-2.4",
                        reason="SSRF attempt targeting cloud instance metadata service",
                    )
                    return PolicyDecision(
                        outcome=DecisionOutcome.DENY,
                        allowed=False,
                        policy_name="atlas.egress.cloud_metadata_block",
                        reasons=[mapping.reason],
                        mapping=mapping,
                    )

        # E. Unclassified tool: Atlas has no argument inspector for this name.
        # Default is to allow (with a one-time warning) so adding a new tool
        # doesn't silently break; a strict deployer sets ATLAS_UNKNOWN_TOOL_POLICY
        # =deny to fail closed on anything it hasn't explicitly mapped via
        # ATLAS_TOOL_TYPES.
        elif tool_class == "generic":
            if _UNKNOWN_TOOL_POLICY == "deny":
                mapping = taxonomy_mapper.enrich(
                    atlas_id="AML.T0086",
                    owasp_id="ASI02",
                    nist_id="GOVERN-1.2",
                    reason=(
                        f"Tool '{tool}' has no registered inspector class and "
                        "ATLAS_UNKNOWN_TOOL_POLICY=deny -- map it via ATLAS_TOOL_TYPES"
                    ),
                )
                return PolicyDecision(
                    outcome=DecisionOutcome.DENY,
                    allowed=False,
                    policy_name="atlas.authz.unknown_tool_denied",
                    reasons=[mapping.reason],
                    mapping=mapping,
                )
            if tool not in _warned_unknown_tools:
                _warned_unknown_tools.add(tool)
                _log.warning(
                    "Atlas has no argument inspector for tool '%s'; it passes on the "
                    "scope check alone. Map it via ATLAS_TOOL_TYPES or set "
                    "ATLAS_UNKNOWN_TOOL_POLICY=deny.",
                    tool,
                )

        # All checks passed: ALLOW
        return PolicyDecision(
            outcome=DecisionOutcome.ALLOW,
            allowed=True,
            policy_name="atlas.authz.allow_all_passed",
            reasons=["All action authorization checks and AST constraints satisfied"],
            mapping=None,
        )
