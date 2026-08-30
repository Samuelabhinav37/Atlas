# Changelog

Notable user-facing changes to Atlas will be recorded here. The project follows the structure of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and intends to use semantic versioning once a stable release line is established.

## Unreleased

### Added

- Contribution and private security-reporting guidance.
- Clearer documentation of development status and production requirements.
- `/v1/chat/completions` is now a real OpenAI-compatible reverse proxy: upstream
  call + PEP evaluation of every model-proposed `tool_call` (requires the
  `chat:completions` scope and `ATLAS_UPSTREAM_API_KEY`).
- Config knobs: `ATLAS_TOOL_TYPES`, `ATLAS_UNKNOWN_TOOL_POLICY`,
  `ATLAS_SESSION_STEP_LIMIT`, `ATLAS_PRINCIPAL_RATE_LIMIT`,
  `ATLAS_PRINCIPAL_RATE_WINDOW_SECONDS`, `ATLAS_MAX_REQUEST_BYTES`,
  `ATLAS_JWT_AUDIENCE`, `ATLAS_AUDIT_LOG`, `ATLAS_POLICY_BACKEND` (only
  `python` is valid so far; OPA/Cedar land later).
- `.dockerignore`.

### Security

- SSRF guard now normalizes decimal/hex/octal/IPv4-mapped-IPv6 IP encodings,
  resolves DNS names and checks every resolved address, and denies non-`http(s)`
  URL schemes.
- Loop/budget control is keyed on the verified principal and backed by a
  per-principal sliding-window rate limit, so rotating `session_id` no longer
  bypasses it.
- `/v1/audit/receipts` is scoped to the caller's tenant unless it holds
  `admin:all` / `audit:read_all`.
- Audit-ledger arguments are secret-redacted before they are hashed and written;
  the ledger append is now safe across worker processes (file lock + tail
  re-read); `verify_ledger` reports missing fields as tampering.
- Tool→inspector mapping is configurable (`ATLAS_TOOL_TYPES`) with an optional
  fail-closed policy for unmapped tool names.
- Request bodies over `ATLAS_MAX_REQUEST_BYTES` are rejected; the de-obfuscator
  truncates inputs over 64 KiB before regex/AST parsing.
- Step-up approve/consume is atomic; JWTs carry and verify an `aud` claim;
  sensitive-file matching is path-segment aware.

### Internal

- Added the `atlas.core` shared-core package: a normalized tool-call IR
  (`NormalizedToolCall` / `NormalizedToolResult` / `TaintLabel`, re-exported from
  `atlas.models`), a caller `Identity` value object, a `PolicyPipeline`, and a
  `PolicyBackend` protocol with `PythonRulesBackend` as the default. The public
  `PolicyEvaluator.evaluate_tool_call` signature and every decision are unchanged
  — it is now a thin facade over the pipeline. First step of the
  universal-control-plane roadmap (`docs/RESEARCH_universal_control_plane.md`).
- The deception traps and argument inspectors now run as `PolicyPipeline`
  pre-stages, in the order `PolicyEvaluator` always ran them: honeypot tool
  trap (`atlas.engine.stages.deception.HoneypotToolTrapStage`), canary-leak
  check (`...deception.CanaryLeakStage`), then shell-command AST
  (`...stages.shell.ShellASTStage`), filesystem containment
  (`...stages.filesystem.FilesystemContainmentStage`), and the network / SSRF
  guard (`...stages.network.EgressGuardStage`). The path-sandbox and SSRF
  primitives moved to `atlas.engine.containment` / `atlas.engine.egress`.
  Deception traps keep their existing precedence over everything. For the
  argument inspectors, a call that is *both* a blocked argument (unsafe
  command, path traversal, sandbox escape, sensitive file, SSRF target,
  disallowed scheme) and blocked for another reason (missing scope, over
  budget, denied tool) now reports the argument-inspector policy name rather
  than the other one; every such case was already a DENY and still is.
  Single-violation behaviour and taxonomy are unchanged. The SQL decoy-table
  honeypot stays with the SQL branch until that moves in a later change.
- The RBAC / budget / goal-drift / step-up / SQL-AST+rewrite / unknown-tool
  rule body moved from `PolicyEvaluator._evaluate_impl` into
  `PythonRulesBackend` (`atlas.backends.python_rules`), the default
  `PolicyBackend`. `classify_tool` and the `ATLAS_TOOL_TYPES` /
  `ATLAS_UNKNOWN_TOOL_POLICY` reads moved to `atlas.engine.tool_classes`
  (re-exported from `atlas.engine.evaluator`). `PolicyEvaluator` is now a
  ~110-line facade: it wires the pipeline and keeps `issue_canary` /
  `set_session_goal`. Swapping the backend changes only the RBAC/ABAC layer;
  the pre-stage argument inspection still runs. No behaviour change; the
  frozen `evaluate_tool_call` signature and every decision are unchanged.
- `atlas.backends.get_backend()` factory selects the `PolicyBackend` from
  `$ATLAS_POLICY_BACKEND` (or the `PolicyEvaluator(policy_backend=...)` arg);
  `python` is the only valid value for now and an unknown name is a hard
  `ValueError`. This completes milestone 1 of the universal-control-plane
  roadmap: a `PolicyPipeline` of transport-independent argument-inspection
  pre-stages in front of a swappable RBAC/ABAC backend.

Historical development details remain available in the Git history and `docs/ENGINEERING_LOG.md`.
