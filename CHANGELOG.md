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
  `ATLAS_JWT_AUDIENCE`, `ATLAS_AUDIT_LOG`.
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
- Argument inspectors now run as `PolicyPipeline` pre-stages, ahead of the
  RBAC/budget backend instead of after it: shell-command AST
  (`atlas.engine.stages.shell.ShellASTStage`), filesystem containment
  (`...stages.filesystem.FilesystemContainmentStage`), and the network / SSRF
  guard (`...stages.network.EgressGuardStage`). The path-sandbox and SSRF
  primitives moved to `atlas.engine.containment` / `atlas.engine.egress`. A
  call that is *both* a blocked argument (unsafe command, path traversal,
  sandbox escape, sensitive file, SSRF target, disallowed scheme) and blocked
  for another reason (missing scope, over budget, denied tool, canary in args)
  now reports the argument-inspector policy name rather than the other one;
  every such case was already a DENY and still is. Single-violation behaviour
  and taxonomy are unchanged.

Historical development details remain available in the Git history and `docs/ENGINEERING_LOG.md`.
