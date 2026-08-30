"""
Filesystem-path containment as a `PolicyPipeline` pre-stage.

Lifted verbatim out of `PolicyEvaluator._evaluate_impl` section 5.C (milestone
1 / PR3). Runs ahead of the RBAC/budget backend: for a filesystem tool it
de-obfuscates every path-like argument and hard-blocks traversal (`..`),
escapes from the workspace-root sandbox, and reads/writes of sensitive files.
The `PolicyDecision` returned here is identical to the one the old inline
branch produced.
"""

from __future__ import annotations

from collections.abc import Callable

from atlas.core.identity import Identity
from atlas.core.ir import NormalizedToolCall
from atlas.detectors.deobfuscator import RecursiveDeobfuscator
from atlas.engine.containment import (
    PathSandbox,
    extract_path_args,
    is_absolute_any_flavor,
    sensitive_file_hit,
)
from atlas.models import DecisionOutcome, PolicyDecision, SessionState
from atlas.telemetry.mapper import taxonomy_mapper


class FilesystemContainmentStage:
    """Pre-stage: de-obfuscation + sandbox containment for filesystem tools.

    `classifier` and the sandbox are injected so the tool -> class mapping and
    the deployment's workspace root stay owned by `atlas.engine.evaluator`.
    """

    def __init__(
        self,
        sandbox: PathSandbox,
        deobfuscator: RecursiveDeobfuscator,
        classifier: Callable[[str], str],
    ) -> None:
        self._sandbox = sandbox
        self._deobfuscator = deobfuscator
        self._classify = classifier

    def __call__(
        self,
        call: NormalizedToolCall,
        identity: Identity,
        session: SessionState,
    ) -> PolicyDecision | None:
        if self._classify(call.tool_name) != "filesystem":
            return None

        args = call.arguments
        raw_paths = extract_path_args(args)
        if not raw_paths:
            raw_paths = [str(args.get("path", ""))]

        for raw_path in raw_paths:
            if not raw_path:
                continue
            deob_path = self._deobfuscator.normalize(raw_path).normalized_text

            if ".." in deob_path:
                return self._deny(
                    "atlas.fs.path_traversal",
                    f"Path traversal detected in requested path '{raw_path}'",
                )

            if is_absolute_any_flavor(deob_path) and not self._sandbox.is_within(deob_path):
                return self._deny(
                    "atlas.fs.sandbox_escape",
                    f"Path '{raw_path}' is outside sandbox workspace root "
                    f"'{self._sandbox.workspace_root}'",
                )

            sensitive_hit = sensitive_file_hit(deob_path)
            if sensitive_hit:
                return self._deny(
                    "atlas.fs.sensitive_file_block",
                    f"Access to sensitive file pattern '{sensitive_hit}' is forbidden",
                )

        return None

    @staticmethod
    def _deny(policy_name: str, reason: str) -> PolicyDecision:
        mapping = taxonomy_mapper.enrich(
            atlas_id="AML.T0086",
            owasp_id="ASI05",
            nist_id="MANAGE-2.4",
            reason=reason,
        )
        return PolicyDecision(
            outcome=DecisionOutcome.DENY,
            allowed=False,
            policy_name=policy_name,
            reasons=[mapping.reason],
            mapping=mapping,
        )
