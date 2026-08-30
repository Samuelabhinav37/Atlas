"""
Filesystem-path containment primitives: argument extraction, OS-independent
absolute-path detection, workspace-root sandbox check, and segment-aware
sensitive-file matching.

Pure logic, lifted verbatim out of `PolicyEvaluator` (milestone 1 / PR3) so
the filesystem `PolicyPipeline` pre-stage -- and any future backend that wants
to reason about paths -- can share it without importing the evaluator.
"""

from __future__ import annotations

from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

# Argument key names that might carry a filesystem path.
PATH_ARG_KEYS = {"path", "filepath", "filename", "file", "src", "dest", "destination", "source", "target"}

# Sensitive files an agent tool must never read or write, matched on whole path
# segments (not raw substring) so `reports/passwder_list.txt` does not trip the
# `passwd` rule.
SENSITIVE_FILE_PATTERNS = [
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


def extract_path_args(args: dict[str, Any]) -> list[str]:
    """Return every path-like argument value from an argument dict."""
    paths = []
    for key in PATH_ARG_KEYS:
        val = args.get(key)
        if val:
            paths.append(str(val))
    return paths


def is_absolute_any_flavor(path_str: str) -> bool:
    """Detect whether a path string is absolute in either POSIX or Windows syntax.

    Deliberately independent of the host OS: a Windows-style path like
    'C:\\Windows\\System32' must be recognized as absolute even when Atlas runs on
    Linux, and a POSIX path like '/etc/passwd' must be recognized as absolute even
    when Atlas runs on Windows.
    """
    return PureWindowsPath(path_str).is_absolute() or PurePosixPath(path_str).is_absolute()


def sensitive_file_hit(deob_path: str) -> str | None:
    """Return the sensitive-file pattern a path hits, or None.

    Matches on whole path segments rather than raw substring, so
    `reports/passwder_list.txt` no longer trips the `passwd` rule while
    `/etc/passwd`, `~/.ssh/id_rsa`, and `prod.env` (segment ends with the
    dotfile name) still do. Multi-component patterns like `.aws/credentials`
    are matched as a slash-delimited path fragment.
    """
    lowered = deob_path.lower().replace("\\", "/")
    segments = [s for s in lowered.split("/") if s]
    for pattern in SENSITIVE_FILE_PATTERNS:
        if "/" in pattern:
            if lowered == pattern or lowered.endswith("/" + pattern) or ("/" + pattern + "/") in lowered:
                return pattern
            continue
        for seg in segments:
            if seg == pattern or (pattern.startswith(".") and seg.endswith(pattern)):
                return pattern
    return None


class PathSandbox:
    """Workspace-root containment check for a single deployment root."""

    def __init__(self, workspace_root: str) -> None:
        self.workspace_root = workspace_root

    def is_within(self, path_str: str) -> bool:
        """True if `path_str` is contained within the workspace root.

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
