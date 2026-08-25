# Security Policy

## Reporting Security Issues

Atlas is a runtime security control plane designed to protect AI agent architectures. If you discover a vulnerability in Atlas or any of its policy evaluators, please report it responsibly.

**Do NOT report security vulnerabilities through public GitHub issues.**

Instead, use [GitHub private vulnerability reporting](https://github.com/Samuelabhinav37/Atlas/security/advisories/new). Include the affected version, reproduction steps, expected impact, and any relevant proof of concept. If private reporting is unavailable, contact the repository owner through their published GitHub profile without including sensitive details in the initial message.

### Scope

- Bypass of Policy Decision Point (PEP) AST inspectors.
- Flaws in the SHA-256 cryptographic audit hash-chain verification.
- Indirect prompt injection filter evasion techniques.
- SSRF / Egress guard bypasses.
