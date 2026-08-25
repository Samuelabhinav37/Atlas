# Contributing to Atlas

Atlas accepts focused changes that improve runtime authorization, tenant isolation, auditability, policy evaluation, or documentation.

## Before making a change

1. Read `README.md`, `AGENTS.md`, and the relevant material under `docs/`.
2. Open an issue for substantial interface, policy, storage, or threat-model changes.
3. Keep security decisions explicit. New bypasses, fallback behavior, or trust assumptions must be documented.

## Development workflow

- Work on a dedicated branch.
- Keep commits narrowly scoped and use descriptive commit messages.
- Add or update tests for behavior changes.
- Run the repository’s test and lint commands before submitting a pull request.
- Update documentation whenever configuration, policy semantics, or operational behavior changes.

Pull requests should describe the problem, security impact, chosen design, verification performed, and any remaining risks. Do not include credentials, production audit records, tenant data, or private vulnerability details.

Security vulnerabilities must follow `SECURITY.md` rather than the public issue tracker.
