# Release Procedure

Atlas does not yet claim a stable production release line. A release candidate should be created only after the following evidence is available:

1. The complete automated test and lint suite passes from a clean checkout.
2. Database migrations are reviewed, checksummed, and exercised against a disposable PostgreSQL instance.
3. Tenant isolation, authorization, replay protection, and audit verification receive explicit regression coverage.
4. Dependencies and container images are reviewed and the resulting artifacts are identified immutably.
5. `README.md`, `SECURITY.md`, and `CHANGELOG.md` reflect the release behavior and remaining limitations.
6. Recovery and rollback steps are tested for the target deployment profile.

Create an annotated tag only from a reviewed default-branch commit. Record the tag, commit, artifact digests, migration set, verification output, and approver in the release notes. Never publish real secrets, tenant data, or audit evidence with release artifacts.
