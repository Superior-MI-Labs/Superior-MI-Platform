# Agent onboarding

Read the organization [Constitution](https://github.com/Superior-MI-Labs/.github/blob/main/docs/architecture/CONSTITUTION.md), [ADR 001](https://github.com/Superior-MI-Labs/.github/blob/main/docs/architecture/ADR-001-platform-capabilities.md), [release program](https://github.com/Superior-MI-Labs/.github/blob/main/docs/architecture/PLATFORM-RELEASE-PROGRAM.md), then local ARCHITECTURE, IDENTITY-SECURITY, THREAT-MODEL and MIGRATION. Coordinate via organization issue #2; claim nonoverlapping work before changes.

The operator approved a shared Platform repository. This is a proposed refinement of the organization architecture, not a replacement or new task tracker. Current plugin and extension owners retain production authority until a coordinated migration is qualified. No parallel runtime or grant store; do not change active WorkOS settings, secrets, production or deployment budgets as incidental work. Keep exact pins and pass/fail evidence; distinguish fixture, CI, staging, deployment and user acceptance.

No email-based identity joins, caller-supplied principals, token passthrough, generic executors, automatic local uploads or remote capability grants from account login. No secrets, tokens, user subjects, installation IDs or production account records in public repository. Public Pages is documentation only.

Run node --test packages/gateway-core/tests/*.test.mjs; inspect actual integration tests and exact candidate pins before promotion. Changes to auth, consent, storage, network routes and grants require negative tests and live staging qualification, not just a green unit suite.
