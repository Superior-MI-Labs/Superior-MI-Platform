# Delegated authorization — candidate contract (P3a)

Status: design and executable fixture, NOT a runtime authority or persistent schema. Do not expose or integrate until the two-account identity and provider revocation gates in P3A-QUALIFICATION.md are satisfied. No new permission, client, scope, or service is authorized.

## Provider boundary and evidence (2026-12-08)

WorkOS [Connect claims](https://workos.com/docs/authkit/connect/token-claims) describes user-token sid as consent ID, org_id as selected organization and aud as the target resource. AuthKit sid has different semantics. [Connect MCP](https://workos.com/docs/authkit/mcp) documents application disconnect revokes all authorizations for that user/client across organizations/resources; AuthKit session revocation does not revoke Connect authorization. [Token revocation](https://workos.com/docs/reference/workos-connect/revocation) applies to the calling client's refresh-token chain, not all devices. [Introspection](https://workos.com/docs/reference/workos-connect/introspection) is the online token validity check. Refresh tokens have no automatic maximum or idle expiry per [token endpoint](https://workos.com/docs/reference/workos-connect/token). CIMD scopes may require provider coordination. These are documented capabilities, not live proof of consent ID stability or provider propagation latency. Management connector discovery did not expose a Connect consent lifecycle query/mutation by the searched terms; do not infer that WorkOS APIs lack these operations.

Use provider-independent account identity only after approved normalization, but retain exact provider issuer/client/resource/consent binding for each delegation. Never use a Hub session ID as a Connect consent ID or treat a new OAuth authorization as permission renewal. Confirm actual sid behavior across refresh, resource, organization, disconnect/reconnect before final schema.

## Candidate decision contract

For the first narrowly reviewed protected operation, a delegated grant is an explicit association of a verified account (trusted environment + user), registered client, OAuth resource, provider consent binding, personal or organization context, one owner-defined resource identifier, one reviewed operation, and a bounded validity window. A local target additionally identifies the exact installation. No wildcards, inheritance, generic CRUD, or user-controlled principal. The owner still enforces resource authorization and revision/operation semantics; the local Bridge Core still enforces local grants.

Decision order (all necessary):
1. Independent token verification and current provider consent check. Actor context from trusted server boundary only.
2. Exact client/resource registration and account security status, canonical membership/context.
3. Current authoritative grant, exact target and operation, unexpired grant and token, matching consent and principal. A missing or unavailable record denies.
4. Application resource authorization, and for local requests installation possession, active lease and current local capability grant.
5. At protected execution and commit, check again against authoritative state and exact resource revision. A stale decision or cached allow never establishes new authority.

The fixture uses a deliberately small illustrative grant shape and boolean authority evidence to test these rules. These are not HTTP inputs, token claims, API schemas, production authorization decisions or a generic policy engine. Keep authority-specific verification in existing owners. A real service must use trusted results, not caller assertions.

## Lifecycle and consistency

Grant creation is an explicit human-controlled action with independently verified recent authentication as required. No AI-facing grant creation, modification or admin action. Provider authorization can be necessary but insufficient. Create a new grant ID for reauthorization after revocation; never reactivate a revoked ID. Do not widen a grant silently. Start with one exact operation and target; owner-defined resource reference required. Expiry bound is independent from token lifetime; duration chosen with risk evidence, not an indefinite refresh grant.

A revoke operation is idempotent and advances the grant's version once; stale writes cannot resurrect it. Revoking an account/client/workspace/installation affects only the appropriate scope; use transactional state changes and audit records. On integration disconnect, persist platform denial first, attempt provider user/client revocation second, and reconcile retry safely. Provider failure cannot restore a revoked grant. A device removal does not revoke unrelated grants. Expiration and revocation deny future checks; do not claim retroactive undo. Concurrent commit and revoke require an explicit linearization point at the owning service, or a documented bounded risk protocol if across services; a check followed by an unprotected external mutation is insufficient. The fixture does not prove atomic cross-service commit.

## Storage decision (deferred until live identity/consent evidence)

| Option | Decision |
| --- | --- |
| In-memory fixture / single-process state | Only synthetic or nonpersistent pilot. Restart discards all authority; cannot establish durable revocation or restore. |
| Local SQLite on free Render filesystem | Reject for security state: ephemeral across restart/redeploy; separate instances cannot share transactions. |
| Free Render PostgreSQL | Disposable integration qualification only; expires after 30 days, not a durable security authority. No provisioning now. |
| Managed PostgreSQL (existing provider or another reviewed service) | Preferred candidate if durability, transaction/CAS, backups, isolation, network access, retention and recurring cost qualify. No vendor commitment. |
| WorkOS FGA / managed authorization | Evaluate only if owner semantics and consent lifecycle truly fit; must not duplicate resource ACLs or misuse identity metadata as a transactional grant store. |

[Render free service limitations](https://render.com/docs/free) explain ephemeral filesystem and expiring free Postgres. Existing services remain unchanged. Do not add Redis, a message broker, a central domain database, or a separate paid gateway merely for this contract.

Minimum durable authority requirements: unique immutable grant IDs, exact scoped lookups, atomic create/revoke/version checks, transactionally recorded security event, bounded retry/idempotency, fail-closed read failure, deletion/retention rules, restore reconciliation (revoked grants never resurrect), service credentials restricted to intended operations. Derive SQL schema only after provider behavior and real consumer workflow qualify. No security-sensitive token, refresh token or personal profile in grant storage.

## Qualification gates

- P3a real two-account Hub/MCP/extension matching, negative account substitutions, provider active/revoked consent and client/resource/context semantics. Compare consent identifiers privately through approved server boundaries; never publish raw identifiers.
- Synthetic contract tests: missing authority; wrong identity/environment/client/audience/consent/workspace/target/action; invalid window; owner/local grant denial; revocation/expiry between dispatch and commit; stale mutation; unavailable store; new grant ID after revoke.
- Actual persistence tests: concurrent conditional mutation, crash/restart, rollback, outage, restored backup, audit atomicity, and explicit propagation bound. Fixture tests cannot qualify these.
- First consumer must demonstrate a real app-owned resource or exact local echo target; public catalog policy remains independent. No enrollment or remote execution before applicable P3a/P3b gates.

## Disposable PostgreSQL mechanism qualification

The separate CI-only PostgreSQL experiment exercises actual database uniqueness, competing transactions, conditional revoke with atomic event insertion, rollback, stale revision rejection and container restart. Its deliberately generic synthetic records are not an enrollment/grant schema and do not determine provider consent bindings or actual data retention. PostgreSQL 17 is the trial major version, not a production image/version commitment. No hosted database is provisioned. The experiment does not prove restricted production roles, backup restore, host failure recovery, multi-service atomicity, revocation propagation or provider semantics; these remain qualification gates. A restored stale backup must never be treated as an authority until revocation reconciliation is established.

### Recovery and database privilege mechanism

Prefer a conservative restore procedure for the first security store: restore into isolated, non-serving storage and transactionally invalidate every restored active grant/installation before allowing admission; require explicit fresh reauthorization/re-enrollment with new identifiers. A stale backup alone cannot establish current authorization. Compared with a separate always-online revocation ledger this reduces infrastructure and consistency complexity, but sacrifices continuity after recovery and does not recover post-backup audit events. Do not silently resume service, reuse restored active grants, or automatically rebind restored installations. Select final restore procedure only with owner, identity, provider-consent and device-recovery semantics. Preserve audit history separately as required; do not claim no event loss. A live admission/readiness gate and operator-controlled recovery process must be qualified before hosting security records.

The disposable PostgreSQL experiment now takes an actual pre-revocation dump and restores it into a separate database, demonstrates the resurrected active flag, and verifies transactional invalidation of all restored active rows. It also exercises separate actual least-privilege database login roles: read-only projection, restricted conditional-revoke function with non-login non-superuser owner and fixed search path, atomic event, direct mutation/role escalation denial. These are mechanism tests on generic synthetic records; neither the fixture's reader visibility nor its exact-ID revoker is an application authorization policy. Production admission still requires verified scope, per-account ownership, independent provider consent, exact operation checks, protected credential configuration, recovery isolation, and current database reachability. No production schema or additional service has been created.

The concrete enrollment recovery experiment in [ENROLLMENT.md](ENROLLMENT.md) now explicitly distinguishes restored rows from post-backup missing tombstones. Invalidating all restored active records is necessary but not sufficient to reopen the same namespace. Keep restored authority offline until complete history is reconciled or a separately qualified fresh authority generation establishes new identities/approvals. Apply this same constraint to future delegated-grant stores; do not infer that a stale backup is a complete revocation history. No production restore or grant migration is authorized.
