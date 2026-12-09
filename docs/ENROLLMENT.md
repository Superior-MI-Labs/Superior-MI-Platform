# Device enrollment and revocation — candidate lifecycle

Design experiment, not a deployed endpoint, schema or grant authority. Requires actual P3a A/B identity/consent evidence and durable authority qualification before real enrollment. Uses the existing Platform installation proof and gateway tickets, not another crypto or session system.

## User experience and ownership

Sign in first. In the trusted extension account UI, the user chooses to register this browser installation, reviews the account/device and intended association, and explicitly approves. The server independently verifies the current account and companion credential, issues a short-lived one-use challenge for the selected public key, and validates possession. A fresh authoritative check and atomic commit establish the association. Registration only identifies this installation. It neither enables an AI integration nor grants local capabilities. The Hub will display and revoke registrations; the extension owns private key storage and local grants. The gateway owns transport tickets/admission and can never grant local capability access.

Public key and immutable enrollment ID are stored by the Platform authority; password, OAuth credentials, private key, app domain state and local grants are not. One key belongs to one installation in one trusted environment. Do not reassign a key between accounts, reuse a revoked enrollment ID or silently restore an old association after reset. A lost/reset key requires deliberate new registration with a new key. A shared browser profile may switch accounts without transferring ownership; old remote state must stop and the user must explicitly remove/re-register as required. Do not erase private keys or domain data on ordinary sign-out.

## Evidence and state transitions

- A pending attempt is bound to exact verified environment/account, companion client/resource/consent, key thumbprint, installation generation and explicit approval generation. Do not derive these from model input. Account/consent/approval changes invalidate pending attempts. Use the existing bounded proof challenge, no duplicate signing protocol.
- At redemption, require the same independently verified context, a current approval and unexpired credential. Consume the challenge before asynchronous proof verification. Recheck the trusted context, approval generation, expiry and enrollment authority after verification, at the conditional commit boundary. A proof receipt is not a reusable authorization.
- Enrollment creates a fresh immutable ID, active version 1. Enforce uniqueness for the environment/key binding, including retired keys under the documented retention policy; collisions fail closed. No automatic reactivation, key reassignment or upsert.
- Device removal atomically marks the enrollment revoked and advances its version, with scoped invalidation of pending proofs, tickets, leases and device-specific delegations. It must not revoke unrelated devices or all provider authorizations. Duplicate revocation is idempotent; stale mutations fail. A revoked registration is never usable to mint a ticket. A local reset alone does not perform remote removal; until coordinated revocation exists, a lost device remains visible and can be removed through the trusted account UI.
- Connect proof is a different purpose, requiring an already active exact enrollment and matching account/key. After successful proof, revalidate consent, account, enrollment version and grant policy before issuing a separate one-use connection ticket. No automatic enrollment through connect. No local grant yet.
- On account lockdown, workspace removal, or integration disconnect, deny affected operations at the appropriate owner; cancel/close affected remote state. Scope and provider consent granularity must be tested, not guessed.

## Persistence and concurrency

Prefer one transactional security authority for platform enrollment and delegated grants, separate from app data ownership. Keep proof challenges and tickets bounded/volatile for a single-instance pilot; restart invalidates them. Never assume independently running processes share a Map. A durable implementation needs unique enrollment/key constraints, conditional active/version checks, atomic revocation plus metadata-only event, scoped permission invalidation, restart/backup reconciliation, and fail-closed unavailability. If cross-service cancellation is asynchronous, commit-time authorization and measured propagation bounds remain mandatory. Do not use a stale restored backup to re-enable revoked devices.

The executable experiment composes the actual shared verifier with a tiny in-memory fixture for authoritative snapshot/conditional commit and revocation. Fixture inputs stand for trusted verification results, not client parameters. It proves expected transitions under simulated authority changes, not real DB atomicity, actual consent propagation, browser worker cancellation or a production enrollment service. No runtime package exports or deployed routes change.

## Qualification sequence

1. Actual A/B Hub/MCP/extension account and consent lifecycle; current provider settings and fixture ownership.
2. Current Extension #39 persistence and #42 account session lifecycle; installed Vivaldi test. Existing account-service owns credentials; future key owner must serialize creation/reset/signing and cancel on account changes. Nonextractable does not mean hardware-backed or resistant to compromised extension code.
3. Conditional durable enrollment/revocation tests using reviewed storage: concurrency, restart, transaction rollback, outage, backup restore and stale revisions. Explicit cost decision before provisioning paid infrastructure.
4. First isolated enrolled echo pilot, exact installation and client binding, no private data or arbitrary execution. Separate consent, enrollment, ticket, local grant and tool authorization.
