# Threat model and release gates

Assets: account bindings, provider credentials and sessions, delegated grants, installation keys, local files/AI/apps, private cloud resources, receipts and security events. Trust boundaries: browser/web/extension, OAuth provider, AI client, gateway, app API, local Bridge Core, persistence and CI/deployment. Actors include ordinary users, malicious pages, compromised AI sessions, compromised clients/devices, insiders and network attackers.

| Threat | Mitigation / required negative evidence |
| --- | --- |
| Token substitution, confused deputy | Wrong issuer/audience/client/type and resource indicator rejected; no token passthrough |
| Account takeover/linking | Verified stable subject mapping; no email joins; recent authentication, MFA/recovery qualification |
| Login CSRF/code replay | Exact callback, S256/state/nonce as applicable; single-use code; no open redirects |
| AI prompt injection | Deterministic capability/resource policy; no model-provided authority; explicit sensitive approvals |
| Cross-tenant access | Two-account and workspace negative tests; owner permission checks at execution |
| Stolen device/token | Enrollment key proof, bounded leases, revoke, no automatic local grant; test replay and key loss |
| Account switching/shared machine | Invalidate old sessions and grants; no local data reassignment |
| Revocation race | Dispatch and commit revalidation, cancel, late-result rejection, truthful receipt |
| Distributed replay | Current process-local pilot only; atomic durable ticket/lease state required before multiple instances |
| Provider/storage outage | Protected remote deny, bounded expiry, offline local independence |
| Credential/log leakage | Secret scanning, redacted logs, upstream Hub callback logging review, restricted access |
| Privilege escalation | No AI security/admin operations; grant issuer separate from requester; default deny |
| Resource exhaustion | Bounded input, request concurrency, deadlines, quotas and rate limits |
| Supply-chain or deployment compromise | Reviewed pinned source/dependencies, minimal CI permissions, protected environments and rollback |
| Backup/restore resurrection | Test revocation persistence, restore reconciliation, retention and recovery |

Before public onboarding: prove token and session lifecycle with two real staging accounts, cross-client mapping, revoked consent and expiry, device isolation, real browser/gateway reconnect behavior, local grant denial, security incident and recovery drill, secret/log review and explicit production configuration. Synthetic tests are evidence only for exercised code, not live OAuth or device access. Never bypass a gate because a pilot is single-operator.
