# P3a: managed identity qualification

Status: test design, not executed. Governing decision: organization ADR 001 and release program. This does not add an auth service, user table, endpoint, grant, or public onboarding.

## Provider evidence and limits

WorkOS [AuthKit sessions](https://workos.com/docs/authkit/sessions) identifies sub as WorkOS user ID and client_id as application binding; aud is absent by default. WorkOS [Connect token claims](https://workos.com/docs/authkit/connect/token-claims) identifies user sub as WorkOS user ID under managed AuthKit, but Standalone Connect changes subject semantics. On 2026-12-08 the staging management configuration was read: AuthKit enabled, external login URI absent, CIMD enabled. No credential, ID or user record retained here. Recheck provider config before each live test. A different issuer alone neither proves nor disproves account equivalence.

The Hub uses the AuthKit SDK and supplementary session/subject/client binding; plugin Connect verifier validates signature, resource, client, lifetime and consent via introspection. The current companion verifier uses a distinct client and audience. None may substitute for another verifier. Hub's auth_time does not prove MFA completion (see [WorkOS MFA](https://workos.com/docs/authkit/mfa)). No privileged operations from freshness alone.

## Design options

- Comparing token text, email, or claims in browser/model code is rejected. Untrusted data and exposure risk.
- Correlating provider dashboard sessions and authorization records alone is useful supporting evidence but does not establish the verified subject from the actual request.
- Selected: independently verify the actual Hub, MCP and companion request at their existing server boundaries and compare against the same expected managed WorkOS user ID obtained from the authoritative provider in a trusted staging test setup. Use exact allowlisted test accounts and match-only receipts; no new token exchange or user identity database. Keep receipt generation outside the authorization predicate, and never use a receipt as a credential.

## Safe execution plan

1. Coordinate Web #10, Plugin #2, Extension #42 and organization #2. Confirm exact deployed source, current environment, issuer/client/resource config and account fixture ownership. Use two consenting controlled staging identities A and B. Keep identifiers and credentials in approved server-side configuration only.
2. Use the existing single-subject allowlist in the hosted plugin. For Hub add a narrowly scoped staging-only qualification hook at the already validated session boundary; reject caller-provided expected subjects and never expose account IDs. Record only finite pass/fail, fixture label, exact deployment revision, and bounded test-run correlation; no tokens, session or consent IDs, PII or reusable fingerprint. Disable hooks outside qualification. Ensure the diagnostic cannot grant access or change auth outcome.
3. Positive A: real Hub sign-in, actual ChatGPT MCP request and actual installed extension account check. Each independently reports verified expected A. Negative B: independently verify the second Hub session; verify that A-bound diagnostic mismatch and Connect allowlist denial are observed. Never infer a positive B Connect identity from a denied request.
4. Positive B: after separately coordinated staging test window, use the existing deployment in diagnostic-only mode with the single expected subject changed to B, rather than broadening public catalog or device access. Repeat actual three client requests; verify A denied by B policy. Restore exact previous staging config and prove original MCP/extension diagnostic operation. An isolated equivalent test environment is acceptable only if its provider/application bindings actually qualify the same design. Do not silently alter active deployment or allowlist. No production changes.
5. Negative matrix: wrong issuer/client/audience or token class, same subject in another environment, distinct account, missing/mismatched org context, expired and revoked Connect consent, revoked Hub session after refresh boundary, account switch and late callback. Synthetic tests first; live negatives only under controlled operator-authorized conditions. No shared account/subject values in issue comments.
6. Record only test categories, pass/fail, source/deployment hashes, time, and redacted failure codes. Remove temporary hooks/config after test. Cross-client identity is not authorization for domain data or device enrollment. P3a also requires grant/consent lifecycle and membership qualification before P3b.

## Lifecycle requirements

[WorkOS MCP](https://workos.com/docs/authkit/mcp) documents that Connect authorizations and refresh tokens are independent of AuthKit session expiry, and user/client-wide revocation is broader than a single device. Keep platform grants bounded and separately revocable. Use authoritative online consent checks for protected Connect operations; enforce app permissions and membership separately. Design durable grant storage after proving identity and revocation granularity; do not implement a duplicate OAuth server. No new production scopes, permissions or credentials in this procedure.

## Temporary evidence observer contract

Package export `@superior-mi/platform/identity/qualification` is a passive observer, called only after a successful independent verifier. A server-configured run label (`p3a-a-` or `p3a-b-` followed by 16 lowercase hex characters), absolute expiry in epoch milliseconds (13 digits, at most 30 minutes from observer creation), expected WorkOS user ID and explicitly pinned staging boundary activate it. It emits at most one match and one mismatch per process/channel/observer instance, no raw identity, no token and no response changes. Wrong/expired configuration is inert. Log sink failure is swallowed. Receipts are not proofs of client authenticity by themselves; correlate with independently verified service deployment and actual operator actions. Remove configuration and temporary instrumentation after qualification.

## Operator preflight (before activating the bounded window)

Confirm existing staging account A can sign into the hosted Hub, run the extension's account check, and use the already connected MCP integration. Confirm a second consenting controlled test account B is available; do not replace the active allowlist or disconnect A during preflight. Do not request or publish passwords, login codes, credentials, raw subject IDs or token/session contents. These checks are not cross-client identity proof. Arrange the time-limited server-configured match window only when the operator is available; record exact live revisions, redacted outcomes, and restore/disable temporary configuration. B tests require a separate coordinated window and restoration of A.
