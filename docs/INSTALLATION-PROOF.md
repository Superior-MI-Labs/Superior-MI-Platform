# Installation possession proof boundary (P3a)

Status: exact extraction of qualified internal proof primitive; no route, enrollment, device registry or transport enabled. Source and original tests are pinned in packages/identity/proof-provenance.json.

The gateway issues exact compact JWS signing input (ES256, P-256 public-only JWK, RFC 7638 thumbprint, fixed HTTPS /companion resource, random one-use challenge, purpose enroll/connect, bounded expiry). Browser signs only this reviewed challenge using the expected nonextractable local key. Existing primitive atomically consumes a known challenge instance before asynchronous signature verification, rejects tampering/replay/expiry/revocation and returns proof receipt only. JOSE retains responsibility for cryptographic verification. Proof possession is not user approval, account authentication, device attestation or a grant.

## Ownership and next gates

- Platform owns proof primitive; gateway host owns verified account/installation/approval association and current challenge authority. The process-local primitive cannot enforce cross-instance atomicity or persistent enrollment. Restart invalidates outstanding challenges. Do not derive authority from caller-provided subject, key or installation ID.
- Browser Extension owns its local key generation/storage, sign-only policy, user-controlled selection and Bridge Core. Nonextractable WebCrypto keys are not hardware attestation; qualify actual Chromium/Vivaldi persistence, worker restart, browser profile isolation, key loss/reset and rotation. No generic signing capability, private key export or sync.
- Enrollment association requires fresh independently verified account, exact selected installation, explicit approval, proof and atomic durable commit. Revalidate provider consent and membership at redemption; revoke pending challenges on account switch, removal or disconnect. Same key across accounts cannot silently transfer ownership; define reviewed recovery before deployment.
- Connect proof uses an already enrolled key; no implicit enrollment. Verify current account, enrollment, consent, lease policy and proof; issue a separate short-lived single-use ticket only after all gates. Existing gateway admission and extension-local grant remain separate.
- Real cross-client account and consent qualification is still blocked on operator participation. Existing Extension #42 account session lifecycle is independently owned; do not modify it or introduce another browser authentication flow. Next design a minimal browser signer against the exact server contract and independently qualify it in a non-network fixture before integration.

No new WorkOS settings, hosted endpoints, persistent schema, runtime grants or infrastructure are authorized by this extraction.

## Cross-repository candidate qualification

Browser-Extension [PR #39](https://github.com/Superior-MI-Labs/Browser-Extension/pull/39) already implements the offline signer. Do not create a second signer. The Platform interoperability experiment pins exact candidate commit `3a7a1da60c51a6e394dee38990155e18a303f476` and SDK blob `393b42a57aea1e581b3e95689126c409829778a7`; CI checks out and imports the real module under Node WebCrypto against the actual Platform JOSE verifier. The test covers both purposes, key and audience substitution, tampering, replay, single use, expiry, revocation and close. This is not installed-browser, storage, worker lifecycle, account binding or enrollment evidence. #39 must be reconciled with current extension main and #42 by its owning development track. The test is outside the published package and does not change runtime code.

### Updated persistent-key candidate

Extension #39 reconciled with current main at `959d993e9ddf0fe833bd252c17f5595f5eef988c`; reviewed signer blob `6034448e2428a888c268dbcdbacb19868c784f3c`. The existing signer now supports validated restoration of a nonextractable P-256 key pair and snapshots the issued signing input/deadline before asynchronous signing. Pin these exact bytes for the six interoperability tests (including mutable challenge regression). The candidate IndexedDB store is isolated from the production extension, and its own installed MV3 fixture checks browser restart/profile isolation, concurrent creation and explicit generation-bound reset. No claim of browser persistence qualification until that CI passes. Local reset does not revoke remote enrollment or an already loaded signer; the future worker owner must close/cancel and coordinate durable revocation before replacement. No account or enrollment route enabled.

The [candidate enrollment and revocation lifecycle](ENROLLMENT.md) specifies how to compose this proof with authoritative account/approval state and conditional enrollment commit. No runtime route or storage is enabled.

Extension #42 merged at `b7dae9266d4ce9186c5c8221b57fc6cb3aea763e`; CI now pins that released main commit (unchanged signer blob) and the actual companion-session SDK blob `3ee4c23dbd4ff8941761f0c5c326198ab85a4f8d` for the enrollment-to-connection composition experiment. Installed MV3 persistence and full synthetic-provider browser regression passed separately; no actual enrollment or remote connection enabled.

Extension v0.4.21 merged at `9fd8c1042697f6645cdc44f6ecfa2284c1fbfc74` and published; the CI pin advances after independent exact parity checks for both signer and companion SDK blobs. This release changes account feedback, not cryptographic or connection behavior.
