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
