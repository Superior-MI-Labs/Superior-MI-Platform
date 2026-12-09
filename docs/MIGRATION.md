# Migration and qualification

This is a subtrack of organization P2/P3a/P3b; organization issue #2 is the coordination record. Preserve working staging integrations. No new paid services or production mutations.

## Baselines
| Repository | Inspected main commit |
| --- | --- |
| .github | 16bfe4ed9d9d94d825a7705ef966bf8031a04010 |
| OpenAI-Plugin | 9b44e8a58cf480984a8dfcef02037a13d0517518 |
| Browser-Extension | 388be7e7fa77f86fd8b6e2ea352456bce427dcee |
| Superior-MI-Web | 99ab19ae41d16893dc052e73d3245a3588376f28 |

Plugin public MCP and Hub staging login have live qualification records. Extension v0.4.18 account diagnostic passed with correct resource binding; no enrollment or remote access implied. Existing Extension #42 session lifecycle work must be reconciled before touching extension auth.

## Sequence and exits
1. Foundation: this repo, security draft, threat model, source inventory and exact gateway-core candidate; parity test suite. Organization review/refinement of ADR 001 and release program. No production switch.
2. Extract: verify original and candidate byte parity, dependency/import boundary, exact CI; agree versioned package delivery (no external registry needed initially). Switch plugin to pinned package only after parity and integration tests; remove legacy copy in same migration. Keep service topology unchanged. Roll back to original exact release on failure.
3. P3a identity: compare AuthKit vs Connect issuer/subject semantics; verify same-account across Hub/MCP/extension, distinct-account negative tests, session expiry and consent. Retain staging allowlist until qualified. Define provider authority/membership and grant storage only after evidence.
4. Delegation: durable grant lifecycle, atomic revocation and owner authorization; decide storage after required concurrency, durability, migration/backup and cost analysis. No universal resource ACL or new token issuer. Hub security UI calls actual owners.
5. Enrollment: integrate existing proof module and device lifecycle; secure extension key storage, explicit approval, exact account binding, revocation, restart. Compare bounded polling vs WebSocket under MV3 and hosting constraints. Single-instance pilot only; live echo after all gates.
6. First protected cloud and local workflows: owner-owned resource, explicit revision-bound proposal/commit, negative access tests; no generic executor. Adopt other apps incrementally.
7. Production: separate provider clients/resources/origins, hardened admin/recovery, operational cost and resilience, exact browser/host release proof. Public docs only on Pages; public onboarding remains gated.

## Extraction evidence
`packages/gateway-core/src` and matching tests are byte-for-byte migration candidates from the plugin pin above. All four modules use only Node built-ins. Existing plugin remains canonical runtime; this candidate is not consumed yet. Do not evolve divergent copies. Source pin and per-file blob IDs are recorded in provenance.json. Test failures block promotion. Original and candidate parity must be checked on exact revision; a passing suite does not prove network transport, durable enrollment, proof verification, distributed atomicity, OAuth or real devices.

## Installation proof extraction candidate (P3a)

Gateway-core migration is complete in OpenAI-Plugin #28. This second extraction relocates the existing installation-possession proof primitive and original tests verbatim from Plugin e3dcf3d68de4dcb9276f622df8f5cf424ad17b0c. The existing JOSE dependency is retained at its exact reviewed version; do not replace standard JWS verification with custom cryptography merely to avoid a dependency. Hub remains on its previous package pin until it needs a later version. Current plugin copy is canonical until its dependency pin and source/test deletion qualify together. This does not implement browser key persistence, enrollment, a proof endpoint, durable challenge consumption, or a local grant. See [installation proof boundary](INSTALLATION-PROOF.md).

Plugin #30 migrated the proof module to the shared package. The next candidate gate uses the existing Extension #39 signer, not a replacement; see INSTALLATION-PROOF.md for pinned interoperability evidence. No live enrollment is enabled.

Enrollment now has an explicit [candidate lifecycle](ENROLLMENT.md) and proof-composition experiment; durable authority remains gated on actual account/consent and persistence evidence.
