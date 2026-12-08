# Superior MI Platform

Shared identity, authorization and device interoperability infrastructure for Superior MI. WorkOS remains the OAuth issuer and identity provider; application owners retain domain authority; the Browser Extension retains local grants.

**Status:** foundation / staging migration candidate. No live service, user grants, credentials, production deployment or public API is established by this repository.

- [Architecture](docs/ARCHITECTURE.md)
- [Identity and security contract](docs/IDENTITY-SECURITY.md)
- [Threat model](docs/THREAT-MODEL.md)
- [Migration and qualification](docs/MIGRATION.md)
- [Agent onboarding](AGENTS.md)
- [Organization coordination](https://github.com/Superior-MI-Labs/.github/issues/2)

The gateway-core candidate is an exact source and test extraction from the existing plugin's single-process echo pilot; it is not an independent production gateway. Run `node --test packages/gateway-core/tests/*.test.mjs` with Node 22+. For all tests, run `npm ci --ignore-scripts` first; the existing installation proof uses pinned JOSE. Gateway-only tests remain dependency-free.

GitHub Pages, if enabled later, will be public documentation only. Never serve authenticated callbacks, tokens or account data from Pages.

## Package consumption (migration candidate)

The root private package `@superior-mi/platform` exposes four gateway subpaths and reviewed identity helpers. No registry publication, install hooks, service startup, or new deployment is required. Consumers pin a full reviewed Git commit via HTTPS; never use a floating branch or tag. `npm pack` distributes only runtime source, README and package metadata. Original regression suites stay with their owning package; consumers retain cross-product integration tests. Do not treat an import as an authentication or device grant. Run `node scripts/verify-package.mjs` to test the installed tarball boundary.

- [Delegated authorization candidate](docs/DELEGATED-AUTHORIZATION.md): executable fixture and storage requirements; no new production authority.
