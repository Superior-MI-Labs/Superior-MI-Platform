# Platform architecture — foundation decision

Status: operator-approved direction; detailed contracts proposed, not deployed. Organization Constitution/ADR 001 and release program govern; reconcile any conflicting decisions in organization issue #2 before production changes.

## Boundaries
| Owner | Authority |
| --- | --- |
| WorkOS | Authentication, upstream identities, OAuth issuance, consent and provider session lifecycle |
| Platform | Verified account binding (only if needed), platform-level delegated grants, client/resource policy and security lifecycle coordination |
| Gateway (Platform module) | Enrollment, installation key association, leases, admission, transport, correlation and cancellation |
| Hub | Account-facing management and session UI, not an identity or grant authority |
| Application | Resource IDs, workspace/resource authorization, state, revisions and mutations |
| Extension Bridge Core | Local endpoint identities, links, capability grants, local routing and revocation |
| AI adapter | Fixed reviewed projections, validates incoming credential, requests only authorized operations |

Cloud-only and public operations do not require a local gateway or browser extension. Local-only applications retain offline functionality; protected remote calls fail closed. Public catalog resources remain independent. The platform is not a new token issuer, global state graph, generic execution API, identity database or domain database.

## Repository decision
Keeping all platform code inside OpenAI-Plugin couples future clients to one AI adapter. Separate repositories for each security layer would add premature coordination overhead. Use this repository for proven reusable platform implementation, initially with logical package boundaries; hosting can remain on existing deployments. Extract one slice at a time with exact source provenance and parity tests. No empty services or dependency frameworks. Current deployed code stays authoritative until a consumer switches to the pinned package and obsolete copy is removed; a temporary migration candidate is not a second authority.

## Dependency direction
Provider adapter -> normalized verified context -> policy checks -> owner authorization -> operation. Gateway depends on verification and installation/lease authority; cannot create local grants. App APIs never trust client-supplied actor context. Hub UI calls owning authorities. Shared validation cannot itself establish authentication.

Public static sites share an origin and are not independent private security principals. Use separate authenticated origins and host-only cookies where necessary; no broad CORS or wildcard redirects. Custom domains are a future provisioning decision.
