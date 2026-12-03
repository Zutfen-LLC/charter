# PP10 — synthetic protected-matter membership

Scope: #67 (part of #33), covering [ADR 0002](adr/0002-protected-matter-access.md) P01 and the membership portions of P02 and P09. This is a disposable fixture, not a customer or production profile. The predecessor is #66 at `10cc0d0ee3524447e3c1f72f89943d0b30e3bc65`; its existing hold-to-inspection path remains available and independent.

## Authority and release boundary

A trusted fixture owner installs immutable protected designations and membership policy by tenant, project and matter. An absent designation, stale project-to-matter mapping, or unresolved appointment fails closed. Each project has a named sponsor set, an independent records-owner set, optional scoped tenant-admin revokers, and a finite lifetime ceiling. A sponsor may propose; only a configured current owner who is neither the proposer nor beneficiary may approve. OIDC aliases resolve to the same canonical user before comparison. A configured admin revoker must still possess the live tenant-admin role. Neither a role nor a legacy `project_members` row grants access to this projection.

The immutable proposal binds the canonical subject, tenant, project, matter, one operation, purpose, lifetime and the applicable mapping and account generations. Approval requires the request ID and the exact server-computed intent digest. The approved grant is the current project membership entry for this synthetic profile: it is distinct from the request and never projected onto the legacy roster. A matching active beneficiary, current mapping, proposer and approver authority, live unrevoked grant ID, and exact operation are all needed. New authority requires a fresh proposal and a new grant ID; approval retry while still live returns the original receipt, never a replacement. Revocation is one-way and idempotent, and disables only the named grant. A disable/re-enable or matter remap does not restore old authority, even if nobody reads in between.

All four operations take the existing synthetic tenant-row fence. Disablement and mapping changes in the membership profile take the same fence and advance a durable generation. For a read, the transaction selects the bounded fixture projection, stages its attributable audit, checks expiry again, and commits before exposing the response. If revocation commits first, the subsequent read refuses. If the read decision commits first, the audit records that order; this does not recall bytes or guarantee when the client receives them. A failed, suppressed or uncommitted required audit releases no content and does not leave a new grant. Scoped refusals use a closed reason vocabulary without request IDs, grant IDs, purpose or content. Unattributed or foreign lookups receive no scoped audit. For a known scoped caller, a non-disclosing refusal is 404; missing/unavailable audit or fixture data is a sanitized 503. Authentication failures follow the existing OIDC behavior.

## Fixture surface

The synthetic-only constructor admits `pp10-synthetic-membership` only with migration 0016, the existing inspection seed, and exact effective ACLs for the separate records and read-only identity logins. The `pp10-synthetic-inspection` profile keeps its former routes and privileges. Neither ordinary nor historical runtime mounts these routes. The fixture exposes only:

| Method and path (under `/v1/synthetic/membership`) | Purpose |
| --- | --- |
| `POST /requests` | Propose one `read` or `summary` operation; returns `request_id` and `intent_digest`. |
| `POST /requests/{id}/approve` | Approve the exact `intent_digest`; returns `grant_id` and `expires_at`. |
| `POST /grants/{id}/revoke` | Qualified scoped revocation; no content returned. |
| `GET /projects/{project}/grants/{id}/{operation}` | One fixed test document. `summary` returns title only; `read` returns title and body. No listing, search, download, model dispatch or arbitrary content selectors. |

The platform fabricates neither organizational policy nor second-actor authority. Migration 0016 grants no existing role access to the new relations and backfills no authority. The fixture bootstrap grants the admitted records login read-only access to policy and fixture documents, SELECT and INSERT on requests and grants, INSERT on audit, and UPDATE on `revoked_at` only. The login cannot provision policy or edit a proposal or signed-off scope. Separate PostgreSQL triggers defend immutable rows and one-way revocation; ordinary workspace/evidence and identity logins have no DML on these relations and cannot read fixture documents. The synthetic records service remains a trusted mediator of human authority, and its credential can directly read the fixture document table. This does not qualify a compromised records process/login or privileged database/storage custodians.

## Coverage and limits

| Evidence | Required test |
| --- | --- |
| P01: exact scope, digest and independent owner; aliases, admin-only/self/foreign/wrong/unclassified denials; ordinary membership positive control | `TestSyntheticProtectedMembershipHTTP`, `TestSyntheticProtectedMembershipTenantAndPersistence` |
| PostgreSQL credential confinement and one-way revocation, distinct second organization and cap | `TestSyntheticProtectedMembershipTenantAndPersistence`, `TestSyntheticProtectedMembershipExactPredecessor` |
| P02: scoped revocation, unrelated scope retained, non-resurrection and expiry | `TestSyntheticProtectedMembershipHTTP`, `TestSyntheticProtectedMembershipStaleAuthority` |
| P09: both forced orders at the real HTTP/PostgreSQL release boundary, observed blocker chain and committed audit order | `TestSyntheticProtectedMembershipRevocationOrder` |
| Attributable content-free decisions and no applied grant or release on audit failure | `TestSyntheticProtectedMembershipRequiredAudit`, `TestSyntheticProtectedMembershipStaleAuthority` |
| #66: distinct grant types cannot substitute; exact inspection bytes and hold/epoch/claim rows unchanged by membership revocation | `TestSyntheticProtectedMembershipPreservesInspection` and unchanged synthetic inspection tests |
| Additive install from the exact 0001–0015 migration chain, prior rows and relation ACLs preserved, second application is a no-op | `TestSyntheticProtectedMembershipExactPredecessor` |

Unqualified: live policy editing/appointment and delegation lifecycle, mixed-version production rollout or rollback, stale backup/restore, arbitrary cached/saved results (there is no server cache or saved result route here), real workspace/search/model ingress, broader ordinary workspace RBAC and service/runtime credential boundaries under RC4, native storage custody or repair, hold weakening, metadata/audit read projections, export and disposal. No production/customer data or changes to physical storage. This slice does not accept PP10 or RC4 in full.
