# PP10 — protected-profile evidence inspection grants (GL-a)

Refs [#33](https://github.com/Zutfen-LLC/charter/issues/33), ADR 0002
(P02/P03/P06/P09/P11 inspection parts). This document describes the ordinary
`charter serve` protected profile implemented by migration
`0026_inspection_grants.sql`. It does not change the synthetic PP10 profile,
protected workspace membership (P01), metadata/audit grants (P05), hold
weakening (P04), export (P07) or disposal (P08). There is no customer or
production deployment of this slice; fixtures are synthetic.

## Model

Preservation and permission to see content stay separate. Placing or
expanding a hold needs only a records officer with preserve authority and
commits immediately, with no approver. Content inspection needs a separate,
finite, independently approved grant:

- **Protected profile (per tenant, off by default).** A row in
  `tenant_protected_profile` (written only by the schema-owner credential)
  makes the tenant protected. In a protected tenant the legacy content
  routes refuse exactly like an unauthorized grant (404) and write a deny
  decision. Unmapped projects are protected. In a non-protected tenant the
  legacy routes keep working under the D-GL-4 hardening below.
- **Policy (per tenant+project, append-only, owner-provisioned).** One live
  row in `matter_inspection_policies` per tenant+project:
  `max_lifetime_seconds > 0` (no default; missing/invalid refuses) and
  optional `escalation_text`. Ending a policy (`ended_at` NULL → set) kills
  every grant bound to it permanently.
- **Appointments (per tenant+project, append-only).** `matter_appointments`
  rows of kind `sponsor` (the user must also hold the `records_officer`
  role), `owner`, or `reviewer`, held by named users. Ending an
  appointment kills every grant bound to that appointment id. Recreating
  an appointment never revives an old grant.
- **Request.** A sponsor (active `records_officer` with a live sponsor
  appointment) names a reviewer (live reviewer appointment, distinct from
  the sponsor), 1–100 turns of one project+matter, a purpose and a
  lifetime ≤ the policy maximum. If no live owner appointment distinct
  from sponsor and reviewer exists, no request is created; the response
  carries the policy's escalation text or `no escalation path configured`.
  The server computes `intent_digest` over tenant, project, matter, sorted
  turns, sponsor, reviewer, purpose, lifetime and policy id.
- **Approval.** A live owner (distinct canonical user from sponsor and
  reviewer, authority generation current) approves the exact digest. The
  grant's `approved_at` is the database clock at approval; `expires_at` is
  `approved_at + min(requested lifetime, policy maximum)`. One grant per
  request; approving again with the same digest returns the same receipt.
  There is no renewal endpoint.
- **Use.** Only the named reviewer may read, under the tenant row fence in
  one transaction: grant not revoked, DB-clock now < expiry, sponsor /
  reviewer / approver still active with the authority generation bound at
  request/approval time, bound appointments and policy not ended, project
  still mapped to the matter, turn in the grant, item not
  purging/disposed/tombstoned, an **effective** hold covering the item,
  and (for objects) the object referenced by that turn's events. The
  decision row commits before any bytes are loaded or sent; a failed
  decision append releases nothing (sanitized 503).
- **Revocation.** A live owner for the project, or the request's sponsor,
  revokes immediately (idempotent). Revoke and use serialize on the tenant
  fence: whichever commits first wins, and a use that committed its allow
  decision first is recorded as delivered before the revocation.
- **Non-revival.** Disabling and re-enabling a sponsor, reviewer or
  approver increments `users.authority_generation` (0026 trigger), so
  generations bound in requests/grants no longer match. Ending and
  recreating appointments or policies, remapping a project, or turning the
  profile off and on never revives a grant; a fresh request and approval
  create a fresh grant id.

## Legacy hardening (both modes, D-GL-4)

Independently of the profile, every legacy content release now requires:
an **effective** hold covering the item (pending/failed holds still fence
disposal immediately but never authorize content), and for objects a
reference from that turn's events. Every release (allow or attributable
deny) appends a row to `inspection_decisions` in the same transaction
that precedes sending bytes. Hold placement, lifecycle metadata, export
and purge behavior are unchanged.

## Decisions ledger

`inspection_decisions` is INSERT-only for the records credential
(UPDATE/DELETE/TRUNCATE refused by trigger): tenant, actor, project,
matter, operation (`request`, `approve`, `revoke`, `use_events`,
`use_object`, `legacy_events`, `legacy_object`), outcome
(`allow`/`deny`/`unknown`), closed reason-class vocabulary, and optional
request/grant/turn/object bindings. It never records purpose text, content
bytes, or caller-supplied strings. Unknown/foreign/unauthorized grant
access returns one 404; unavailable authority or a failed decision append
is a sanitized 503. Content responses carry `Cache-Control: no-store`.

## API

All routes require the standard Bearer authentication. Grant-management
routes carry no role wrapper: the service enforces appointments (a named
reviewer need not hold `records_officer`).

| Route | Caller | Success |
| --- | --- | --- |
| `POST /v1/inspection/requests` | sponsor | 201 `{request_id, intent_digest}`; 200 `{escalation}` when no eligible owner (no request created) |
| `POST /v1/inspection/requests/{id}/approve` | distinct live owner, exact `intent_digest` | 201 `{grant_id, expires_at}` (retry returns same receipt) |
| `POST /v1/inspection/grants/{id}/revoke` | live owner or request sponsor | 204 (idempotent) |
| `GET /v1/inspection/grants/{id}/events/{turn}` | named reviewer only | 200 `{events}` |
| `GET /v1/inspection/grants/{id}/objects/{turn}/{sha}` | named reviewer only, referenced objects only | 200 bytes |
| `GET /v1/retention/items/{turn}/events` (legacy) | records officer | 200 non-protected + effective hold; 404 protected |
| `GET /v1/retention/items/{turn}/objects/{sha}` (legacy) | records officer | as above, referenced objects only |
| `GET /v1/me` | any authenticated user | includes `protected_tenant` boolean |

Request body: `{"project_id","matter_id","reviewer_id","purpose","turn_ids":[…],"lifetime_seconds"}`.
Approve body: `{"intent_digest":"<hex>"}` (echoed from the request receipt).

## Provisioning (schema-owner credential, out of band)

There is no HTTP policy editing. Throwaway fixture values only:

```sql
-- Enable the protected profile for one tenant (owner credential only):
INSERT INTO tenant_protected_profile(tenant_id, enabled_by)
VALUES ('<tenant-id>', '<schema-owner-provisioned-user-id>');

-- Per-project policy (finite maximum is mandatory; no default):
INSERT INTO matter_inspection_policies(tenant_id, project_id, max_lifetime_seconds, escalation_text)
VALUES ('<tenant-id>', '<project-id>', 14400, 'records desk');

-- Appointments (sponsor must also hold the records_officer tenant role):
INSERT INTO matter_appointments(tenant_id, project_id, user_id, kind)
VALUES ('<tenant-id>', '<project-id>', '<sponsor-user-id>', 'sponsor'),
       ('<tenant-id>', '<project-id>', '<owner-user-id>',   'owner'),
       ('<tenant-id>', '<project-id>', '<reviewer-user-id>','reviewer');

-- End a policy or appointment (permanent; recreating never revives grants):
UPDATE matter_inspection_policies SET ended_at = clock_timestamp() WHERE id = '<policy-id>';
UPDATE matter_appointments SET ended_at = clock_timestamp() WHERE id = '<appointment-id>';
```

## Credentials

Only `charter_records_app` may write the ledger: SELECT on
profile/policies/appointments; column INSERT on requests/grants/decisions;
`UPDATE(revoked_at, revoked_by)` on grants only. `charter_workspace_app`
holds no privilege on any new table (not even SELECT). Startup
(`CheckRecordsRuntime` / `CheckWorkspaceRuntime`) refuses any other ACL,
and any missing/disabled/SECURITY DEFINER/unpinned guard trigger from
0026. Guard functions are plain invoker functions with
`search_path = pg_catalog, pg_temp`; there are no views, foreign tables,
rules or SECURITY DEFINER functions.

## Rollback

Turning the protected profile off is owner SQL and stops the legacy
refusal; it never revives a grant (grants stay bound to generations,
appointments and policies):

```sql
DELETE FROM tenant_protected_profile WHERE tenant_id = '<tenant-id>';
```

Tables, rows and decisions are retained, and turning the profile off
never revives a grant. Note the binary pairing: 0026 is operator-gated
because an older binary refuses to serve on a 0026 database by design
(its exact-ACL startup audit rejects the new grants — see
[UPGRADING.md](../UPGRADING.md#0026_inspection_grants)). Rolling the
binary back across 0026 therefore means the old binary will not start
at all; operators must not roll back a protected tenant to a pre-0026
binary and treat that as a policy decision.

## Residual risk

- The schema-owner credential can provision/end policies and appointments
  and enable/disable profiles; that is a deliberate, documented trust
  boundary, exercised only out of band.
- A use that commits its allow decision before a concurrent revocation is
  served and recorded as such; bytes already delivered cannot be recalled
  (ADR 0002 P09 ordering is recorded, not rewritten).
- Decision rows bind actor/grant/turn/object but, by design, never content;
  delivery of bytes after the decision commit is the handler's, and a
  backend load failure after an allow decision surfaces as an unavailable
  error with the allow decision already committed.
- Profile-off rollback returns the tenant to the hardened legacy model,
  not to pre-GL-a behavior.
