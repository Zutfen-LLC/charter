# PP10 synthetic protected-matter reads (P05)

This disposable slice implements [ADR 0002 P05](adr/0002-protected-matter-access.md) for two independent read capabilities. It does not implement organization policy editing or authorize protected use. Earlier synthetic inspection and membership continue to use their existing independent grants. Ordinary and retained historical server compositions do not mount these routes.

## Authority and storage

- Trusted fixture setup separately appoints scoped records-officer sponsors and qualified records owners, with a finite maximum lifetime, for an exact tenant/project/matter. The appointment, not a tenant role label, is the source of sponsorship or approval authority. A policy is immutable in this slice. An unresolved or ambiguous project-to-matter mapping refuses access.
- A sponsor names the reader and requests **one** projection, with an exact scope, purpose and lifetime. An active qualified owner other than the sponsor and reader approves the exact request ID and intent digest. Approval starts the finite lifetime on the database clock. Neither tenant administrators nor operators gain read authority from the role alone. The sponsor, reader, approver and matter mapping generations are checked at use; disable/re-enable or remap/restore through the existing fixture authority path cannot revive a stale grant.
- An active qualified owner, or an explicitly appointed scoped revoker who currently holds `tenant_admin`, may revoke. Revocation, reads and authority epoch transitions share the tenant transaction fence. Regrant requires a new request and approval and does not revive the old grant or its cursors. A separately valid grant is unaffected.
- Allow decisions record canonical actor, tenant, exact project/matter, projection, action, request/grant references and an intent digest in the restricted append-only decision table. Attributable refusals use closed reason classes without target IDs, digest or caller text. Unresolved scope and unaffiliated callers receive a uniform not-found response; they cannot cause another matter's audit record to be written. Projection data stays buffered until the decision audit and transaction commit succeed. A final database-clock check after the audit append rolls back an allow if it has expired during preparation. A delivery authorized under the fence may already be in flight when later revocation commits; it cannot be recalled.
- Migration `0017` is additive, provisions no credentials and seeds no authority. The isolated composition requires the existing membership fixture mode and two distinct logins, plus the exact protected-read ACL extension on the records login only. The ordinary workspace, evidence, identity and prior synthetic serving profiles receive no additional rights. The fixture records login is trusted inside the application: the narrow internal audit view provides reduced data to that login, not a database-native per-human authorization boundary. The raw inspection audit source and the new decision ledger are not selectable by that login. This does not qualify a production credential boundary, policy editing or restore across authority history.

## HTTP contract

Under `/v1/synthetic/protected-reads/`, authenticated JSON operations are:

| Method and suffix | Contract |
| --- | --- |
| `POST requests` | `project_id`, `matter_id`, `reader_id`, `projection` (`lifecycle` or `audit`), `purpose`, `lifetime_seconds`. Returns `request_id` and `intent_digest`. |
| `POST requests/{id}/approve` | `intent_digest`. Returns `grant_id` and `expires_at`. |
| `POST grants/{id}/revoke` | Revokes the exact grant. No response body. |
| `GET grants/{id}/lifecycle` | Each row is `{hold_id,state}` from scoped hold records. Optional `state` is `pending`, `effective`, `failed` or `released`. |
| `GET grants/{id}/audit` | Each row is `{action,outcome,at}` from the scoped synthetic inspection decision history. Optional `outcome` is `allow`, `deny` or `unknown`. No audit IDs, actors, reasons, request IDs, digests, or raw details are returned. The separate P05 enforcement ledger is not browsable. |

Both GET paths require `project_id` and `matter_id`. `limit` defaults to 20 and accepts 1–50. `count` is only the number of authorized rows returned on that page (not a matter total). An optional `next_cursor` is bound to the authorized grant, projection, authenticated reader, scope, filter, page length and expiry. The server encrypts the internal ordering key; possession of a cursor is not authority. Keep the original query and add `cursor` to fetch the next page. After a fixture server restart, start from the first page. Pages use ascending keyset order within the current authorized view, not a frozen snapshot; new or changed rows before the key need not appear on a continuation.

Filters cannot add scope or request other fields. The boundaries still apply on each continuation. No secondary hold or audit details route exists. Neither projection releases content, grants another capability, or permits any hold weakening, export or disposal. Error responses contain no rows, count or cursor, and authenticated responses use `Cache-Control: no-store`.
