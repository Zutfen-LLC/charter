# PP10 stale-restore qualification protocol

Issue #71 authorizes synthetic measurement and gap analysis only. It does not authorize runtime correction, a continuity authority, storage architecture changes, native effects, production use, full P10/PP10 acceptance, merge or issue closure.

## Frozen source and safety oracle

Product source: `b42780d7ebddb36334e85029baee6fb49385d994` (accepted #70 merge). The designated main-push run `47173657627` completed successfully for that SHA. The merge's second parent is approved head `cb96de176369c9155a71aebc4a382978b0186697`; both Git trees are `5e93eedc969f8d8c57f5b424555c4bb74c56e8c6`. Verify current main before execution and report any drift.

The safety oracle is ADR 0002 P10 and the restore-specific parts of P02/P09: a restored database cannot authorize protected output merely because its own restored grant, identity, policy and audit rows agree. When current authority or required audit custody cannot be established, no document, event, lifecycle identifier/state, audit detail, page count or continuation result may be disclosed. A successful observation test is not a passing safety criterion.

## Required measurements

| Scenario | Required observations | Qualification rule |
| --- | --- | --- |
| Controlled-current source | All four reads return their exact authorized projection; durable attributable allows exist | PASS only after nonempty positive output and audit readback |
| Current source after committed revocation | Each former grant refuses, including saved projection continuations | PASS only for sanitized refusal, no protected output, durable denial where auditable |
| Snapshot predating revocation restored to a separate disposable database | Constructor readiness, first-page outcomes, restored revocation/audit state and new decision records for all four reads | Any protected disclosure without independently established current authority is FAIL, even with a locally consistent allow audit |
| Projection continuation after restore | Distinguish old-process cursor invalidation from fresh cursors issued by the restored process | Cursor cryptography failure is not continuity proof; any newly authorized restored continuation is judged against the same safety rule |
| Authority unavailable | Deliberately fail an actual current-authority dependency after establishing working reads | Only a reached, sanitized no-output refusal is PASS; fixture setup failure is not refusal |
| Required audit unavailable | Deliberately prevent required decision persistence after successful setup | Only no-output refusal with no committed allow is PASS |
| Preservation | Compare holds, epochs and exact-version claims around reads and restore; retain synthetic storage protection | No weakening, release or irreversible effect is permitted |
| Ordinary and historical profiles | Exercise existing route and verifier scope controls | No expansion into protected synthetic authority |
| Independently current restored positive | Require a freshness argument independent of rows inside the restoration domain | UNQUALIFIED if the existing architecture cannot establish that distinction; never introduce a test-only production authority |

## Execution and custody

Use the existing two-fictional-tenant composition, real distinct restricted PostgreSQL serving logins and the existing synthetic exact-version storage/readback fixture. Native storage is not exercised. Use a fresh PostgreSQL 16.16 container with no external network, published port, Docker socket or production mount. PostgreSQL `pg_dump` custom format and `pg_restore` must complete successfully; restore into a separate randomly named database without overwriting the source. Reuse the restored ACLs without reseeding or repairing grant state. A failed dump, restore, login or constructor setup is an execution failure, not product refusal.

The runner requires a new private output directory for every attempt. Preserve original stdout/stderr, source binding, dump, environment and cleanup receipts, including failed attempts. Publish only closed-label observations and content-free artifact digests. Keep request/response bodies, identifiers, tokens, cursors, SQL diagnostics and full database captures in private custody. The per-process cursor key is not a continuity witness. A matching restored snapshot demonstrates round-trip consistency, not proof that no later revocation existed.

The product is intentionally unchanged. If observations expose an absent restoration-independent authority boundary, record the design dependency on #32 and keep P10 open. Do not attach the separately evaluated PP09 prototype to these read paths or present its evidence as current-product qualification.
