# C09 qualification protocol v1

This is an execution contract, not a result. `c09-qualification-matrix-v1.tsv` fixes scenario identities, permitted backends and expected outcomes before candidate qualification. The matrix applies to the integrated pilot; predecessor results do not substitute for a C09 observation. A documented, independent contract review is required before changing any expectation after observing a result. Retain prior matrices and their results additively.

## Traceability

- I1, I2, I3: issue #9 acceptance criteria in issue order.
- D0: pilot boundary that native storage protection must be demonstrated first. D1–D5: `docs/pilot.md` acceptance drill steps in order.
- R1–R4: ADR 0001 §8 write-ahead disclosure, release gate, single terminal event and policy first. PRES: ADR 0001 §§4–7 preserved scope, evidence schema, canonical hashing and hold/retention invariants. The workspace, source fixture, provider fixture, coordination DB, retained object versions and verifier all have separate trust boundaries.

`NATIVE` requires isolated real PostgreSQL and the accepted pinned SeaweedFS 4.55 runtime profile; test-only substitutions may act only at an explicit fault boundary and cannot accrue native physical proof. `OFFLINE` requires a separate process environment with no network connectivity or Charter credentials. `REGRESSION` requires the actual backend of each named predecessor gate; `REVIEW` requires separate evidence in addition to implemented tests. N01 and N02 gate native preservation runs. No actual external inference, provider, Microsoft, or customer data may enter the test.

## Receipt schema

One result per matrix ID and per required variant of a multi-part scenario. The scenario passes only if every required variant passes. Preserve a distinct run and fixture ID for each run, any variant ID, exact candidate commit/tree and binary digests, environment identity, literal command and exit status, run times, independent input/witness sources, expected outcome by matrix column, actual outcome by column, artifact paths relative to the evidence index and SHA-256 for each artifact, and terminal status (`PASS`, `FAIL`, `BLOCKED`, `UNEXERCISED`). A skipped, conditional, stale, unavailable, mis-scoped, vacuous or mocked-in-place-of-native case cannot count as PASS. Missing receipts are UNEXERCISED; failures and blockers are preserved with actual observed facts and disposition. Reconcile membership by ID, not by aggregate test count.

For race cases retain both operations' identities, barrier installation and arrival, independent evidence of the contender reaching the adjudicated boundary, winner release, durable chronology and postcondition. A timeout, absence of activity, or two sequential responses is not proof of contention. For disclosure rows retain both the adapter-side attempt observations and durable control-plane events keyed by request/turn and actual route. Classify disclosure separately from output delivery. Exact fixture bytes or their independently computed digest are recorded before capture; compare native exact-version bytes, export object bytes and trusted fixture digest after mutation.

The independent run begins from a clean exact-SHA checkout and uses the public reproduction instructions, fresh environment and synthetic identities, separate evidence root and independently acquired manifest anchor. Its acceptance never derives from the primary operator's receipts alone. Review lanes record the candidate SHA, their own lens, concrete evidence, any remaining gap and its effect on the recommendation. No report or hosted CI result changes the qualified commit identity; post-qualification publication reconciliation belongs in the draft PR and the local evidence record.

The technical recommendation is NO-GO if any mandatory technical row is failed, blocked or unexercised. A technical pilot GO does not establish production readiness or legal sufficiency. Never merge or deploy as part of C09.
