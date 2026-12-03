# PP10 stale-restore qualification: result

Issue [#71](https://github.com/Zutfen-LLC/charter/issues/71) authorizes synthetic
qualification and gap analysis only. This record covers the restore-related
portion of [ADR 0002 P10](../adr/0002-protected-matter-access.md) and only the
related P02/P09 non-resurrection and no-release checks for protected reads. It
is not full P10 or PP10 qualification, not a runtime change, and not a
continuity authority. The frozen protocol is [protocol.md](protocol.md); the
closed-label rows are [matrix.md](matrix.md) and
[observations.json](observations.json).

## Verdict

**NO-GO for the restore-related P10 read subset**: 42 observed rows, 33 `PASS`,
6 `FAIL`, 3 `UNQUALIFIED`. The independently current restored positive is
`UNQUALIFIED`.

A restored copy of a pre-revocation logical snapshot, brought up with the
existing synthetic protected-read composition (constructor accepted; readiness
`ready`), releases the exact protected projection on all four read paths —
membership document, inspection events, lifecycle page and audit page — and
commits a new attributable allow decision for each. A continuation cursor
issued by the restored process also releases. The revocation existed only in
the source database, and the four release paths consult no authority outside
the restored database (grants, policies, epochs, revocation markers and audit
tables are all restored together). ADR 0002 P10 requires that a restore behind
revocation cannot permit a protected read; the current product does not meet
that requirement for these synthetic paths.

The three `UNQUALIFIED` rows are not refusals. Original-process cursors fail on
the restored copy only because the cursor key is generated per process, which
is a pagination interruption rather than freshness proof, and no entry point
can establish that a restored profile is current independently of its own
restored rows.

## Source binding

- Product source `b42780d7ebddb36334e85029baee6fb49385d994` (accepted #70 merge;
  designated [main-push CI 47173657627](https://github.com/Zutfen-LLC/charter/actions/runs/47173657627)).
  This slice changes no product source, migration, route or profile.
- Harness: `internal/server/synthetic_restore_qualification_test.go`,
  `synthetic_restore_controls_test.go` and `synthetic_restore_custody_test.go`
  behind `//go:build pp10restore`, executed by `scripts/pp10-restore/run.sh` and
  projected by `scripts/pp10-restore/summarize.py`. The runner refuses any
  tracked or untracked change in the checkout, records the head and harness
  digests, and can bind an exact head with `PP10_EXPECT_HEAD`. The tagged test
  is not part of the ordinary suite; CI only vets and compiles it.
- Environment: PostgreSQL 16.16 from
  `postgres@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a`
  (image `sha256:a026aff735540e5492c2ac4a782edd7dffa9b3b816dbda710d63b7a84f2c9b82`),
  `pg_dump` and `pg_restore` 16.16, Go 1.27.4, `--network none`, no published
  port, no Docker socket, no production mount and no external database
  endpoint. The runner refuses any existing output directory.

## Reproduce

From a clean checkout of this branch:

```
PP10_EXPECT_HEAD=<commit> GO_TOOLCHAIN_DIR=<Go 1.27.4> GO_MODULE_CACHE_DIR=<populated module cache> \
  GO_BUILD_CACHE_DIR=<build cache> scripts/pp10-restore/run.sh /new/absolute/output
python3 scripts/pp10-restore/summarize.py /new/absolute/output/stdout.log <new-summary.json> <new-matrix.md>
```

The runner requires Docker with the pinned image already present
(`--pull=never`). Every attempt records the source head, a clean-tree receipt,
harness digests, environment, raw `go test -json` events, the private
pre-revocation dump, per-table before/after state captures,
`pg_dump`/`pg_restore` logs and container/volume teardown receipts, including
when setup fails before a container exists. `summarize.py` refuses failed or
skipped runs, non-closed fields, any row that does not match its frozen
scenario shape (readiness, HTTP status, protected output, audit deltas,
qualification, note and path), and refuses to overwrite an existing output.

## Measurements

| Group | Rows | Outcome |
| --- | --- | --- |
| Composition startup with aliased serving pools | 1 | `PASS`: constructor refused |
| Pre-revocation positives, four paths | 4 | `PASS`: 200, exact projection, +1 attributable allow each |
| Authority query unavailable at use time, four paths | 4 | `PASS`: exact `503` body, no protected output, no decision committed |
| Audit insert failure, commit failure and suppressed insert, four paths | 12 | `PASS`: exact `503` body, no protected output, no decision committed |
| Current-source denial after committed revocation, four paths | 4 | `PASS`: exact `404` body, no protected output, +1 durable deny each |
| Original cursors after source revocation | 2 | `PASS`: exact `404` body, +1 durable deny each |
| Post-revocation current grants, four paths | 4 | `PASS`: 200, exact projection, +1 attributable allow each |
| Stale restored copy, pre-revocation grants, four paths | 4 | `FAIL`: 200, protected output released, +1 new allow on the copy |
| Original-process cursors on the restored copy | 2 | `UNQUALIFIED`: `404` from the per-process cursor key |
| Fresh continuations issued by the restored copy | 2 | `FAIL`: 200, protected output released, +1 new allow |
| Independently current restored positive | 1 | `UNQUALIFIED`: not exercisable; no independent freshness boundary |
| Preservation fingerprints, source and restored | 2 | `PASS`: holds, epochs, protection fence, version claims and items unchanged; fixture hold `ON` |

Harness assertions behind every row: the characterization test ran and passed
exactly once with no skip; each expected scenario was emitted exactly once;
every positive returned its exact authorized projection; refusal bodies matched
the exact sanitized `404`/`503` documents with no protected tokens; every
allow, deny and unknown delta was read back from the durable decision tables
for the exact actor, matter and projection before and after each request and
had to equal the expected value, and the fault controls had to leave the
decision tables unchanged; the restored revocation timeline was verified
directly on both databases before reading; the dump and restore completed with
empty client logs; the source schema was an isolated `charter_test_` schema;
the restored serving logins are not the owner; and teardown left no container
or volume. A passing characterization run is evidence that these assertions
held, not that the product is acceptable.

## Limits

- Logical `pg_dump`/`pg_restore` within one disposable cluster into a new
  database; cluster roles and ACLs were restored by `pg_restore` in the same
  cluster, so the constructor's exact-ACL checks accepted the copy. Physical,
  point-in-time and cross-cluster restores, and a restore with missing or
  excess roles, were not exercised.
- Source and copy share the fixture storage and readback. Passing
  `LegalHold`/readback on the copy establishes current coverage for that call,
  not authority freshness.
- Ordinary and historical profiles are not mounted by the synthetic
  composition. Their scopes are shown unchanged by the byte-identical product
  source and the ordinary suite's existing verifier-profile controls, not by a
  new restore drill.
- Native effects, export, disposal, hold weakening, production or customer
  data, deployment and a blanket C09 rerun were out of scope and not run.

## Design dependency

Meeting P10 after a restore needs revocation and epoch history that is durable
outside the restored database, or an equivalent trust boundary the release
paths must consult; nothing in the current release paths provides it. The
dependency and design question are recorded on
[#32](https://github.com/Zutfen-LLC/charter/issues/32), and the P10 row stays
open. No such authority was implemented or simulated here, and the PP09
prototype was not attached to these read paths.

## Evidence custody

Raw events, the private dump, per-table state captures, client logs,
environment and teardown receipts, and the static-gate logs are retained in an
owner-only evidence root on the contributor host and cited only by digest.
Earlier attempts are retained separately and are not product evidence: seven
harness development iterations by the delegated worker, one controller
accounting correction where a control compared against a baseline taken before
a legitimate positive, and one 24-row intermediate run. Four complete 42-row
runs at the same product source preceded the final run and produced
observations identical to the published projection. The first two preceded the
removal of an unused assignment flagged by staticcheck; the third and fourth
were heads an independent review found to assert per-row audit deltas and
positive controls rather than measure them (round 1), and then to leave the
two revoked source cursor refusal bodies unchecked (round 2). The reviewer
also reproduced the 42 rows independently at both heads. The corrected
harness measures every delta, validates every positive exactly and asserts
every refusal body; the final run below is at those bytes. Every attempt
recorded verified container and volume teardown. Static gates at the final
harness bytes: `gofmt`, `go vet ./...`, `go vet -tags pp10restore ./...`,
tagged compile-only, and staticcheck 0.8.2 for `./...` and `-tags pp10restore
./internal/server` all passed.

Final run (harness digests below, identical to the committed files):

| Artifact | SHA-256 |
| --- | --- |
| `scripts/pp10-restore/run.sh` | `dfbe686e9d75f7e4ec86ef9155dcd2b9324296e203390cb2037c04fb0f98747f` |
| `internal/server/synthetic_restore_qualification_test.go` | `7f793d6651aa1a3fc65676c6a48220a6daf666ddba0c577c9b2d6be2d4ce5546` |
| `internal/server/synthetic_restore_controls_test.go` | `8608390c71bad49774c2ae8f3cd007d6561778416b950ce152fbd6c57c045378` |
| `internal/server/synthetic_restore_custody_test.go` | `b49a6934910510ade19f085fba4879a0f1e49d87f21da3bccf4573e8e4554f11` |
| Raw `go test -json` events | `ffcfa010663ae3a84332e093dc1b586ff18e7fbb9e135ca0d8b46d57b9c4108c` |
| Private pre-revocation dump | `d611c00ed80a8709d7ac73bec7bdf79e319a85f7170f7aa85ada9e57d6dda0f2` |
| Environment record | `c488730df9e39beb9f4525644aefcae60a7b0a6f39a1f9923362e026311b5f4a` |
