# PP09 bounded decision-scoped architecture prototype — reproduction

This directory contains the bounded prototype authorized for evaluation by the merged #45 design record ([decision-scoped ADR](../pp09-revision/decision-scoped-adr.md)) and the maintainer instruction of 2026-11-30. Read the [frozen acceptance matrix with actual dispositions](matrix.md) and the [feasibility report](report.md) first. Nothing here is production code, a v1 change, or a qualification of any inherited gate.

## What it is

- `internal/pp09proto/` — the tagged (`//go:build pp09proto`) executable prototype: PostgreSQL v2 logical ledger, native evidence authority through the repository's production `s3transport.Client`, independently durable continuity journal, fenced synthetic effect receiver, decision-scoped integrity reconciliation, recovery drills and bounded monitoring. Routine CI does not compile or run it.
- `scripts/pp09-prototype/run.sh` — the host-side disposable runner: pinned-binary hash check, disposable pinned PostgreSQL container, Go toolchain container execution, cleanup receipts.
- `scripts/pp09-prototype/run-inner.sh` — the container-side runner: pinned native SeaweedFS instance on loopback, fresh v2 namespace provisioning, tagged test execution, teardown with receipts.
- `scripts/pp09-prototype/provision.go` — the bucket provisioning helper (admin credential; versioning + Object Lock + 1-day default COMPLIANCE retention).
- `docs/pp09-prototype/evidence/` — sanitized run outputs: the full verbose test log, per-test measurements, aggregate measurements, cleanup receipts and the sealed manifest verification.

## Pinned dependencies

- SeaweedFS 4.55, executable SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36` (the repository pin; the runner refuses any other hash).
- PostgreSQL 16.16 Alpine, image ID `a3c40a6a77a9…` (the repository pin; the runner verifies the local image).
- Go: the repository pin `go 1.24.7` via go.mod; local runs use a container toolchain that is newer — the hosted exact-head CI run is the authoritative toolchain result (documented deviation, same as the #46/#49 campaigns).

## Reproduce

From a checkout of the prototype branch, on a disposable synthetic host with Docker, the pinned `weed` binary, and a fresh absolute private output directory OUTSIDE the checkout:

```sh
bash scripts/pp09-prototype/run.sh /path/to/weed /absolute/new/private-output-dir
```

The runner:

1. verifies the native binary hash and the pinned PostgreSQL image;
2. creates a disposable network and PostgreSQL container;
3. compiles and vets the tagged package inside the Go toolchain container (repository mounted read-only; module and build caches are kept outside the checkout; go.mod is never modified);
4. starts the pinned native instance on loopback (ephemeral scoped credentials for the runtime/records/admin roles, fresh scratch directory), waits for full component readiness, and provisions the fresh v2 namespace bucket;
5. runs the full tagged test suite with the private output directory hosting the per-test journal/receiver/incident/metrics directories;
6. tears down with receipts (`process_alive=0 listener7481=0 listener7491=0 scratch_absent=yes`, PostgreSQL container and network removed) and writes `pins.txt`.

A single test or group can be run by exporting `PP09_PROTO_TEST_FILTER='-test.run ^TestPP09F8…$'` before invoking the runner (debug passthroughs `PP09_DEBUG`/`PP09_PROTO_TEST_FILTER` are inert unless set).

Expected result: 48/48 prototype cases PASS (A1–A9, B1–B6, C1–C5, D1–D6, E1–E6, F1–F10, G1–G7, H1–H4) with all negative-control rows refusing at their intended decision points; wall time ~3.5 minutes (dominated by the 60-second stalled-scrub budget test and the native-restart drills).

## Ordinary repository checks (unchanged by this prototype)

`gofmt`, `go vet` (plain and every build tag in the tree), `staticcheck v0.6.1`, the full untagged `go test -count=1 ./...` against a disposable PostgreSQL, the `retention_drill` tagged compile, the `pp09feas` tagged lane and the Python contract fixtures all pass at the prototype head; see the report's evidence section for the recorded runs.

## Safety boundaries

Synthetic data only: no customer records, no real provider calls, no live client delivery, no production credentials, no v1 data, no production deployment, no Stage A/B qualification. The private output directory contains per-test durable state (journals, effect logs, incident receipts, native server logs) and must stay outside the repository; only sanitized outputs are published under `docs/pp09-prototype/evidence/`.

## Round-2 additions (maintainer NO-GO correction)

- `scripts/pp09-prototype/run-pinned.sh` — the bounded PINNED-TOOLCHAIN tagged validation lane
  (round-2 charter §8): the ordinary hosted CI does not compile or execute `pp09proto`-tagged
  code, so this lane validates the tagged package with the EXACT repository-pinned Go toolchain.
  It hash-verifies the go1.24.7 linux-amd64 distribution tarball against the official go.dev
  checksum (`da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f`), extracts it
  per-run, and executes tagged vet + compile + the tagged test suite on the host against the
  pinned PostgreSQL image and the pinned native binary:

  ```sh
  bash scripts/pp09-prototype/run-pinned.sh /path/to/weed /path/to/go1.24.7.linux-amd64.tar.gz /absolute/new/private-output-dir
  ```

  (`PP09_PROTO_TEST_FILTER` narrows the lane the same way as the ordinary runner.)

- Round-2 regressions live in `internal/pp09proto/r2_regression_test.go` (the six RED-proven
  behavioral corrections) and `internal/pp09proto/r2_mechanisms_test.go` (the new mechanisms:
  intent barrier, receiver authorization, trust-domain separation, monitoring containment).

- Expected result at the corrected head: the original 48 matrix cases (with the corrected
  F8/F10/E1/E2/E3/E6/C1/C4 expectations recorded in matrix.md's round-2 section) plus the
  round-2 supplementary cases all PASS. Evidence custody note: every round-2 runner attempt is
  preserved append-only under its own never-reused output directory in the round-2 private
  evidence root; the round-1 runs 1–6 deletion and its investigation are documented in the
  round-2 report's corrected custody statement.

## Round-3 additions (maintainer NO-GO authority-reconciliation correction)

- The runner is now two-phase: `run.sh` first compiles the tagged test binary AND the
  separated-authority daemon (`internal/pp09proto/authorityd`, `CGO_ENABLED=0` static binary) in
  the Go toolchain container, then provisions the SEPARATED continuity authority — a dedicated
  synthetic identity (uid 4242) owning the authority's key and journal files in a disposable
  traversable root — and runs the daemon in its own container before executing the test phase.
  The separated-authority tests skip when the daemon is not provisioned (e.g. a bare `go test`
  outside the runner).

- Round-3 regressions live in `internal/pp09proto/r3_regression_test.go` (the RED-proven
  behavioral corrections, ten functions) and `internal/pp09proto/r3_mechanisms_test.go` (the new
  mechanisms: the continuity state taxonomy, restart/reopen and stale-authority refusal, the
  physical-attempt envelope, pre/post-reconciliation pending-intent controls, export gap states,
  disagreement controls across decision paths, and the separated administrative authority).

- New shared mechanisms: `internal/pp09proto/continuity.go` (the Continuity interface, the
  continuity-state assessment, and the exact committed-state / pending-intent contract consumed
  by every decision boundary), `internal/pp09proto/remoteauthority.go` (the separated authority
  client), and the attempt-record / genesis-record journal extensions.

- Expected result at the corrected head: the 48 matrix cases with their round-2 corrections plus
  the round-2 and round-3 supplementary cases — 80/80 top-level test functions PASS — with all
  negative-control rows refusing at their intended decision points; wall time ~6.5 minutes.

- Evidence custody note: every round-3 runner attempt (green or failed) is preserved
  append-only under never-reused output directories in the round-3 private evidence root; the
  round-1 runs-1-6 loss and its investigation remain disclosed in the round-2 root, unchanged.
- Sanitized round-3 evidence (RED result lines at the reviewed head, the final-matrix result
  lines, aggregate measurements and cleanup receipts) is published under
  `docs/pp09-prototype/evidence/round3/`; full logs and per-test durable state remain in the
  private round-3 evidence root.
