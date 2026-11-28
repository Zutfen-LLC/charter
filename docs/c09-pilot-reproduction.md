# C09 native pilot reproduction

This is a bounded development recipe, not C09 completion or a qualification verdict. Start from the pinned candidate worktree and use a **new, empty, private evidence directory**. Supply both pinned executables explicitly; the driver verifies Go 1.24.7 and the SeaweedFS binary SHA-256 before building or starting containers.

```sh
CHARTER_C09_EVIDENCE=/absolute/new/evidence/dir \
  ./scripts/c09-pilot.sh --probe-only \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed

CHARTER_C09_EVIDENCE=/absolute/new/full-evidence/dir \
  ./scripts/c09-pilot.sh \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed
```

The probe-only path builds the runtime, creates an invocation-unique disposable PostgreSQL container, enables TLS, creates and migrates a fresh database, provisions independent runtime roles and qualified backend binding, then runs SeaweedFS 4.55 with IAM loaded before readiness. It executes both `native-probe.py` and `lab-qualification.py`; it does **not** compile or claim the integrated workflow test. Full mode additionally compiles the `retention_drill` test binary and runs only `^TestC09IntegratedGovernancePilot$`, preserving its transport and independent trusted anchor before invoking the offline verifier as a separate process.

The fixed local image IDs are PostgreSQL `sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635` and runner `sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8`; all Docker invocations use `--pull=never`. PostgreSQL runs with `--network none`; the runner shares only that network namespace, whose only interface is checked to be loopback. UUID-scoped container names and a trap own cleanup; the driver does not prune global Docker state. It records repo head/tree and dirty status, tool identities, image inspection, payload hashes, native probe output, and teardown readback. It never stores passwords or private SeaweedFS logs in the evidence directory.

The pinned paths used for the controller development run are `/home/zutfen/charter-c07-correction3/pinned/toolchain/go/bin/go` and `/home/zutfen/charter-c07-correction5/pinned/weed` (SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36`). Native development evidence is kept under `/home/zutfen/charter-c09-qualification-6fc84de/native-dev-v2/`; the earlier failed receipt under `native-dev/` is preserved unchanged.

The frozen qualification matrix remains broader than the implemented integrated pilot and offline subset. A native probe pass is only a prerequisite. Full mode must return a nonzero, incomplete-scope status until every required matrix gate is implemented and independently evidenced; never interpret a passing subset as a C09 qualification GO. No external provider traffic or real customer data is used.

## Recorded controller execution (November 28, 2026)

- `native-dev-v2/attempt-04/` completed `--probe-only`: SeaweedFS 4.55, both `native-probe.py` and `lab-qualification.py` completed, and the native report contains 48/48 passing checks. The qualification artifact was produced and UUID container/temp cleanup was read back as absent. This establishes only native-storage development evidence.
- `native-dev-v2/attempt-06/` ran the normal-mode integrated test after native qualification. `TestC09IntegratedGovernancePilot` failed at `c09_workflow_drill_test.go:67`: synthetic `POST /v1/projects/.../model-calls` returned 403 where the fixture expected 200. The offline verifier did not run because transport/anchor production is downstream of that test. Owned containers and scratch were removed. No further test retry was made.
- The source worktree had the requested head and branch but was dirty: the integrated test and sibling offline drafts were untracked alongside this lane's files. The receipt records the exact tree/status; this is not asserted as a clean exact-candidate run. Earlier failed development receipts remain preserved in `native-dev/` and the intervening `native-dev-v2/attempt-*` directories.
