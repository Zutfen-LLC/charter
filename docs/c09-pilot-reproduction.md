# C09 native pilot reproduction

This is a bounded development recipe, not C09 completion or a qualification verdict. Start from the pinned candidate worktree and use a **new, empty, private evidence directory**. Supply the exact trusted commit as `CHARTER_C09_CANDIDATE` and both pinned executables explicitly; the driver verifies Go 1.24.7 and the SeaweedFS binary SHA-256 before building or starting containers.

```sh
CHARTER_C09_CANDIDATE=EXACT_40_CHAR_COMMIT CHARTER_C09_EVIDENCE=/absolute/new/evidence/dir \
  ./scripts/c09-pilot.sh --probe-only \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed

CHARTER_C09_CANDIDATE=EXACT_40_CHAR_COMMIT CHARTER_C09_EVIDENCE=/absolute/new/full-evidence/dir \
  ./scripts/c09-pilot.sh \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed
```

The probe-only path builds the runtime, creates an invocation-unique disposable PostgreSQL container, enables TLS, creates and migrates a fresh database, provisions independent runtime roles and qualified backend binding, then runs SeaweedFS 4.55 with IAM loaded before readiness. It executes both `native-probe.py` and `lab-qualification.py`; it does **not** compile or claim the integrated workflow test. Full mode additionally compiles the `retention_drill` test binary and runs `^TestC09IntegratedGovernancePilot$`, preserving its transport and independent trusted anchor before invoking the offline verifier as a separate process.

The fixed local image IDs are PostgreSQL `sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635` and runner `sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8`; all Docker invocations use `--pull=never`. PostgreSQL runs with `--network none`; the runner shares only that network namespace, whose only interface is checked to be loopback. UUID-scoped container names and a trap own cleanup; the driver does not prune global Docker state. It records repo head/tree and dirty status, tool identities, image inspection, payload hashes, native probe output, and teardown readback. It never stores passwords or private SeaweedFS logs in the evidence directory.

The pinned SeaweedFS executable must have SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36`. Prepare the Go module cache and load the exact two Docker images before invoking the pilot; the pilot itself will not download dependencies or pull images.

The frozen qualification matrix remains broader than the implemented integrated pilot and offline subset. A native probe pass is only a prerequisite. Full mode must return a nonzero, incomplete-scope status until every required matrix gate is implemented and independently evidenced; never interpret a passing subset as a C09 qualification GO. No external provider traffic or real customer data is used.

## Scope

Full mode runs the integrated HTTP drill, the accepted historical-gap fixture against a separate synthetic namespace, and runs the disconnected verifier over both independent manifest anchors and the gap control. It exits 2 after these bounded controls succeed because additional mandatory C09 rows are not yet exercised. On a run failure, read `full-scope-status.txt`, the guest log and the verifier receipts rather than interpreting exit 2 alone. `--c08-regressions` runs the five unchanged C08 native regression drills with their own fresh database and bucket; this is not an integrated C09 run.

The deterministic providers run in-process; hosted-class is a policy label, not a network destination. The synthetic IdP and source fixture do not qualify live systems. The native storage profile enforces a one-day COMPLIANCE floor. The bounded hold drill demonstrates exact-version protection after both releases but deliberately does not shorten native protection, change time, or claim a physical expiry it did not await. Native protection and offline verification are within the storage-administrator and trusted manifest-anchor boundaries described in the ADR and verifier profile. Do not infer legal sufficiency, complete external-library preservation, or recovery of previously delivered copies.
