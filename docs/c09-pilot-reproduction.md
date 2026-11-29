# C09 native pilot reproduction

This is the reproducible entry point for the C09 native pilot. A run's receipts are inputs to qualification: the qualification verdict is recorded separately in the evidence root's ledger and decision report, never by the driver's exit status alone. Start from a clean checkout of the exact candidate commit (the driver refuses any other `HEAD` or a dirty tree) and use a **new, empty, private evidence directory**. Supply the exact trusted commit as `CHARTER_C09_CANDIDATE` and both pinned executables explicitly; the driver verifies Go 1.24.7 and the SeaweedFS binary SHA-256 before building or starting containers.

```sh
CHARTER_C09_CANDIDATE=EXACT_40_CHAR_COMMIT CHARTER_C09_EVIDENCE=/absolute/new/evidence/dir \
  ./scripts/c09-pilot.sh --probe-only \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed

CHARTER_C09_CANDIDATE=EXACT_40_CHAR_COMMIT CHARTER_C09_EVIDENCE=/absolute/new/full-evidence/dir \
  ./scripts/c09-pilot.sh \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed

CHARTER_C09_CANDIDATE=EXACT_40_CHAR_COMMIT CHARTER_C09_EVIDENCE=/absolute/new/c08-evidence/dir \
  ./scripts/c09-pilot.sh --c08-regressions \
  --go /path/to/pinned/go/bin/go --weed /path/to/pinned/weed
```

The probe-only path builds the runtime, creates an invocation-unique disposable PostgreSQL container, enables TLS, creates and migrates a fresh database, provisions independent runtime roles and qualified backend binding, then runs SeaweedFS 4.55 with IAM loaded before readiness. It executes both `native-probe.py` and `lab-qualification.py`; it does **not** compile or claim the integrated workflow test. Full mode additionally compiles the `retention_drill` test binary and runs `^TestC09IntegratedGovernancePilot$`, preserving its transport and independent trusted anchor before invoking the offline verifier as a separate process.

The fixed local image IDs are PostgreSQL `sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635` and runner `sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8`; all Docker invocations use `--pull=never`. PostgreSQL runs with `--network none`; the runner shares only that network namespace, whose only interface is checked to be loopback. UUID-scoped container names and a trap own cleanup; the driver does not prune global Docker state. It requires a clean checkout at the exact candidate commit and records the repo head and tree, tool identities, image inspection, payload hashes, native probe output, and teardown readback. It never stores passwords or private SeaweedFS logs in the evidence directory. When the guest fails, the driver copies every receipt the lanes had written into `failed-guest-receipts/` under the evidence directory before teardown so the failed attempt keeps its disposition record.

The pinned SeaweedFS executable must have SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36`. Prepare the Go module cache and load the exact two Docker images before invoking the pilot; the pilot itself will not download dependencies or pull images.

Full mode additionally runs the integrated governance fault drill (`TestC09NativeGovernanceFaultDrill`), the concurrency-race drill (`TestC09NativeConcurrencyDrill`) and the disposal/expiry drill (`TestC09NativeDisposalDrill`); each writes scenario receipts (`c09-faults.json`, `c09-races.json`, `c09-disposal.json`) under the run root. `scripts/c09-matrix-status.py` adjudicates those receipts against the frozen integrated-lane matrix rows (A, B, C, G, P, E, H). Full mode exits 0 only when every required integrated row has a PASS receipt and the offline verifier succeeds; any missing, unexercised, failed or blocked row keeps the run incomplete (exit 2) — never interpret a passing subset as a C09 qualification GO. The N/V rows are adjudicated from the native probe and offline verifier outputs, and the Q rows (independent reproduction, full regression, review and publication) remain separate acceptance gates outside a single pilot run. No external provider traffic or real customer data is used.

## Scope

Full mode runs the integrated HTTP drill, the fault, race and disposal drills, the accepted historical-gap fixture against a separate synthetic namespace, and runs the disconnected verifier over both independent manifest anchors and the gap control. It exits 0 only when the offline verifier succeeds and every integrated-lane matrix row has a PASS receipt; exit 2 means incomplete scope. On a run failure, read `full-scope-status.txt`, `matrix-status.json`, the guest log and the verifier receipts rather than interpreting the exit code alone. `--c08-regressions` runs the five unchanged C08 native regression drills with their own fresh database and bucket; this is not an integrated C09 run. `--disposal-only` runs `TestC09NativeDisposalDrill` alone for correction rounds; its status file records that it is not a C09 qualification run.

The deterministic providers run in-process; hosted-class is a policy label, not a network destination. The synthetic IdP and source fixture do not qualify live systems. The integrated HTTP drill's hold drill demonstrates exact-version protection after both releases under the one-day COMPLIANCE floor and does not claim a physical expiry it did not await. The fault, race and disposal drills compose the production records, evidence, export and retention services directly against the same native backend with a one-minute retain-for and await the actual native retain-until deadlines read back from storage; they do not change time, shorten protection or substitute PostgreSQL state for native readback. Native protection and offline verification are within the storage-administrator and trusted manifest-anchor boundaries described in the ADR and verifier profile. Do not infer legal sufficiency, complete external-library preservation, or recovery of previously delivered copies.
