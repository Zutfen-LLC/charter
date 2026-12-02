# PP06 targeted native qualification (slice 5)

Refs [#29](https://github.com/Zutfen-LLC/charter/issues/29). This is a separate
main-only lane for the [fresh-host probe and verifier](pp06-fresh-host-qualification.md).
It does not change [ordinary CI](pp06-ci-baseline.md) or qualify full C09 or PP09.

## Routing and runner

- Explicit manual dispatch on `main` (no inputs), or Tuesdays at 06:37 UTC.
  There are no push or PR triggers. The job requires the canonical repository,
  `refs/heads/main`, and the workflow from main, and checks out the exact event
  commit with read-only contents permission and no persisted credentials.
- One qualification at a time, without cancelling a running job. The job has a
  25-minute limit, with separate 10/5/4-minute budgets for preparation, probe,
  and verifier so time remains for cleanup and publication.
- Use disposable GitHub-hosted `ubuntu-24.04` (Linux amd64), not `ubuntu-latest`
  or a self-hosted runner. The [Ubuntu 24.04 image inventory][runner] lists Docker
  28.0.4. The label can roll: every run checks the effective classic `overlay2`
  store and empty container/volume inventory before acquisition, and checks
  that both pinned config image IDs are addressable as Linux amd64. No CI step
  changes daemon settings or substitutes a different image. An incompatible
  hosted image fails closed; review a compatible disposable replacement.

[runner]: https://github.com/actions/runner-images/blob/ubuntu24/20261129.29/images/ubuntu/Ubuntu2404-Readme.md

## Results and reproduction

The same command is used on Actions and an operator-owned disposable Linux
amd64 VM, from a clean, detached checkout of the exact candidate:

```sh
python3 -B scripts/pp06-native.py --toolchain current-main --candidate "$CANDIDATE" \
  --scratch "$RUN_TEMP" --receipt "$EVIDENCE/qualification.json"
```

Use fresh directories outside the checkout. Do not run on a shared Docker
host. The `current-main` profile uses the supported Go 1.27.4 Linux amd64
distribution from the [official Go downloads][go-downloads], pinned to
SHA-256 `7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840`.
This build pin is independent of the minimum in `go.mod`. The runner
first executes `pp06-prepare.sh` with network access, verifies the installed
tree against the pinned archive, and sources the generated `go-env.sh` for
the bounded PP06 probe launcher and unchanged C09 verifier. Execution
uses the verified local inputs, `GOPROXY=off` and `--pull=never`. The probe uses
PostgreSQL and an IAM-loaded SeaweedFS instance in a loopback-only container
namespace. The verifier uses a separate Docker `--network none` container;
the case driver asserts only loopback and no IPv4 routes before any case.

Historical C09 reproduction uses Go 1.24.7 and the original C09 drivers and
fixtures at the exact source revision named by the historical evidence. Do
not use the current checkout: the patched dependencies require Go 1.25.0
or newer. For a historical PP06 targeted replay on a disposable runner, check
out the historical PP06 revision that supplied the receipt (it must contain
`pp06-native.py`), then use `--toolchain historical-c09` with that revision's
runner. Do not reuse a tools directory across profiles. The
Go version in the pinned runtime container image is not the compiler for
either profile; the drivers build on the runner and stage the resulting binaries.

[go-downloads]: https://go.dev/dl/#go1.27.4

Zero exit is not sufficient. The gate requires all 48 named native checks,
both compliance canary readbacks, all 18 named verifier results with the
expected exits and positive semantics, matching candidate/fixture bindings,
staged-input readback, and both driver cleanup receipts. An independent
before/after Docker container/volume/network inventory and scratch absence
check apply on success and failure. If the backstop has to remove leaked
containers, the lane still fails. Images are disposable VM-local cache.

Only `qualification.json` is uploaded (14 days); it contains the candidate
and tree, verified input digests, counts, isolation and teardown verdicts,
phase exits and timing. The job summary shows the high-level result. The
`pp06-native-v2` current-main receipt also binds the actual Go build version
and digest of `charter`, `unpack` and `verify` to their staged or guest-read
hashes; a missing proof, different compiler version, or digest mismatch fails
the job. The historical targeted profile still emits `pp06-native-v1`.
Raw receipts, credentials, logs and run-local fixtures stay in private scratch and
are removed, not sent to Actions logs or artifacts. Publication is attempted
even on failure; hard runner loss or a forced stop can prevent upload, which
is never a pass.

## Acceptance and future PR routing

After maintainer merge, dispatch `pp06-native.yml` on `main` and bind the
run/artifact to the event SHA and tree. Verify the actual hosted runner,
48/48 + 18/18 results, isolation, teardown and allowlisted artifact. The
first scheduled run is a separate observation; manual dispatch does not prove
schedule delivery.

Before adding path-triggered PR runs, require successful hosted evidence,
explicit design approval for the trust model (forks, secrets, runner custody),
and a reviewed path map with routing tests. Cover native/evidence/records,
storage adapters, migrations, tools, fixtures and workflow inputs; report
unknown paths conservatively and keep unrelated docs out. Use isolated
throwaway infrastructure, validate runtime and cancellation budgets, and keep
mandatory ordinary CI unchanged. PP09 cases require separate design and
acceptance approval.
