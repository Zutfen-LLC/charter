# PP07 — security and hygiene maintenance baseline

Refs [#30](https://github.com/Zutfen-LLC/charter/issues/30) and [#23](https://github.com/Zutfen-LLC/charter/issues/23). First slice at main `c3a788d21079ae5bb544125e8999da14c9dc8ae0`. This slice pins the two mutable actions in the ordinary CI workflow and records a sanitized inventory, a vulnerability-scan disposition and ordered recommendations. It changes no toolchain, dependency, workflow trigger, permission, test selection or repository setting; it does not enable private vulnerability reporting and publishes no `SECURITY.md`. Nothing here is a production certification, a vulnerability disclosure or a license assurance. Raw scanner output, module graphs and tidy diffs are retained outside the repository in the maintainer's private evidence root; this document is the public, sanitized record.

## 1. What this slice changes

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml): `actions/checkout@v4` → `11d5960a326750d5838078e36cf38b85af677262` (release v4.4.0) and `actions/setup-go@v5` → `40f1582b2485089dde7abd97c1529aa768e1baff` (release v5.6.0). Both are the commits the mutable `v4` and `v5` tags resolved to on 2026-12-02, verified independently with `git ls-remote` on the upstream repositories and the GitHub tag API, so the reviewed release behavior is unchanged. Triggers, permissions, steps, the mandatory PostgreSQL census and the [native workflow](../.github/workflows/pp06-native.yml) (already pinned) are untouched. Upstream now publishes newer majors (checkout v6/v7, setup-go v6/v7); adopting one changes the action's runtime requirements and behavior and is a separate review item, not part of this pin.

## 2. Inventory at the base

| Input | Ordinary CI (`ci.yml`) | Native CI (`pp06-native.yml`) | Note |
| --- | --- | --- | --- |
| Go toolchain | `actions/setup-go` with `go-version-file: go.mod` → **go1.24.7** | digest-pinned `go1.24.7.linux-amd64.tar.gz` acquired and byte-verified by `scripts/pp06-prepare.sh` | the native lane's pin is a **historical reproduction input** (C09/PP06 receipts) and is not changed by ordinary-CI decisions |
| `actions/checkout` | `@v4` mutable → now `11d5960a…` | `11d5960a… # v4` | same commit in both workflows |
| `actions/setup-go` | `@v5` mutable → now `40f1582b…` | not used | |
| `actions/upload-artifact` | not used | `ea165f8d… # v4` | already immutable |
| staticcheck | `go run honnef.co/go/tools/cmd/staticcheck@v0.6.1` | — | version-pinned; integrity via the Go checksum database, not `go.sum` |
| PostgreSQL | `postgres:16` service image (major tag, mutable) | `postgres@sha256:f2f98726…` in `scripts/pp06-prepare.sh` | |
| Runner image | `ubuntu-latest` (mutable label) | `ubuntu-24.04` | |
| Python | runner-provided `python3`, unpinned | runner-provided | contract fixtures and CI report |
| `go.mod` | `go 1.24.7`; one direct `require` block (`pgx/v5 v5.7.2`) plus 18 `// indirect` lines, of which four are modules Charter imports directly (see §5) | | blob `3d934888…` at the base |
| `go.sum` | 52 lines; `go mod verify`: all modules verified; `go mod tidy` would not change it | | blob `2d25d32d…` at the base |

Existing contract tests that expect Go 1.24.7 and therefore bind any ordinary toolchain migration:

- `tests/contracts/test_pp06_saved_go_env.py` runs the `go` binary on `PATH` (the one `setup-go` installed from `go.mod`) and asserts `GOVERSION == "go1.24.7"`; it has no skip path and runs in the ordinary Python contract step.
- `tests/contracts/test_pp06_prepare_gates.py` and `scripts/pp06-native.py` assert the gate line `go_version=go version go1.24.7 linux/amd64` for the native lane's pinned distribution.
- `docs/pp06-fresh-host-qualification.md`, `docs/c09-pilot-reproduction.md` and `README.md` state the 1.24.7 pin.

A migration must therefore change the ordinary toolchain and these expectations in one reviewed slice, or decouple `setup-go` from the native reproduction pin first (for example, pin the native lane's version explicitly and let the ordinary lane follow `go.mod`). Changing `go.mod` alone would turn the ordinary contract step red.

## 3. Go support status

Source: <https://go.dev/doc/devel/release>, fetched 2026-12-02. Policy: each major release is supported until two newer major releases exist. go1.24.7 was released 2025-09-03 with bug fixes only. The go1.24 line ended at go1.24.13 (2026-02-04); go1.26.0 followed on 2026-02-10 and go1.27.0 on 2026-08-19, so **Go 1.24 is unsupported and has received no security backports since 2026-02-04**. The supported lines on the scan date are 1.26 (latest go1.26.11) and 1.27 (latest go1.27.4), both released 2026-11-10. Between go1.24.7 and go1.24.13, four releases carried security fixes (archive/tar, archive/zip, crypto/tls, crypto/x509, encoding/asn1, encoding/pem, net/http, net/mail, net/textproto, net/url and the go command).

## 4. Vulnerability scan disposition (sanitized)

| Item | Value |
| --- | --- |
| Scanned tree | `c3a788d21079ae5bb544125e8999da14c9dc8ae0`, clean disposable checkout mounted read-only |
| Analysis toolchain | `go version go1.24.7 linux/amd64` from `golang@sha256:b8bae5bd9ba9b1f89b635c91c24cc75cea335a16fb5076310f38566fc674b1ec` (`golang:1.24.7-bookworm`) — the version ordinary CI installs |
| Scanner | `golang.org/x/vuln/cmd/govulncheck@v1.10.0` (latest on 2026-12-02), built with go1.26.11 because x/vuln v1.10.0 declares `go 1.26.0`; the scanner reports the analyzed `go_version` as go1.24.7 |
| Database | `https://vuln.go.dev`, last modified 2026-11-24T15:56:00Z; scan run 2026-12-02 (UTC) |
| Command and scope | `govulncheck -show verbose ./...`, `govulncheck -test ./...` and `govulncheck -tags retention_drill -test ./...` (source analysis, symbol level); the three modes report the same 85 advisories |
| Exit status | 3 (vulnerabilities called by the code), as expected for an unsupported toolchain |

| Tier | Count | Modules | Meaning |
| --- | ---: | --- | --- |
| **Called** — reachable call path from Charter code | **41** | standard library 38, `pgx/v5` 1, `x/text` 2 | the set a toolchain or dependency upgrade must clear |
| Imported, not called | 11 | standard library 9, `pgx/v5` 2 (`pgproto3`, fixed v5.9.0) | present in imported packages; no call path found |
| Required only, not imported | 33 | `x/crypto` 20 (`ssh`, `openpgp`), standard library 13 (`html/template`, `archive/*`, `net/mail`) | informational for this repository |

Called standard-library advisories by fix line: 12 are fixed within go1.24.8–1.24.13, 15 only in a go1.25.x release and 11 only in a go1.26.x release. No 1.24 release addresses all of them and the line is closed, so **the only disposition for the standard-library set is a supported toolchain**; the affected Charter entry points are the HTTP routing adapter, the evidence recorder and its S3 transport, the synthetic OIDC identity provider, the server and the command entry points.

Called third-party advisories:

| Advisory | Module / package | Fixed in | Charter reachability |
| --- | --- | --- | --- |
| GO-2026-5004 (CVE-2026-41889) | `github.com/jackc/pgx/v5` `internal/sanitize` | v5.9.2 | statically reachable from one production package (`internal/evidence`) through pgx's simple-protocol execution branch. No Charter code configures that execution mode, so the scanner's reachability is conservative; exploitability was not verified and the fix is the dependency upgrade regardless. |
| GO-2026-5970 (CVE-2026-56852) | `golang.org/x/text/unicode/norm` | v0.39.0 | reachable only through the test-database helper `internal/testdb`. |
| GO-2026-6629 (CVE-2026-56851) | `golang.org/x/text/secure/precis` | v0.41.0 | same helper path. |

Limitations: source-level symbol analysis of this repository at the exact base, not binary mode; no manual exploitability review of any advisory; platform-specific code other than the `retention_drill` tag was not selected; the database snapshot is a point in time. GitHub Dependabot reported **0 alerts in any state** through the API on 2026-12-02 although the module graph contains versions with published advisories, and the dependency-graph SBOM endpoint returned 404, so the dependency graph appears not to be populated for this repository — a setting the maintainer should verify before relying on Dependabot.

## 5. Module metadata drift

`go mod tidy -diff` at the base (go1.24.7) reports drift in `go.mod` only: `github.com/aws/aws-sdk-go-v2`, `github.com/aws/aws-sdk-go-v2/credentials`, `github.com/aws/aws-sdk-go-v2/service/s3` and `github.com/aws/smithy-go` are marked `// indirect` although Charter imports them directly; `go.sum` is unchanged. The drift is recorded here and deliberately not corrected in this slice; it belongs in a tidy-only commit inside the dependency slice so that review is not mixed with an upgrade.

Available updates on 2026-12-02 (`go list -m -u`, informational): `pgx/v5` v5.7.2 → v5.13.0 (declares `go 1.25.0`; v5.9.2, the advisory fix, also declares `go 1.25.0`), `x/text` v0.21.0 → v0.44.0 (`go 1.26.0`; the advisory-fix v0.41.0 declares `go 1.25.0`), `x/crypto` v0.31.0 → v0.59.0 (`go 1.26.0`), `aws-sdk-go-v2` v1.48.1 → v1.49.0 and its submodules, `x/sync` → v0.25.0. The third-party advisory fixes therefore require a toolchain of at least go1.25, which orders the toolchain slice before the dependency slice.

## 6. Private vulnerability intake (candidate; not enabled)

State on 2026-12-02, read through the GitHub API only: private vulnerability reporting `enabled: false`; no `security_policy` file; `dependabot_security_updates`, `secret_scanning` and `secret_scanning_push_protection` are `disabled`; there is no `.github/dependabot.yml`, code of conduct or issue template. `CONTRIBUTING.md` tells contributors not to report suspected vulnerabilities in public issues, but no private route exists yet — that gap is the first item to close.

Assessment: **GitHub private vulnerability reporting** is the recommended initial intake. It needs no invented contact address, reports land in a repository-scoped private queue, the reporter can request a CVE, and GitHub provides a benign test report for routing verification. Limitations: it requires an administrator to enable, it covers only reporters with a GitHub account, and it depends on the owning account's notification settings reaching a monitored owner.

What a maintainer must approve or verify before activation (next slice):

1. Enable private vulnerability reporting (Settings → Code security and analysis; administrator).
2. Name the monitored owner for the owning account's security notifications and a backup; confirm both actually receive them.
3. Agree triage and acknowledgment targets (for example: acknowledge within three business days, publish a disposition within 30 days, or state explicitly that no targets are promised).
4. Submit GitHub's benign test report and confirm it appears in the private queue and that the notification reaches the owner; record the date.
5. Only then publish `SECURITY.md` with the private reporting link, scope (this repository and its published container images only), supported versions (none yet — state that only the default branch is triaged) and the acknowledgment process. Do not publish an email address or chat route that is not monitored.
6. Update `CONTRIBUTING.md` to point at `SECURITY.md`, and enable push protection and secret scanning for the public repository (no cost on public repositories).

## 7. CI supply chain and feedback budget

Ordinary CI now uses immutable commits for every action in both workflows. Mutable inputs that remain and are accepted for now: the `ubuntu-latest` runner label, the `postgres:16` service tag, the runner-provided `python3`, and `go run …staticcheck@v0.6.1` (version-pinned, integrity via the checksum database). When the workflow is next touched, consider pinning the service image by digest with the major tag as a comment and naming the runner image explicitly; measure the change against the PP06 budget rather than assuming it.

No scanner or update bot is added in this slice. Measured wall time: the ordinary push run at the base took 147 s ([46926829783](https://github.com/Zutfen-LLC/charter/actions/runs/46926829783)); the pull-request run for this slice is reported in the PR against the PP06 routine target of p95 wall below 300 s. One run is one sample, not a new p95; pins do not change the step set.

## 8. Contribution, release ownership and documentation provenance

`CONTRIBUTING.md` already covers scoping by issue, synthetic fixtures, Apache-2.0 contribution terms, SPDX marking and the obligation to inventory components before distributing binaries or containers. Missing: a named release owner, a tag and signing procedure, and a provenance requirement. Documentation provenance: this repository's documents cite the issue, PR or run that produced them and distinguish observed outputs from source-attributed facts; the historical synthetic GO statements are not production or legal claims and new hygiene documents must keep to cited sources and scan dates, as this one does. No vulnerability or license assurance is published until an actual distribution has been inventoried.

PP16 handoff — distribution audit and signing requirements still open: (1) component inventory of a real artifact, including transitive Go modules (`go version -m` on the built binaries) and bundled assets; (2) license texts and NOTICE entries for every component, not only the project license; (3) reproducible build settings (`CGO_ENABLED=0`, `-trimpath`, pinned toolchain) recorded in the release notes together with the Go version, because the standard library carries the binary's CVE exposure; (4) checksums plus a signature (minisign/GPG or keyless Sigstore) and a provenance attestation; (5) container image digest, SBOM and signature if images are published; (6) a documented release owner and a dry run of the procedure on a non-production tag.

## 9. Ordered recommendations (later slices)

1. **Toolchain** — move `go.mod` and ordinary CI to a supported Go (go1.26.11 or go1.27.4 at the scan date), update the 1.24.7 contract expectations listed in §2 together with it, re-run the scan and expect the standard-library set to clear. Re-verify the staticcheck pin against the new toolchain (staticcheck releases track Go versions).
2. **Dependencies** — after the toolchain, upgrade `pgx/v5` to ≥ v5.9.2 (latest v5.13.0), `x/text` to ≥ v0.41.0 (latest v0.44.0) and the `aws-sdk-go-v2` patch releases, in reviewable groups, and bring the required-but-not-imported `x/crypto` (latest v0.59.0) along for graph hygiene; then a separate tidy-only commit for the `// indirect` drift. Re-scan after each group.
3. **Intake** — execute §6 steps 1–6 and publish `SECURITY.md` only after the routing test.
4. **Update automation** — add Dependabot for `gomod` and `github-actions` with a cooldown and grouped minor/patch updates so routine CI stays inside the PP06 budget; verify the dependency graph is populated first (§4).
5. **Scan cadence** — original baseline recommendation: schedule `govulncheck` weekly and evaluate a separate dependency-change gate after qualification. See the [slice 5 runbook](pp07-dependency-automation.md) for the bounded weekly/manual scan and the proposal for version updates. This slice does not add a PR gate.
6. **PP16** — release ownership document, SBOM, signing and provenance as listed in §8, executed on a real artifact before any distribution claim.

## 10. Not done in this slice

No toolchain or dependency upgrade, no `go mod tidy`, no Dependabot, scanner or update bot added, no repository setting changed, no `SECURITY.md`, no deployment, native campaign, merge or issue closure. #30 remains open; this slice is its first increment.
