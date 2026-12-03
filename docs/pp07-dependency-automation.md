# PP07 dependency automation

## Scheduled source scan

The [separate workflow](../.github/workflows/dependency-scan.yml) runs on Tuesdays at 09:23 UTC and can be dispatched manually. The job accepts only `Zutfen-LLC/charter`, branch `refs/heads/main`, and the scheduled or manual event. It checks out the event SHA with a read-only token, without persisted checkout credentials or a shared Go cache. No PR (including fork PRs), push, tag, or reusable-workflow trigger is configured. This is not a required PR check. Protect reviews of workflow changes as usual: the job condition constrains this version of the workflow, not what a repository writer could commit to another ref.

The workflow installs `govulncheck` v1.10.0 under Go 1.27.4 through the public Go module proxy and checksum database, then analyzes three current-source scopes: ordinary `./...`, `-test ./...`, and `-tags retention_drill -test ./...`. These are static source scans, not native drill executions. The runner compares each scanner-reported Go database revision with the official [`index/db.json`](https://vuln.go.dev/index/db.json) read before and after the three scans. Compare the printed `db_last_modified` with the index when triaging; it is the upstream data revision, not the workflow's run time. A database update during a run, a failed index fetch, or a mismatched revision requires a retry, not a clean verdict. An upstream database can retain the same revision for days; age alone does not determine freshness.

| Wrapper verdict | Job result | Meaning |
| --- | --- | --- |
| `clean` (0) | Success | No findings in any of the three analyzed scopes at the observed database revision. |
| `findings` (0) | Success; triage needed | At least one advisory only in the imported-but-not-called or required-only tier. |
| `called_findings` (3) | Failure; prioritize triage | At least one symbol-level call finding in an analyzed scope. This is not an exploitability claim. |
| `scanner_failure` (2) | Failure; investigate tooling | The scan could not be verified. No partial counts or clean verdict are published. |

The numeric codes belong to the wrapper. `govulncheck -json` exits zero for findings; the wrapper classifies the JSON rather than reading the scanner exit status as a vulnerability result. Each scope counts an advisory once at its strongest observed tier. The wrapper stops the scanner if a scope exceeds its 32 MiB output cap or five-minute deadline. The public scan step prints only the pinned versions, database revision, fixed scope labels, counts and verdict (or a fixed failure stage). Raw scanner output and diagnostics are not written to disk, logged or uploaded. Do not infer coverage for deployed binaries, other build tags, operating systems or architectures, or historical C09/PP09 inputs.

A repository maintainer owns triage. Assign a primary and backup and confirm both can see workflow failures before relying on this as operational monitoring. After each run, check the verdict even if the job is green. Re-run a tool/database failure from `main` once the issue is understood; if it persists, track the tooling problem separately from advisory triage. For findings, reproduce the source scan privately at the run's SHA and noted database revision where available, assess reachability and fixed versions, and take a focused remediation to review. Do not post call traces or source-specific vulnerability details in public logs or issues. This workflow does not create, monitor or activate a private vulnerability intake route.

## Verify locally and after a maintainer merge

From a clean checkout of the intended commit on Linux with Go 1.27.4 on `PATH`, run:

```sh
python3 -B -m unittest discover -s tests/maintenance -v
python3 -I scripts/ci-vuln-scan.py
```

After the maintainer merges, confirm `main` is the default branch and contains the reviewed workflow bytes. Dispatch only the intended `main`:

```sh
gh workflow run dependency-scan.yml --repo Zutfen-LLC/charter --ref main
gh run list --repo Zutfen-LLC/charter --workflow dependency-scan.yml --event workflow_dispatch --branch main
```

Record the run ID, `headSha`, event, branch and conclusion (`gh run view RUN_ID --json headSha,headBranch,event,status,conclusion,jobs`). Check the checkout log for the same event SHA, confirm the controls and scan steps actually ran, and compare the sanitized scanner block to the expected vocabulary and current database revision. Verify that the run published no artifacts. A skipped job is not a successful scan. To check the non-main guard, dispatch on a maintainer-controlled branch carrying the identical workflow bytes and require the scan job to be skipped with no install/scan steps. This negative control does not qualify `main`. Separately observe the first actual `schedule` event and record the same receipts; a manual run does not prove scheduling. None of these hosted receipts is replaced by ordinary PR CI.

## Dependabot version updates: proposal only

Charter has a root Go module with direct and indirect requirements; the Go CLI can resolve the graph. That makes `gomod` a candidate for version updates, not proof that GitHub has ingested the graph or that Dependabot actually runs here. At the slice-5 preflight, the alerts status endpoint returned 204 (enabled), the alerts listing returned no visible alerts, and the repository API reported automatic security updates disabled. The older synchronous SBOM API is retired; the current [asynchronous SBOM request](https://docs.github.com/en/rest/dependency-graph/sboms) also returned HTTP 404 for the observed caller. GitHub graph coverage is therefore **unverified**; neither 404 nor zero visible alerts is a coverage verdict.

For separate maintainer approval, start with this [version-update configuration](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference), not an active `.github/dependabot.yml` in this slice:

```yaml
version: 2
updates:
  - package-ecosystem: gomod
    directory: "/"
    schedule:
      interval: monthly
    open-pull-requests-limit: 2
    allow:
      - dependency-type: direct
    ignore:
      - dependency-name: "*"
        update-types: ["version-update:semver-major"]
```

This limits which version updates are proposed, not the transitive `go.mod`/`go.sum` changes a selected update may require. Require review of the resolved graph, minimum Go version, and ordinary CI on each update; no auto-merge. Handle major, indirect-only, Go toolchain and Action upgrades separately. This proposal does not turn on automatic security updates.

Before relying on GitHub's graph or alerts, a maintainer should inspect the repository's Dependency graph setting and views, export the SBOM with the supported flow, and reconcile its Go packages and versions with `GOTOOLCHAIN=local go list -m all` on the corresponding `main` SHA. Record any missing modules; evaluate dependency submission separately if the automatic graph is incomplete. Verify the first Dependabot `gomod` job reaches the root module and either files an expected PR or records a genuine no-update result; a graph export alone does not test the bot. Do not change repository settings in this slice. Private intake and `SECURITY.md`, contributor/release ownership, and the PP16 distribution/signing handoff remain separate work.
