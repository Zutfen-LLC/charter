# PP06 — qualification tiers and ordinary CI baseline

Refs [#29](https://github.com/Zutfen-LLC/charter/issues/29) and [#23](https://github.com/Zutfen-LLC/charter/issues/23). Baseline at main `70fd2fead12791968f556b98b0fdd265f17af606`. This first increment records existing coverage, a timing baseline, and a proposed routing contract. It does not change any workflow, test selection, or qualification verdict.

## Ordinary PR CI

[Current workflow](../.github/workflows/ci.yml), Git blob `4d0d8a8f12bf1c215adcdde0ff742f115b2b8be3`. One `ubuntu-latest` job starts a disposable `postgres:16` service and sets `CHARTER_TEST_DATABASE_URL`. It runs formatting, Go vet (ordinary and `retention_drill`), a compile-only tagged command for `cmd/charter`, pinned staticcheck, uncached ordinary Go tests, and Python contract fixtures. The workflow has **no changed-path filter** and also runs on pushes to main. Neither the tagged build nor ordinary green CI proves real-storage or milestone behavior. The observed publication-head log confirms Go 1.24.7 and 115 Python fixtures.

### Timing sample

Take the newest 15 completed `pull_request` runs returned by the [workflow runs endpoint](https://api.github.com/repos/Zutfen-LLC/charter/actions/workflows/ci.yml/runs?event=pull_request&status=completed&per_page=15) at collection on December 1, 2026, ending at run 46667617294. All 15 were first attempts, all succeeded, and all 15 PR heads carried the same workflow blob. The first sampled run was created 2026-11-30 04:39:53 UTC and the last completed 2026-12-01 14:29:34 UTC. The table is the fixed sample for reproduction; the live endpoint moves. Do not filter out failed completed first attempts in future samples, and report cancellations, reruns, and configuration changes separately.

Wall seconds are Actions run `updated_at − created_at` for these completed first attempts (a timestamp-based approximation of queue-inclusive wall time). Job seconds are `completed_at − started_at` for the sole `test` job, from the corresponding run's jobs endpoint with `filter=latest`. The p95 is nearest rank, so with n=15 it is the maximum. Track the **p95 ordinary PR wall target below 300 s** without dropping mandatory coverage.

| Metric | n | Median | p95 | Range |
| --- | ---: | ---: | ---: | ---: |
| PR wall | 15 | 117 s | 155 s | 100–155 s |
| Test job | 15 | 114 s | 151 s | 97–151 s |
| Go tests step | 15 | 60 s | 85 s | — |

Container initialization median was 14 s, staticcheck 8 s, and Python fixtures 5 s. The sampled runs are short and clustered in one development window. They support retaining the current routine lane, not a sustained SLO or a cold-cache claim.

| Actions run | PR head | Wall (s) | Job (s) |
| --- | --- | ---: | ---: |
| [46667617294](https://github.com/Zutfen-LLC/charter/actions/runs/46667617294) | `ebb8c86e` | 117 | 114 |
| [46660246652](https://github.com/Zutfen-LLC/charter/actions/runs/46660246652) | `e5a9584a` | 155 | 151 |
| [46659656293](https://github.com/Zutfen-LLC/charter/actions/runs/46659656293) | `d928fa9e` | 134 | 131 |
| [46565969349](https://github.com/Zutfen-LLC/charter/actions/runs/46565969349) | `9b5299e7` | 116 | 112 |
| [46532679899](https://github.com/Zutfen-LLC/charter/actions/runs/46532679899) | `61292cea` | 130 | 127 |
| [46502651514](https://github.com/Zutfen-LLC/charter/actions/runs/46502651514) | `bf77d9d2` | 100 | 97 |
| [46493655022](https://github.com/Zutfen-LLC/charter/actions/runs/46493655022) | `2f772b0a` | 113 | 109 |
| [46474750475](https://github.com/Zutfen-LLC/charter/actions/runs/46474750475) | `15657f09` | 100 | 97 |
| [46467275371](https://github.com/Zutfen-LLC/charter/actions/runs/46467275371) | `59fed586` | 100 | 98 |
| [46455999183](https://github.com/Zutfen-LLC/charter/actions/runs/46455999183) | `ae0e1450` | 133 | 130 |
| [46444560066](https://github.com/Zutfen-LLC/charter/actions/runs/46444560066) | `afa73543` | 126 | 123 |
| [46433704696](https://github.com/Zutfen-LLC/charter/actions/runs/46433704696) | `79a1b204` | 105 | 103 |
| [46362986019](https://github.com/Zutfen-LLC/charter/actions/runs/46362986019) | `41cae839` | 120 | 117 |
| [46356463694](https://github.com/Zutfen-LLC/charter/actions/runs/46356463694) | `bd4192d0` | 115 | 112 |
| [46354681414](https://github.com/Zutfen-LLC/charter/actions/runs/46354681414) | `d8890eba` | 118 | 116 |

### Skip visibility

Actions reported zero skipped steps across the 15 `test` jobs. That is **not** a per-test census. The ordinary commands report aggregate outcomes on success and the baseline cannot recover every test-level skip. Source confirms DB tests can skip without the database environment variable and some evidence tests can skip on DB role operations. The tagged compile command deliberately matches no tests. Tagged native packages are excluded by build selection, not silently counted as passed. Follow-up should retain machine-readable test events, distinguish intentional tier exclusion from runtime skips, surface package/test and reason, and make missing mandatory DB coverage fail rather than silently pass.

## Proposed test tiers

| Tier | When | Scope and outcome |
| --- | --- | --- |
| Developer fast path | Local, selected by subsystem | Focused Go or Python tests. Explicitly report when no DB/native dependencies were exercised. |
| Routine CI | Every PR and main push, unchanged | Preserve mandatory ordinary PostgreSQL/Go/Python coverage and tagged compile checks. Report unexpected runtime skips. |
| Targeted native qualification | Relevant PRs, scheduled runs, or explicit dispatch once approved | Real storage plus disposable PostgreSQL, using versioned scope and pinned inputs. Candidate routing includes evidence, records, migrations, native transport, storage-related commands, and lane/input changes. No native run for unrelated docs. Unknown or incomplete path classification must not be reported as irrelevant. |
| Milestone qualification | Scope explicitly frozen for the milestone | Execute the applicable matrix and independent verifier. Reuse unchanged receipts only when the controlling protocol permits. |
| Release acceptance | Separate approval and exact candidate | Evaluate required evidence and dependencies for that release. A green lower-tier run does not grant acceptance. |

## Next deliverables

1. Add skip visibility and cheap assertions for overlapping protection, exact fixture census, concurrent outcomes and negative controls. Add bounded fuzz seeds or benchmark entrypoints where they answer a specific question. Keep routine coverage intact.
2. Make the pinned toolchain, native backend and runner inputs obtainable and verifiable. Preserve the historical C09 runner identities in the [existing reproduction contract](c09-pilot-reproduction.md). Validate the supported probe and disconnected verifier on a fresh disposable host without rewriting old receipts.
3. Propose the native lane's exact path rules, isolation, input digests, fixture scope, budgets and outcome reporting before wiring it into CI. Carry PP09-specific scenarios only after the successor design and matrix are approved. Do not rerun a rejected prototype or the historical C09 campaign. [Native-lane handoff](https://github.com/Zutfen-LLC/charter/issues/29#issuecomment-7265153614) and [PP09 disposition](pp09-prototype/architecture-reassessment.md).
