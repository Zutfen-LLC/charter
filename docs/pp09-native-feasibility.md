# PP09 native feasibility gate — decision record (#32)

Refs #32 (part of #23), #29. Predecessor: #27 / PR #43 (merge `90429ff`). Publication PR: #44.
**Disposition (corrected, revision 3): `ARCHITECTURE_REVISION_REQUIRED` is recommended for the provisional Stage A envelope**, with the measurement and modelling limits stated below. In summary:

* Corrected R1 **materially exceeds the provisional whole-turn latency budget** (PF-01: p50 ≤ 1.5 s, p95 ≤ 3 s of whole-turn evidence-service overhead) on the measured infrastructure. The measured part is the per-lookup census cost; the whole-turn cost is a **model** built on a measured legacy operation count.
* **No smaller whole-turn-compliant pilot envelope has been established.** Nothing in this record is a capacity recommendation.
* **No Stage A or Stage B profile is qualified**; no PF/EQ/RC/CA/LC/RB gate is satisfied by this work.
* A **separately reviewed architecture revision** is recommended. No replacement architecture has been approved, implemented or selected here.

This record stops at the maintainer gate; nothing here implements or authorizes a new architecture, merges, closes #32, or promotes a profile. *Revision 3 fixes timeout classification in the tagged harness (§6) and clarifies detached-probe timing, the historical contention accounting and fixture ordering for reproduction; the conclusion is unchanged. Revision 2 corrected the first record (`d8890eb`): it removes per-operation-derived pilot-capacity figures, separates measured from modelled results, traces the production deadline, relabels the recovery traversal, and documents small-sample statistics. Original measurements and raw artifacts are unchanged.*

## 1. Scope, tooling and honesty limits

* Tooling is build-tagged `pp09feas` (and `pp04bench && pp09feas` for one real-stack counter); it never runs in routine CI. No production file changed. The exhaustive `readTurn` is untouched and is the behavioural oracle.
* **Infrastructure (deviation from "representative hardware"):** one shared 4-vCPU / 15 GiB Linux microVM, loopback only; the client, SeaweedFS and PostgreSQL share the 4 vCPUs. No TLS, RTT, loss or competing load. Per the ADR, loopback sandbox timings are *not approval evidence*; they are used here only to decide feasibility and locate the cost. Representative target hardware was unavailable in this session.
* **Pins:** SeaweedFS 4.55 `a98c9e27…` (archive SHA-256 `f156c609…`, executable `b0e48a0d…` verified); Go 1.24.7; PostgreSQL **16.15** (host package; the repository pin is 16.16 — deviation, PostgreSQL is not on the measured census path); bucket versioning + Object Lock, COMPLIANCE default 1 day; restricted runtime credential (`PutObject`, `GetObjectVersion`, `GetObjectRetention`, `ListBucketVersions`) is the identity used for every census measurement.
* **Fixture kinds (never conflated):** *complete* = genuine signed v1 chains (seq 0 `turn_received` + seq 1 terminal, exact-version bodies, predecessor binding), verified by production `turnFrom`; **4 physical refs/turn, no attachment/source objects** (the nominal 27 refs/turn path was *not* seeded). *Admission-only* = genuine signed seq-0 marker, event body not materialised (census lower bound only; not qualification). *Physical-version filler* = **not executed** (see §8). Statements are labelled *measured*, *modelled* or *projection*/*extrapolation*; unlabelled numbers are recorded measurements.

## 2. Corrected R1 candidate (what was built)

`pp09feas_r1_test.go`: (1) bounded census of `<tenant>/admissions` (**no trailing slash**, so the exact root key is seen) with validated pagination — both continuation fields, tail-of-page marker, repeated-cursor, duplicate `(key,version)`, monotonic keys, prefix, `null`/blank version ids, page/ref limits, terminal-page proof; (2) group by exact key; refuse root key, nested keys, malformed digests; (3) exact-version verification of every group with the unchanged production `slotRelaxed` using ≤N bounded workers, first error cancels; (4) duplicate `(tenant,turn)` claims across slots refuse; (5) target admission durability read; (6) scoped event-prefix census and unchanged `turnFrom`. No hint, no cross-operation cache. Every call performs its own census.

## 3. Correctness controls (before any performance data)

`go test -tags pp09feas -run TestPP09` — **PASS**. 23 scenarios × page sizes {1,2,3,1000} × workers {1,4} = 184 oracle comparisons: identical outcome class, identical exact markers/event hashes on positives, zero entries on refusals, **zero writes** on every case. Covered: positive single root; two valid signed admissions one tenant/turn (one with a complete terminal chain); the duplicate straddling page boundaries; two valid versions of one key straddling pages; unrelated malformed key; **exact `tenant/admissions` root key**; sibling `admissionsX` (ignored by both); nested key; unrelated unreadable bytes; unrelated and target read timeouts; list outage; listed-but-absent exact version; delete marker; missing event body versions; malformed events key; event-slot gap; expired target (not durable) vs expired unrelated (tolerated); other-tenant isolation. 10 pagination-stream faults plus page/ref limits are refused (`errCensus`) with no output. `TestPP09NamespaceRootKeyGapInSupersededPrototype` (both tags) **reproduces that the PP04 prefix prototype accepts the root key the oracle refuses**; the corrected candidate refuses it. No integrity weakening was found.

## 4. Native measurements — corrected-R1 lookup cost (measured; single census, one submitter, 8 workers unless stated)

**These are uncapped diagnostic measurements.** The ladder, admission-only and attribution phases ran with `context.Background()`: no 5 s deadline applied, so a number above 5 s here is a measured duration, not a successful production operation. Sample counts are small (ladder: n = 6 per cell, 500-turn tenant n = 8, mid tiers n = 6, admission-only n = 4, oracle n = 3, cold n = 1, attribution n = 4). The historical percentile statistic is `floor(p·(n−1))`, which for n = 6 reports the second-largest value as "p95"; treat every historical p95/p99 as descriptive, read the recorded `max_ms` beside it, and see §12.

Raw: `docs/pp09/raw/*.jsonl` (synthetic; SHA-256 in `docs/pp09/raw/SHA256SUMS`); tables via `scripts/pp09/summarize.py`.

| retained turns | R1 lookup p50 / historical "p95" / recorded max ms (n) | oracle (legacy) p50 ms (n = 3) | exact reads (=2 HTTP each) | pages |
|---|---|---|---|---|
| 100 | 111 / 112 / 136 (n=6) | 318 | 104 | 2 |
| 500 | 530 / 553 / 655 (n=8) | – | 504 | 2 |
| 1,000 | 836 / 877 / 928 (n=6) | 3,990 | 1,004 | 2 |
| 1,500 | 1,128 / 1,265 / 1,565 (n=6) | – | – | – |
| 2,000 | 1,776 / 2,015 / 2,186 (n=6) | 7,624 | 2,004 | 3 |
| 2,500 | 1,959 / 2,001 / 2,085 (n=6) | – | – | – |
| 3,200 | 2,470 / 2,821 / 2,862 (n=6) | 11,401 | 3,204 | 5 |
| **4,000** | **3,242 / 3,410** / 3,449 (n=6) | 14,378 | 4,004 | 5 |

Serial vs parallel at 4,000: 1/2/4/8/16 workers → 10,173 / 4,859 / 3,696 / 3,242 / 2,789 ms p50. Parallelism helps ~3.6× then saturates (CPU-bound). Cold (SeaweedFS restarted, new client): 3,596 ms at 8 workers vs 3,242 warm — no meaningful cold penalty. R1 equals the oracle's output at every native tier (checked). Listing alone is only 0.7–0.9 s at 4,000 (5 pages); **exact-version verification of the admissions is 65–70 % of the cost** (4,004 × {GetObject + GetObjectRetention}). Admission-only census (lower bound): 4,000 → 2.4–2.8 s, 8,000 → 5.4–6.3 s, 10,000 → 6.8–7.1 s at 8–16 workers (an uncapped duration already above 5 s at the ADR's 8,000-ref admission budget; no deadline was applied).

**Resources (4,000 turns, 8 workers):** client heap ≤ 24 MB, VmHWM ≤ 46 MB, ≤ ~30 goroutines; SeaweedFS RSS 0.68 GB. Memory is not the constraint. CPU is: per census, client 3.7 s CPU + SeaweedFS 5.5 s CPU on 4 vCPUs (≥ 2.3 s wall floor); pure signature/canonical decode is 0.23 ms/marker (0.9 s per 4,000).

**Per-operation diagnostic thresholds (single lookup, 8 workers; not a capacity or whole-turn statement, see §5):** the measured p50 crosses 1.5 s between 1,500 and 2,000 turns (≈ 1,750 by linear interpolation; ≈ 1,550 against a 1.2 s headroom line). The historical "p95" column is the second-largest of six observations and the recorded maxima are the honest upper-tail bound; at 4,000 turns the recorded 8-worker maximum was 3.45 s and the median 3.24 s (individual observations were not retained). A single lookup would reach 5 s at roughly 6,000 turns (**modelled** linear extrapolation, ≈ 0.8 ms/turn).

## 5. Whole-turn cost: measured legacy counts, measured R1 lookups, modelled turn

Three kinds of statement, kept separate:

1. **Measured, legacy path:** on the real Recorder + PostgreSQL + native stack (`real-stack-turn-census.jsonl`, n = 6 turns, near-empty history) one complete turn performs **14 whole-tenant `readTurn` scans** (9 in `Recorder.run`, 3 in `verifyRetained`, 2 in `finish`), 48 list calls, 337 exact reads, 27 PUTs; turn wall time median 1.26 s, historical "p95" 1.82 s (descriptive, n = 6).
2. **Measured, corrected-R1 lookup:** one census (§4). It was *not* measured inside a Recorder turn.
3. **Modelled, corrected-R1 turn (not measured):** modelled turn time ≈ (non-census work) + (number of censuses) × (median census). The accepted ADR also requires inventorying the proposed turn ID against the same view before publishing a new root, so the corrected-R1 census count is **at least the 14 legacy scans plus ≥ 1 admission-time inventory, i.e. ≥ 15, and the true count is unknown until an implementation exists** (the reuse rules, retries and reservation protocol may change it either way). Using the measured empty-history turn median (1.26 s, which also contains that scan work) as an upper-bound proxy for non-census work and 15 censuses at the measured median: ≈ 2.9 s @100 turns, ≈ 13.8 s @1,000, ≈ 50 s @4,000. **These are modelled medians only. No whole-turn p95/p99 is reported: percentiles of individual operations cannot be multiplied into whole-turn percentiles**, and none of the above was observed in a running turn.

What the model supports: at every measured history tier ≥ 100 turns, the modelled median whole-turn evidence cost exceeds the 1.5 s PF-01 median budget, and the census share grows with history (≈ 97 % at 4,000 under the model). The census-per-turn count is the dominant modelled term; listing, memory and storage latency are not.

**Hardware sensitivity (modelled, unmeasured target infrastructure):** a faster platform shrinks only the census term, and only to the extent census work is CPU-bound (here it is, with SeaweedFS and the client sharing 4 vCPUs). Non-census work (27 PUTs, PostgreSQL fsync commits) was measured only on this sandbox and may be slower or faster on target storage. Under the model, meeting a 1.5 s median at 4,000 turns with the non-census term held at the measured 1.26 s would require the whole census contribution to fall to ≈ 0.24 s, a >200× reduction from the ≈ 50 s modelled; even with zero non-census work it would need ≈ 33×. No smaller factor (e.g. "3×") restores the budget, and the true requirement depends on target-infrastructure non-census cost that was not measured.

**Per-operation diagnostic thresholds (not a capacity statement).** Treating one census as one operation against the per-operation targets, measured p50 crosses 1.5 s between 1,500 and 2,000 turns (≈ 1,750 by interpolation; ≈ 1,550 against 1.2 s with 20 % headroom). This says only where a single lookup stops fitting a 1.5 s budget; because a turn performs ≥ 15 lookups it is **not** a whole-turn-compliant capacity and must not be read as one. **No useful whole-turn-compliant envelope was established.**

## 6. Production deadline path, fence occupancy and contention

**Which waits consume the 5 s evidence deadline (source trace).** `Recorder.EvidenceTimeout` defaults to 5 s (`recorder.go` `fillDefaults`).

* `turn.emit` (append) builds `wc = wctx(ctx)` = `WithTimeout(WithoutCancel(ctx), EvidenceTimeout)` *before* anything else. That one 5 s context then covers, in order: (a) `Lifecycle.AcquireReferenceFence(wc, tenant)` (the tenant reference/protection fence wait, `records.Service`), (b) `Backend.Append(wc, e)` → `lockedWrite(ctx)` → `PG.begin(ctx)` → `Fence.lease(ctx)`: the wait on the **single-slot `f.slot` semaphore** selects on `ctx.Done()`, so **queueing for the deployment-wide fence consumes the deadline**; the PostgreSQL `Begin`/`SET LOCAL`/settings queries, the `work()` closure (every S3 list/read of the census under R1), `tx.Commit`, and the trailing `fence.Check(ctx)` (a second `lease`) all use the same `ctx`; (c) `lockedWrite` re-checks `ctx.Err()` after `work()` and withholds success if the deadline passed.
* **Detached from cancellation** (not cut short by the evidence deadline): the two fence liveness pings inside `lease` (a detached `context.Background()` bounded by `fenceTimeout` = 2 s each), the rollback cleanup (detached, `fenceTimeout`), and release calls (`WithoutCancel`). Their elapsed time is **not exempt from the clock**: it is real wall-clock time during which the original 5 s deadline keeps advancing, so a slow ping can leave less (or none) of the budget for the census and commit that follow, and `lease` re-checks `ctx.Err()` afterwards and fails the call. They are not cancelled by the deadline; they do consume it indirectly.
* `verifyRetained` uses `WithTimeout(ctx, EvidenceTimeout)` around `VerifyRetainedTurn` → `readTurn` (read-only; no fence lease).
* `Recorder.put` and `replay`/`reload` use `wctx` the same way. `Admit` itself does not call `readTurn` today; the ADR-required proposed-turn inventory would add a census inside its `lockedWrite`.

**What the historical contention measurements are.** The first-run same-tenant/cross-tenant table used an in-process mutex and `context.Background()` for waiting, and applied its 5 s context only **after** acquiring that mutex, so lock wait was neither capped nor charged to the deadline (unlike the production fence and reference-fence waits). Every attempted operation **was** counted in those rows (`ops` = submitters × 3) and the failure counter (`error` or unexpected entries) was **zero** in every row; failures were not dropped, there were none to drop. Lock occupancy was a hard-coded `0` and is not a measurement. These rows are retained unchanged as **uncapped diagnostics of service time and lock wait under a simple FIFO mutex**; they do **not** qualify production queueing, fence occupancy, or success within the production deadline, and the production fence/PostgreSQL path was not exercised. Indicative values (n = 3–24 operations per row; service p50 ≈ 3.1–3.7 s at 4,000 turns; lock wait p50 ≈ 7 s with 4 and ≈ 19.5 s with 8 same-tenant submitters) show that waits of this length exceed 5 s; under the traced production deadline those waiters would have timed out, but that outcome was not measured. The cross-tenant rows omitted the deployment-wide fence slot and are optimistic.

**Harness correction (future runs, not re-executed here).** `runContention` starts the deadline at arrival so lock wait consumes it, records every attempt with an outcome (`ok`, `timeout_waiting_for_lock`, `timeout_in_service`, `error`), reports all-attempt and ok-only statistics separately, and computes lock occupancy from measured held time. `PP09_DEADLINE=5s` selects a bounded arm; unset is labelled `uncapped-diagnostic`. The ladder (`measureAttempts`) honours the same variable, records every attempt with its elapsed time, continues after a timeout, and on an unrelated failure records that attempt and emits the cell **before** failing. Other native phases (`mid`, `admonly`, `highwater`, `attrib`, `recovery`) have no deadline arm and remain uncapped diagnostics.

**Deadline classification through the real transport (revision 3).** Production `s3transport.Client.Read` (and `Versions`) pass SDK errors through `clean()`, which returns a generic `*s3transport.Error{"transport or service failure"}` for anything that is not a 404/401/403/409/412 response, so a deadline that ends an exact read **loses its `context.DeadlineExceeded` identity**. The first harness classified timeouts with `errors.Is(err, context.DeadlineExceeded)` and therefore mis-recorded such timeouts as unrelated errors (and in the ladder would have aborted the cell without emitting it). Reproduced with the real transport against a disposable loopback HTTP fixture that never answers a `slow*` exact-version GET (`pp09feas_transport_test.go`): RED at `bd4192d` — `TestPP09HarnessClassifiesRealTransportOutcomes` reported `map[error:2 ok:1]` instead of one each of timeout/error/ok. GREEN after the fix: the harness captures the operation context's state **before** `cancel()` (`classifyOp`): deadline expired on return, or deadline identity in the error, ⇒ `timeout`, including a *late success*, matching `lockedWrite` withholding success after expiry; a failure before the deadline (e.g. an HTTP 500) stays `error`; parent cancellation stays `error`. The rule is conservative: an unrelated failure that returns after the deadline is also classed as a timeout. Timeout attempts enter all-attempt statistics and never the ok-only statistics. Production error semantics are unchanged (`TestPP09TransportDropsDeadlineIdentity` documents the behaviour and skips if production later preserves identity).

For future runs, each ladder and contention row pairs every attempt’s outcome with its elapsed milliseconds in `attempt_log`. The ladder’s R1 phase timings are success-only. Its transport counters and exact-read latency cover all attempts (including partial work); per-operation counters divide by actual attempts, not requested repetitions. HTTP requests per operation are an estimate, not an observed network request count. The ladder’s legacy oracle comparison remains an uncapped diagnostic. The historical observations are unchanged.

## 7. Minimal-chain verification traversal (not recovery or readiness qualification)

The `r1_recovery` records measure a **scratch traversal** that, per tenant, runs one admission census with exact-version verification, one bounded `events/` traversal grouped by turn, and chain verification of synthetic **two-event interrupted chains with four physical references per turn**, with ≤ 8 workers: 4,000 turns in 10.5 s (single tenant) and 12.2 s (8 × 500), 36.7 s / 35.0 s with one worker (n = 1 each). It is **not** Recorder recovery and **not** deployment readiness: it omits tenant discovery, PP01 classification, open/interrupted/expired-turn completion, restore, capacity reconciliation, authoritative lifecycle/plan/budget state, fence ownership, hint handling and realistic payloads. Separately, the existing `discoverRecovery` classified 22,000 synthetic turns (10,000 of them intentionally unmaterialised admission-only fixtures, correctly reported `missing_material`) in 159 s, a legacy whole-deployment listing path, n = 1.

Interpretation: the observed traversal **suggests** recovery-time verification is less concerning than repeated serving-path verification, because recovery pays the O(A) cost once per tenant rather than per operation. **No categorical claim is made that startup recovery is feasible or not a bottleneck at the proposed production envelope.** A coarse, unvalidated projection that nominal 27-ref turns multiply the exact reads ≈ 4.5× (≈ 50 s) is **not** a result: it assumes read counts scale with reference counts and ignores the missing recovery work above, and it should not be relied upon. PF-03 remains unmeasured.

## 8. Not executed / out of scope (stop rules)

Per the adaptive rule (a smaller tier already established failure) these were **not** run and no PASS is claimed: >100,000-ref high-water/filler arm (cap-refusal of the legacy path is already a PP04 measurement), 27-refs/turn complete turns, queue-inclusive qualification with the real fence and PostgreSQL, hint loss/restore/rollback/capacity-reservation matrix (RC/CA/LC/RB), lifecycle contention, TLS/RTT, representative hardware, CPU/IOPS profiling of target storage. PF-01–PF-04 and the EQ/RC/CA/LC/RB gates remain **unqualified**; this gate does not satisfy any part of the PF matrix.

## 9. Architecture options (separately reviewable; none implemented or recommended for approval here)

Cost model: a corrected-R1 census is Θ(A) exact-version reads per lookup, performed once per census-bearing operation (14 measured on the legacy path, ≥ 15 expected under R1, §5), so total work over a tenant's life is quadratic in history. The smallest alternatives that keep synchronous uniqueness and historical v1 authority:

1. **Bounded verified-view reuse within one protected operation** (explicit validity boundary: same paired-fence interval and tenant lock, invalidated by any write, recorded generation, never across operations/restarts). Would reduce the per-turn census count by an unquantified amount but leaves at least one O(A) pass per turn: 4,000-turn single pass is 3.2 s here, so it does not alone meet p50 ≤ 1.5 s. Cheapest; requires a source and race audit; not a cache that bypasses verification.
2. **Storage-native identity binding for new admissions** (new key layout/versioned transition): `If-None-Match`-conditional create on a key derived from canonical `(tenant, turn)` gives O(1) synchronous uniqueness for *new* turns on the pinned backend (the transport already relies on that primitive; its single-winner semantics would still need qualification on the pinned backend, as Ceph RGW failed it). Historical v1 admissions would still need exhaustive verification unless item 3 covers them; a new layout cannot erase historical ambiguity.
3. **Authenticated complete catalog / sealed checkpoint of the closed historical v1 set** (signed, produced under exclusive ownership with a full census), so the O(A) pass is paid once and new-layout admissions are O(1). Must not replace synchronous uniqueness without separate approval; completeness of a silent-omission listing remains a trusted input.
4. **Smaller envelope (no architecture change):** *not established.* The per-operation diagnostic crossing (≈ 1,750 turns for a 1.5 s median, §5) is not a whole-turn-compliant capacity, and modelled whole-turn cost exceeds the budget at every measured tier ≥ 100 turns. Any smaller-envelope proposal would need a whole-turn measurement at its history, the real fence and deadline path (§6), and maintainer-agreed queue-inclusive thresholds; none exists here. Stage B (100,000 turns) is not reachable by a linear census: 25× the 4,000-turn per-operation diagnostic is ≈ 80 s, a modelled extrapolation only.

## 10. Qualification budget inputs for maintainer consideration (not capacity claims, not approved)

These restate the accepted provisional targets in forms a future measurement could assert; they are not derived from, and do not endorse, any capacity: whole-turn evidence-service p50 ≤ 1.5 s and p95 ≤ 3 s (PF-01) counted across **all** evidence operations of a turn with provider time excluded; 5 s per-operation bound unchanged with fence and reference-fence wait counted against it (§6); at least 20 % headroom; ≤ 8 verification workers per operation and bounded queues (ADR); startup recovery ≤ 5 min measured on full Recorder recovery, not a traversal; client heap/RSS budgets to be frozen on target hardware (this sandbox observed ≤ 24 MB heap / 46 MB RSS for one census). Queue-inclusive latency thresholds are **not proposed**; they need maintainer agreement (PF-02). Any re-measurement should use the corrected harness arms (§6, §12), ≥ 20 samples per tail-bearing cell, and target hardware.

## 11. Evidence custody and reproduction

Raw synthetic measurement JSONL and the one real-stack counter are committed unchanged under `docs/pp09/raw/` (no credentials; loopback endpoints; synthetic tenants). Private items (credentials, IAM config, SeaweedFS data dir and server logs, the PostgreSQL scratch cluster) lived only on the ephemeral session container and are **not durably retained**; no maintainer-accessible private store was available, so no private-archive hash transfer is claimed and nothing inaccessible was recovered. The PP04 raw archive remains unrecovered (documented nonblocking custody limitation).

**Verify committed artifacts** (hashes, and that `docs/pp09/tables.md` is exactly what `summarize.py` produces from the committed raw data):

```bash
scripts/pp09/verify-artifacts.sh
```

**Correctness controls** (no services; build tag `pp09feas`; includes the deterministic percentile, deadline-propagation and contention-recording tests):

```bash
go test -tags pp09feas -count=1 -run '^TestPP09' ./internal/evidence
```

**Namespace-root regression** (needs both tags because it compares against the superseded PP04 prototype):

```bash
go test -tags 'pp09feas pp04proto' -count=1 -run '^TestPP09NamespaceRootKeyGapInSupersededPrototype$' -v ./internal/evidence
```

**Native campaign.** Pinned loopback SeaweedFS, then a fresh bucket. Environment variables must be *exported* (or set with `env`) so the **test binary** sees them; prefixing only `go test -c` does not:

```bash
S=$(mktemp -d); scripts/pp09/start-seaweed.sh /path/to/weed "$S/priv"      # verifies the executable SHA-256 pin
export PP04_S3_ENDPOINT=http://127.0.0.1:7481 PP04_S3_BUCKET=charter-pp09-protected
export PP04_S3_ADM_ACCESS=$(python3 -c "import json,sys;print(json.load(open('$S/priv/admin.json'))['access'])")
export PP04_S3_ADM_SECRET=$(python3 -c "import json,sys;print(json.load(open('$S/priv/admin.json'))['secret'])")
go run scripts/pp04/provision-bucket.go
go test -tags pp09feas -c -o "$S/pp09.test" ./internal/evidence
export PP09_PRIV="$S/priv" PP09_OUT="$S/results.jsonl" PP09_REQUIRE_NATIVE=1   # REQUIRE_NATIVE: fail instead of skip
```

*Fresh fixture creation* (empty bucket). The ladder seeds turns `[PP09_HAVE, PP09_TURNS)` of tenant `hot`; `PP09_HAVE` must equal what already exists because creates are conditional and fail on a duplicate key. **Phases that target turn `t002000` (`attrib`, `highwater`, `contention`) and `recovery` require the 4,000-turn `hot` fixture, and `contention`/`recovery` also require the 8 × 500 tenants from the `tenants` phase**, so establish them first, in this order:

```bash
PP09_HAVE=0 PP09_TURNS=4000 PP09_REPS=6 "$S/pp09.test" -test.run '^TestPP09NativeLadder$' -test.v   # hot tenant, 4,000 complete turns
PP09_PHASE=tenants,mid,admonly "$S/pp09.test" -test.run '^TestPP09NativePhases$' -test.v          # c0-c7 x 500, m1500/m2500, adm (fresh bucket only)
PP09_PHASE=attrib,recovery,contention "$S/pp09.test" -test.run '^TestPP09NativePhases$' -test.v    # reuse the fixtures above
```

(The historical run seeded `hot` incrementally through 100, 1,000, 2,000, 3,200 and 4,000, measuring at each; a single `PP09_TURNS=4000` call measures only the 4,000 tier.) `filler` and `highwater` were not run; `highwater` additionally needs `filler`.

*Reuse of existing retained history* (no seeding; measure only): `PP09_HAVE=4000 PP09_TURNS=4000`. Deadline arm: add `PP09_DEADLINE=5s` (unset = uncapped diagnostic, labelled in each record); with it the ladder and contention phases record timeouts as outcomes.

**Real-stack census counter** (real Recorder + disposable PostgreSQL + native bucket; legacy path under test, small history; `CHARTER_TEST_DATABASE_URL` must name a disposable database):

```bash
export CHARTER_TEST_DATABASE_URL='postgres://…@127.0.0.1:<port>/<db>?sslmode=disable' PP04_STORE=native PP04_OUT="$S/turnops.jsonl"
export PP04_S3_RT_ACCESS=$(python3 -c "import json;print(json.load(open('$S/priv/runtime.json'))['access'])") PP04_S3_RT_SECRET=$(python3 -c "import json;print(json.load(open('$S/priv/runtime.json'))['secret'])")
export PP04_S3_ADM_ACCESS=$(python3 -c "import json;print(json.load(open('$S/priv/records.json'))['access'])") PP04_S3_ADM_SECRET=$(python3 -c "import json;print(json.load(open('$S/priv/records.json'))['secret'])")
go test -tags 'pp04bench pp09feas' -count=1 -run '^TestPP09TurnCensusCount$' ./internal/records
```

(The census counter uses the `records` credential for the records-scoped identity, as the PP04 harness does.) These commands were validated in this revision only for the correctness controls, the artifact verification and the explicit-failure-on-skip behaviour; the native commands are the ones used in the original run with the environment scoping corrected, and the native campaign was **not** repeated.

## 12. Statistics: historical convention and future convention

* **Historical (first PP09 run, preserved byte-for-byte; hashes in `SHA256SUMS`):** `p50/p95/p99 = sorted[floor(p·(n−1))]` of at most six to eight observations per cell (see §4 for n), plus `max_ms`. For n = 6 this reports the **second-largest** value as p95 and p99; it understates upper-tail observations. Individual observations were not retained, so no corrected historical percentile can be computed and none is claimed. Use the recorded `max_ms` for the upper bound and treat all historical tail figures as descriptive, not qualification-grade.
* **Future runs (implemented, unit-tested, not run natively):** nearest-rank `sorted[ceil(p·n) − 1]`; every record keeps all observations (`obs_ms`), a `convention` label and a `tail_grade` (descriptive-only n < 20; p95-estimable n ≥ 20; p99-estimable n ≥ 100). Failed or timed-out attempts are recorded with outcomes rather than dropped, and all-attempt and ok-only statistics are reported separately. Qualification-grade claims need target hardware and these sample sizes.
