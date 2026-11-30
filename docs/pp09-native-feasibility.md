# PP09 native feasibility gate — decision record (#32)

Refs #32 (part of #23), #29. Predecessor: #27 / PR #43 (merge `90429ff`). Publication PR: #44.
**Disposition: `ARCHITECTURE_REVISION_REQUIRED`** for the provisional Stage A envelope (25 users, 8 concurrent submitters, 4,000 retained turns). Corrected R1 preserves every integrity guarantee tested, but its synchronous per-operation census is the dominant cost and cannot meet the targets on the measured infrastructure. This record stops at the maintainer gate: nothing here implements or authorizes a new architecture, merges, closes #32, or promotes a profile.

## 1. Scope, tooling and honesty limits

* Tooling is build-tagged `pp09feas` (and `pp04bench && pp09feas` for one real-stack counter); it never runs in routine CI. No production file changed. The exhaustive `readTurn` is untouched and is the behavioural oracle.
* **Infrastructure (deviation from "representative hardware"):** one shared 4-vCPU / 15 GiB Linux microVM, loopback only; the client, SeaweedFS and PostgreSQL share the 4 vCPUs. No TLS, RTT, loss or competing load. Per the ADR, loopback sandbox timings are *not approval evidence*; they are used here only to decide feasibility and locate the cost. Representative target hardware was unavailable in this session.
* **Pins:** SeaweedFS 4.55 `a98c9e27…` (archive SHA-256 `f156c609…`, executable `b0e48a0d…` verified); Go 1.24.7; PostgreSQL **16.15** (host package; the repository pin is 16.16 — deviation, PostgreSQL is not on the measured census path); bucket versioning + Object Lock, COMPLIANCE default 1 day; restricted runtime credential (`PutObject`, `GetObjectVersion`, `GetObjectRetention`, `ListBucketVersions`) is the identity used for every census measurement.
* **Fixture kinds (never conflated):** *complete* = genuine signed v1 chains (seq 0 `turn_received` + seq 1 terminal, exact-version bodies, predecessor binding), verified by production `turnFrom`; **4 physical refs/turn, no attachment/source objects** (the nominal 27 refs/turn path was *not* seeded). *Admission-only* = genuine signed seq-0 marker, event body not materialised (census lower bound only; not qualification). *Physical-version filler* = **not executed** (see §8). Everything below is *measured* unless marked **projection**.

## 2. Corrected R1 candidate (what was built)

`pp09feas_r1_test.go`: (1) bounded census of `<tenant>/admissions` (**no trailing slash**, so the exact root key is seen) with validated pagination — both continuation fields, tail-of-page marker, repeated-cursor, duplicate `(key,version)`, monotonic keys, prefix, `null`/blank version ids, page/ref limits, terminal-page proof; (2) group by exact key; refuse root key, nested keys, malformed digests; (3) exact-version verification of every group with the unchanged production `slotRelaxed` using ≤N bounded workers, first error cancels; (4) duplicate `(tenant,turn)` claims across slots refuse; (5) target admission durability read; (6) scoped event-prefix census and unchanged `turnFrom`. No hint, no cross-operation cache. Every call performs its own census.

## 3. Correctness controls (before any performance data)

`go test -tags pp09feas -run TestPP09` — **PASS**. 23 scenarios × page sizes {1,2,3,1000} × workers {1,4} = 184 oracle comparisons: identical outcome class, identical exact markers/event hashes on positives, zero entries on refusals, **zero writes** on every case. Covered: positive single root; two valid signed admissions one tenant/turn (one with a complete terminal chain); the duplicate straddling page boundaries; two valid versions of one key straddling pages; unrelated malformed key; **exact `tenant/admissions` root key**; sibling `admissionsX` (ignored by both); nested key; unrelated unreadable bytes; unrelated and target read timeouts; list outage; listed-but-absent exact version; delete marker; missing event body versions; malformed events key; event-slot gap; expired target (not durable) vs expired unrelated (tolerated); other-tenant isolation. 10 pagination-stream faults plus page/ref limits are refused (`errCensus`) with no output. `TestPP09NamespaceRootKeyGapInSupersededPrototype` (both tags) **reproduces that the PP04 prefix prototype accepts the root key the oracle refuses**; the corrected candidate refuses it. No integrity weakening was found.

## 4. Native measurements (single census, one submitter, 8 workers unless stated)

Raw: `docs/pp09/raw/*.jsonl` (synthetic; SHA-256 in `docs/pp09/raw/SHA256SUMS`); tables via `scripts/pp09/summarize.py`.

| retained turns | R1 op p50 / p95 ms | oracle (legacy) p50 ms | exact reads (=2 HTTP each) | pages |
|---|---|---|---|---|
| 100 | 111 / 112 | 318 | 104 | 2 |
| 500 | 530 / 553 | – | 504 | 2 |
| 1,000 | 836 / 877 | 3,990 | 1,004 | 2 |
| 1,500 | 1,128 / 1,265 | – | – | – |
| 2,000 | 1,776 / 2,015 | 7,624 | 2,004 | 3 |
| 2,500 | 1,959 / 2,001 | – | – | – |
| 3,200 | 2,470 / 2,821 | 11,401 | 3,204 | 5 |
| **4,000** | **3,242 / 3,410** | 14,378 | 4,004 | 5 |

Serial vs parallel at 4,000: 1/2/4/8/16 workers → 10,173 / 4,859 / 3,696 / 3,242 / 2,789 ms p50. Parallelism helps ~3.6× then saturates (CPU-bound). Cold (SeaweedFS restarted, new client): 3,596 ms at 8 workers vs 3,242 warm — no meaningful cold penalty. R1 equals the oracle's output at every native tier (checked). Listing alone is only 0.7–0.9 s at 4,000 (5 pages); **exact-version verification of the admissions is 65–70 % of the cost** (4,004 × {GetObject + GetObjectRetention}). Admission-only census (lower bound): 4,000 → 2.4–2.8 s, 8,000 → 5.4–6.3 s, 10,000 → 6.8–7.1 s at 8–16 workers (**already beyond the 5 s bound at the ADR's 8,000-ref admission budget**).

**Resources (4,000 turns, 8 workers):** client heap ≤ 24 MB, VmHWM ≤ 46 MB, ≤ ~30 goroutines; SeaweedFS RSS 0.68 GB. Memory is not the constraint. CPU is: per census, client 3.7 s CPU + SeaweedFS 5.5 s CPU on 4 vCPUs (≥ 2.3 s wall floor); pure signature/canonical decode is 0.23 ms/marker (0.9 s per 4,000).

**Threshold location (single op, 8 workers):** p50 ≤ 1.5 s crosses between 1,500 and 2,000 turns (~1,750); with the required 20 % headroom (p50 ≤ 1.2 s) ≈ **1,550 turns**. p95 ≤ 3 s crosses at ~3,500 (≈ 2,900 with headroom). The 5 s bound is reached at roughly 6,000 turns (**projection**, linear ≈ 0.8 ms/turn).

## 5. Whole-turn cost and the real dominant bottleneck

On the real Recorder + PostgreSQL + native stack (`real-stack-turn-census.jsonl`, 6 turns, empty history) one complete turn performs **14 whole-tenant scans** (`readTurn`: 9 in `Recorder.run`, 3 in `verifyRetained`, 2 in `finish`), 48 list calls, 337 exact reads, 27 PUTs; empty-history turn wall p50 1.26 s / p95 1.82 s. Under corrected R1 each of those scans is a full census, so **repeated synchronous admission verification costs ≈ 14 × census per turn** (**projection from measured op count × measured census**): 1.6 s @100, 11.7 s @1,000, 15.8 s @1,500, 45 s @4,000 of evidence-service time — vs 1.2–1.8 s for everything else. At 4,000 turns the census is > 95 % of complete-turn evidence cost. The whole-turn p50 ≤ 1.5 s target is already exceeded at ≈100 retained turns, matching the PP04 observation (~65 turns for the legacy path). Reading the evidence-service target per operation instead of per turn, the per-op limit is ≈1,550 turns. **Dominant bottleneck: O(A) exact-version verification of every tenant admission, repeated per operation, ~14× per turn** — not listing, memory, or storage latency.

Hardware is not decisive: even a 3× faster platform moves the 4,000-turn census to ~1.1 s but whole-turn to ~15 s; ≈ 30× would be needed for whole-turn p50 ≤ 1.5 s at 4,000.

## 6. Fence / tenant-lock occupancy and contention

Code audit: `Fence.lease` takes a **single-slot** semaphore (`f.slot`) and `lockedWrite` holds it for the whole `work` closure; under R1 that closure contains the census. So the writer fence is occupied for the full census, and (by that code) **all evidence writes in a deployment, across tenants, serialize on it**; waiting for the slot is bounded only by the caller's context. The harness *models* the tenant lock with an in-process mutex held across each census, so the table below is a service-time/queue model on real native calls, not a fence run:

| scenario (3 ops/submitter, 5 s cap on service) | service p50/p95 ms | lock wait p50/p95 ms | arrival→response p50/p95/max ms | ops/s | failures |
|---|---|---|---|---|---|
| same tenant 4,000 turns ×1 | 3,744 / 3,744 | 0 | 3,744 / 3,744 / 4,330 | 0.25 | 0 |
| same tenant 4,000 ×4 | 3,334 / 3,596 | 7,086 / 10,377 | 10,377 / 13,710 / 17,306 | 0.30 | 0 |
| same tenant 4,000 ×8 | 3,078 / 3,559 | 19,521 / 21,809 | 22,889 / 25,448 / 26,392 | 0.32 | 0 |
| 8 tenants × 500, 4 submitters, **no shared lock** | 1,187 / 1,264 | 0 | 1,187 / 1,264 / 1,270 | 3.39 | 0 |
| 8 tenants × 500, 8 submitters, **no shared lock** | 2,114 / 2,260 | 0 | 2,114 / 2,260 / 2,269 | 3.73 | 0 |

The cross-tenant rows omit the deployment-wide fence slot and are therefore optimistic; honest serialization would add ≈ (n−1) × 0.53 s per op (500-turn census p50 0.53 s). **Projection:** with 8 submitters interleaving at operation granularity, per-op wait ≈ 7 × service; keeping that under the 5 s bound requires service ≤ ~0.62 s, i.e. **≈ 650 retained turns (≈ 480 with 20 % headroom)** — *if* the evidence deadline covers fence wait (not verified by test). Sustained turn rate under the fence ≈ 1 / (14 × census): ~80 turns/h at 4,000, ~230/h at 1,500, ~480/h at 500 — against a 250/day, 60/h burst workload, throughput is not the issue; **queue-inclusive latency and the 5 s bound are**. Queue depth ≤ 16 is not the binding limit.

## 7. Startup recovery (not the bottleneck)

R1-style recovery (per tenant: admission census + one bounded `events/` traversal grouped by turn for orphan/malformed-slot detection + chain verification, ≤ 8 workers): **4,000 turns in 10.5 s (single tenant) / 12.2 s (8×500)** with 8 workers; 36.7 s / 35.0 s serial. The existing legacy `discoverRecovery` classified 22,000 turns (incl. 10,000 intentionally unmaterialised admissions, correctly reported `missing_material`) in 159 s. Both are far inside the 5-minute target at 4,000 turns; at the nominal 27 refs/turn (≈ 4.5× the exact reads) a **projection** is ≈ 50 s. Recovery is feasible; hint-rebuild, restore and fault arms were not run (§8).

## 8. Not executed / out of scope (stop rules)

Per the adaptive rule (a smaller tier already established failure) these were **not** run and no PASS is claimed: >100,000-ref high-water/filler arm (cap-refusal of the legacy path is already a PP04 measurement), 27-refs/turn complete turns, queue-inclusive qualification with the real fence and PostgreSQL, hint loss/restore/rollback/capacity-reservation matrix (RC/CA/LC/RB), lifecycle contention, TLS/RTT, representative hardware, CPU/IOPS profiling of target storage. PF-01–PF-04 and the EQ/RC/CA/LC/RB gates remain **unqualified**; this gate does not satisfy any part of the PF matrix.

## 9. Architecture options (separately reviewable; none implemented or recommended for approval here)

Cost model: R1 is Θ(A) exact-version reads per operation × ≈14 operations/turn, quadratic in history. The smallest alternatives that keep synchronous uniqueness and historical v1 authority:

1. **Bounded verified-view reuse within one protected operation** (explicit validity boundary: same paired-fence interval and tenant lock, invalidated by any write, recorded generation, never across operations/restarts). Cuts 14 → ≥ 1–3 censuses/turn but leaves ≥ 1 O(A) pass per turn: 4,000-turn single pass is 3.2 s here, so it does not alone meet p50 ≤ 1.5 s. Cheapest; requires a source and race audit; not a cache that bypasses verification.
2. **Storage-native identity binding for new admissions** (new key layout/versioned transition): `If-None-Match`-conditional create on a key derived from canonical `(tenant, turn)` gives O(1) synchronous uniqueness for *new* turns on the pinned backend (the transport already relies on that primitive). Historical v1 admissions would still need exhaustive verification unless item 3 covers them; a new layout cannot erase historical ambiguity.
3. **Authenticated complete catalog / sealed checkpoint of the closed historical v1 set** (signed, produced under exclusive ownership with a full census), so the O(A) pass is paid once and new-layout admissions are O(1). Must not replace synchronous uniqueness without separate approval; completeness of a silent-omission listing remains a trusted input.
4. **Smaller envelope (no architecture change):** per-op single-submitter ≈ **1,500 retained turns**; with 8 concurrent submitters ≈ **500 turns** (this sandbox; **projections** above, representative hardware unmeasured). At the suggested 250 turns/day average that is exhausted in ≈ 2–6 days, and Stage B (100,000 turns; census ≈ 80 s/op, **projection**) is unreachable. This is why the disposition is architecture revision rather than a smaller envelope.

## 10. Proposed qualification budgets for maintainer approval (inputs, not capacity claims)

Per-operation evidence-service p50 ≤ 1.2 s and p95 ≤ 2.4 s (20 % headroom) at every history tier; 5 s operation bound unchanged; whole-turn evidence-service p50 ≤ 1.5 s counted over **all** operations of a turn with provider excluded; fence-held time per operation ≤ 0.5 s; max in-flight evidence operations per deployment 8, queue ≤ 16, fence wait counted against the 5 s bound; client heap ≤ 256 MB and ≤ 8 verification workers per operation (measured 24 MB / ≤ 16 workers); ≤ 5,000 HTTP requests/operation until a design reduces it; startup recovery ≤ 5 min with ≤ 8 workers (measured 10–12 s at 4,000 4-ref turns). Queue-inclusive arrival→response thresholds are **not proposed as approved numbers**; they need maintainer agreement (PF-02). Candidate re-measurement set after any approved design: ladder 0/100/1,000/3,200/4,000 plus 27-refs/turn and >100,000-ref high-water on representative hardware.

## 11. Evidence custody and reproduction

Raw synthetic measurement JSONL and the one real-stack counter are committed under `docs/pp09/raw/` (no credentials, endpoints are loopback, tenants synthetic). Private items (credentials, IAM config, SeaweedFS data dir and server logs, the PostgreSQL scratch cluster) lived only on the ephemeral session container and are **not durably retained**; no maintainer-accessible private store was available in this session, so no private-archive hash transfer is claimed. The PP04 raw archive was not recoverable (original source absent); the documented nonblocking custody limitation stands.

```bash
go test -tags pp09feas -count=1 -run TestPP09 ./internal/evidence                 # correctness controls, no services
go test -tags 'pp09feas pp04proto' -count=1 -run TestPP09 ./internal/evidence     # + superseded-prototype root-key regression
scripts/pp09/start-seaweed.sh <weed> <private-dir>                                 # pinned loopback SeaweedFS (hash-checked)
# provision bucket with scripts/pp04/provision-bucket.go, then:
PP09_PRIV=<private-dir> PP09_OUT=<jsonl> PP09_HAVE=0 PP09_TURNS=4000 go test -tags pp09feas -c -o pp09.test ./internal/evidence && ./pp09.test -test.run TestPP09NativeLadder
PP09_PHASE=tenants,mid,admonly,attrib,recovery,contention ./pp09.test -test.run TestPP09NativePhases
```
