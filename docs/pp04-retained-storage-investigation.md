# PP04 — Retained-storage scalability and architecture investigation

| | |
|---|---|
| Issue | [#27](https://github.com/Zutfen-LLC/charter/issues/27) (part of tracker [#23](https://github.com/Zutfen-LLC/charter/issues/23)) |
| Mode | **Investigation and design recommendation only.** No production code, schema, storage layout or ownership-fence change. |
| Base (current `main`) | `6c78f3be8dce1d4da284c41db3c624d2d2d98b1c` (PP03 merged) |
| Audited baseline | `06c66d9344a298f343e288152e9705d070e7d26c` |
| Gate | Independent maintainer design review. Nothing here is implemented, merged or closed. |

> Historical investigation at `f218f0712832b6ac5f878328bf93120fc39e6f02`. The measurements and limitations below are retained as recorded. The [revised R1 ADR](pp04-retained-storage-adr.md) supersedes the design recommendations and stage gates in §§7–11, including the hint-only equivalence claim, whole-namespace fallback, counting proposal and rollback. See the [revised PP09 acceptance specification](pp09-retained-storage-acceptance.md).

Evidence labels used throughout: **[M]** measured in this campaign, **[P]** projection from measured constants, **[J]** architectural judgment.

---

## 1. Executive decision summary

**Is the current retained backend sufficient for a limited customer pilot? No — not without change.** The failure does not come from storage capacity or from a missing database index. It comes from one structural property: *every serving, lifecycle and recovery operation re-derives its answer by scanning and re-verifying the whole tenant (or whole deployment) namespace.*

What was measured:

1. **First materially unacceptable behavior: startup becomes impossible at about 65 retained turns.** Startup recovery runs under a single 5 s window (the `Recorder.EvidenceTimeout` default, unchanged by `cmd/charter/main.go`). Against pinned native SeaweedFS 4.55 it costs about 75–90 ms per retained turn. It passed at 10, 30 and 50 turns (0.8, 2.4, 4.3 s) and **failed closed at 70 and 100 turns** with `storage_unknown` for the unresolved turns, which makes `charter` refuse to start. **[M]**
2. **Per-turn latency grows linearly with tenant history.** A completed 12-event turn costs 1.0 s on an empty tenant and 10.0 s p50 at 100 retained turns (fit: ≈ 1.03 s + 95 ms × retained turns, R² 0.993). Every completed turn performs exactly **14 whole-tenant namespace scans** (11 `Append`, 3 `Load`/verify), each listing all ~27 versions per retained turn and re-reading and signature-verifying every admission marker. Call counts are deterministic: reads per turn = 295 + 14·N, versions listed = 75 + 378·N (R² = 1.0). **[M]**
3. **The writer fence turns that scan into a global throughput limit.** The scan runs *inside* the paired ownership fence, so all tenants' writes queue behind it. Throughput is flat at 1/service-time regardless of client count; latency is queue depth × service time, and once queue waits exceed the 5 s bounds turns fail closed: on native storage with only 50 retained turns, **16 concurrent clients on one tenant failed 60 of 64 turns** (all withheld, none released). **[M]**
4. **Hard limits sit above the soft ones.** `Client.Versions` fails at more than 100,000 listed versions, which at 27 versions per turn is about **3,700 turns per tenant** for serving and per *deployment* for recovery. On native storage, listing alone costs ~0.15 ms per version, so the 5 s write/recovery bound is crossed far earlier (recovery broke at 25,000 listed versions). Past 100,000, `Load` and inventory fail with `listing limit exceeded`, new turns are withheld, and **startup recovery is refused for every tenant**. **[M]**
5. **Lifecycle operations are quadratic.** Placing a hold over a matter of M turns in a tenant of N turns costs ≈ M scans of N admissions. Purging one turn costs a shared-reference scan over all N siblings: 940, 2,900 and 9,960 reads per purged turn at 30, 60 and 120 retained turns. That scan runs **while holding the tenant protection lock**, so it blocks every new capture in that tenant: at 120 retained turns a capture arriving during a purge **timed out** at the 5 s bound (another tenant was unaffected). **[M]**
6. Every failure observed was **explicit and fail-closed**: no output released, no model dispatch, no silent truncation, no unauthorized deletion, no unprotected version after a concurrent hold placement. One pre-existing trust assumption is documented in §6: the backend relies on the storage listing being complete.

**Recommendation (§8): "scoped, verified-hint lookup" — the smallest change that removes the history dependence without adding a second authority.**

- Resolve a turn by exact admission key (carried by the Recorder, persisted as a *non-authoritative, rebuildable* PostgreSQL hint, derived from the request on replay) instead of scanning the tenant. The hinted marker is read by exact key and verified by the same signature, coordinate and predecessor-chain checks as today. A missing, stale, wrong or forged hint falls back to today's full scan. Prototype: identical results, flat cost (12 versions listed, 29 reads at every history size, versus 2,700 / 128 at 100 turns). **[M]**
- Narrow listings to the prefix actually needed; take one reference snapshot per lifecycle operation instead of one scan per turn; give startup recovery its own configurable budget, per-tenant enumeration and parallel *reads*; add admission-time capacity backpressure before any dispatch.
- No change to object layout, signed commit schema, exact-version receipts, historical evidence, or the ownership fence. No migration of stored evidence.

**What is deliberately not recommended now:** an authoritative catalog/index (it would become a second preservation authority), a replacement of the fence, and a storage-layout change. Authenticated recovery checkpoints and per-turn object scoping are staged behind measured gates (§7, §10).

**Proposed envelope (§9):** Stage A supports a limited pilot of ≤ 25 users and ≤ 4,000 retained turns per deployment with flat per-turn overhead (target p50 ≤ 1.5 s, p95 ≤ 3 s on the reference lab) and ≤ 5 min startup. Anything larger (50–100 users or ≥ 90 days at 10 turns/user/day) requires Stage B.

**Approval requested at the design gate:** approve R1 as the PP09 (#32) architecture, the Stage A/B/C gating, and the open decisions in §11. No implementation was done here.

---

## 2. Current architecture and complexity inventory

Notation: **N** admitted turns in a tenant, **D** turns in the deployment, **V ≈ 27** object versions per completed turn, **L = 12** events per turn, **M** turns matched by a hold/matter, **R = V·N** versions listed by a tenant scan.

### 2.1 Namespace growth per turn [M]

All keys are `charter/v1/<deployment>/<tenant>/…`. One completed synthetic turn creates, on average, **27 versions** (PUTs 27.0–27.4; versions per retained turn measured as 272/10 in a listing):

| Namespace | Versions per turn | Notes |
|---|---|---|
| `admissions/<digest>` | 1 | signed admission marker (event 0); digest = H(tenant, project, custodian, idempotency key) |
| `events/<turn>/<seq>` | 11 | signed commit slot per event 1…11 |
| `data/events/<turn>/<event-hash>` | 12 | canonical event bytes |
| `data/objects/<sha256>` | 3 new (+ shared sources) | content-addressed **input**, **sealed outbound request** and **output**; each **source excerpt** is a further object written once per distinct bytes and shared by every turn that cites it (the request object also embeds the sources inline) |

Bytes: 35.4–37.1 KB stored per turn for ~2.6 KB of submitted + returned content (small payload) — about 14× write amplification, dominated by event/commit JSON. Reads are far larger: ~390 KB per turn at zero history plus ~29 KB per retained turn (every append re-reads and re-verifies earlier material). See §4.5 for the moderate payload.

### 2.2 Call-path inventory

Source: `internal/evidence/retention_backend.go`, `retention_write.go`, `retention_recovery.go`, `s3transport/client.go`, `internal/records/{service,dispose}.go`. "Scan" = `Versions(prefix)` over a namespace; each `Read` is **two** HTTP requests (GET + GetObjectRetention).

| # | Path (trigger) | Storage work | Scope | Cost [source + M] | Under writer fence |
|---|---|---|---|---|---|
| 1 | `Admit` new turn | exact-key list+read per object, create, read-back, slot create, `exactSlot` | exact keys | O(objects); **independent of N** | yes |
| 2 | `Admit` replay (same key) | `exactSlot` + `eventData` | exact key | O(objects) | yes |
| 3 | `Append` ×11 per turn | `readTurn`: tenant scan → verify **every** admission (GET+retention+Ed25519) → re-verify the target chain → publish | **tenant** | 1 scan of V·N refs, N admission reads, O(V·N²) client compares in `slotRelaxed`, O(L²) chain | **yes** (scan inside the fence) |
| 4 | `Load` / `VerifyRetainedTurn` / `LoadRetainedObjects` (replay, delivery authorization, API) | `readTurn` | tenant | as #3 without writes | no |
| 5 | `TurnVersionRefs` (hold protection) | `readTurn` | tenant | as #4 | no |
| 6 | `TurnDisposalRefs`, `TurnNamespaceRefs` | tenant scan + verify every admission + turn chain | tenant | O(V·N) + N reads | no |
| 7 | `InventoryTurns[WithGaps]` | tenant scan + every admission + every event-0 | tenant | O(V·N) + 2N reads | no |
| 8 | `TurnTerminal` | `events/<turn>/` scan + 2 reads | turn | O(L) | no |
| 9 | `LoadExportReadback` | exact versions only, never lists | exact | O(L) | no |
| 10 | Startup `discoverRecovery` | **deployment** scan + every admission + full chain of every turn | **deployment** | O(V·D) refs, O(D·L) reads, **one 5 s window** | before HTTP |
| 11 | `records.Place` / `Release` / `requiredVersions` | `inventory` + `turnReferenceSet` per matching turn (= #6 each) | tenant × M | O(M·(V·N) + M·N reads) | no |
| 12 | `FinishPurge` shared-reference scan | `turnReferenceSet` for every sibling turn | tenant × N | O(N²) per purged turn | no |
| 13 | `Sweep` | `inventory` + `TurnTerminal` per turn | tenant | O(V·N + N·L) | no |

Measured per-completed-turn: **14 namespace scans** (`namespace_scans` counter: exactly 14), 48 `Versions` calls in total, 27 PUTs, 295 + 14·N exact-version reads (590 + 28·N HTTP requests) [M].

### 2.3 Listing limits and pagination [M + source]

`s3transport.Client.Versions` (`client.go:215`) uses the AWS paginator and fails closed:

- more than **1,000 pages** → `listing limit exceeded`; more than **100,000 versions + delete markers** → `listing limit exceeded`. With 1,000-key pages the 100,000-version cap binds first (100 pages).
- every page is validated: malformed or duplicate identities, a truncated page without a valid continuation marker, a continuation marker not found on the page, or a marker moving backwards → `malformed listing`. **No partial result is ever returned.**
- executable evidence: native run crossed 100,000 versions in one tenant namespace; the listing ran 18 s and returned `listing limit exceeded` (§4.6).

### 2.4 Writer fence scope [source + M]

`lockedWrite` (`retention_write.go:18`) leases the single owner session (`Fence.slot`, capacity 1), opens a PostgreSQL transaction on it, runs the **entire** storage operation (lists, reads, creates, read-backs) inside it, then commits and re-checks both lock sessions. `docs/fence-ownership.md`: "The owner session serializes evidence transactions, which limits write concurrency by design." Consequence: item #3's tenant scan is serialized across **all tenants and users of the process**. Measured throughput is flat in client count (§4.4). A second, finer lock sits in the capture path: every reference-acquiring write (admission, append, object staging) takes the **per-tenant protection lock** (`AcquireReferenceFence`, `lockProtection`), and hold placement/release (`withProtection`) and the disposal shared-reference scan (`FinishPurgeTx`) hold the same lock while they scan. Lock hold time therefore equals scan time. Sampled PostgreSQL sessions waiting on a lock: ≈ 1.1–1.9 on average at 4–16 same-tenant clients and 0 with independent tenants (§4.4), consistent with queueing on this lock.

### 2.5 Shared-object dependencies [source + M]

Content-addressed objects (`data/objects/<sha256>`) are shared by every turn that references identical bytes. Consequences: hold establishment must resolve the reference set of every turn that could share a claimed version (`requiredVersions`), and disposal runs a shared-reference scan over all sibling turns before it may delete an object (`retained_shared`). This is correct and fail-closed, but it is the source of #11/#12's quadratic cost.

### 2.6 Recovery complexity [source + M]

`Recorder.Recover` (`recorder.go:1129`): one `wctx` (5 s) bounds `discoverRecovery`, which scans the whole deployment, reads each admission, and fully re-verifies **every** turn's chain (≈ 29 reads per turn), including terminal turns. Any error — including exceeding the window — returns `evidence recovery: …` from startup (`main.go:273`) before HTTP is served.

---

## 3. Reproducible measurement methodology

### 3.1 Environments

| | A. Instrumented fake transport | B. Native |
|---|---|---|
| Storage | in-memory `fenceMem` (existing C07 test fake) wrapped by a counting layer | **SeaweedFS 4.55** (`a98c9e27185c`), release archive SHA-256 `f156c609…b45c`, binary `b0e48a0d…1d36`, checked against the pins in `docs/retention-qualification.md`; bucket: versioning + Object Lock, default COMPLIANCE 1 day; separate runtime identity (no `PutObjectRetention`, `UseBucketDefault`) and records identity |
| PostgreSQL | 16.15 (Ubuntu package), loopback `127.0.0.1:55433`, fsync on | same server |
| Purpose | deterministic call accounting, fault injection, large history | latency, throughput, contention, restart, listing ceiling |
| Pinning | CPU 0/1 via `taskset` | CPU 2–3 via `taskset` for the client and SeaweedFS (they share 2 vCPUs); PostgreSQL was a single unpinned server shared by both campaigns |

Hardware: Intel Xeon @ 2.30 GHz, 4 vCPU, 16 GB RAM, Linux 6.18, Go 1.24.7. All services bind to loopback literals; credentials are generated per run and never printed. Synthetic provider only (deterministic `ModelFunc`), no external calls. Source under test: `6c78f3be` plus the additive tooling in this change.

**Deviations from the pinned lab:** PostgreSQL is the Ubuntu 16.15 package, not the Alpine 16.16 image (no container runtime in this sandbox); the repository's offline no-NIC VM harness was not used. Latencies are therefore *relative* indicators for this lab, while call counts are hardware-independent.

### 3.2 Harness

`internal/records/pp04_bench_test.go` (build tag `pp04bench`, never part of normal CI) drives the **real** `RetentionBackend`, `Recorder` (with the records `Lifecycle` guard) and `records.Service` through a counting transport. It records per operation: p50/p95/max latency, errors, LIST/read/PUT counts and bytes, namespace scans, versions listed, client CPU, PostgreSQL and SeaweedFS CPU ticks/RSS, and (under concurrency) sampled PostgreSQL lock waiters. It builds on the existing `rfx` fixture pieces and does not modify production code. Production defaults are used unchanged (`EvidenceTimeout` 5 s); a `PP04_EVIDENCE_TIMEOUT` knob exists only for clearly labelled what-if runs.

`internal/evidence/pp04_proto_test.go` (tag `pp04proto`) is the scoped-lookup scratch prototype (§7.B). `scripts/pp04/` holds `provision-bucket.go`, `list-pages.go`, `analyze.py` and `capacity_model.py`.

### 3.3 Reproduce

```bash
# disposable loopback lab (see §3.1); then:
export CHARTER_TEST_DATABASE_URL='postgres://…@127.0.0.1:<port>/<db>?sslmode=disable'
go test -tags pp04bench -c -o pp04.test ./internal/records
PP04_STORE=fake   PP04_OUT=out/fake-history.jsonl PP04_TIERS=10,100,300,1000 PP04_HOLD_MAX=300 \
  ./pp04.test -test.run 'TestPP04HistoryScaling$' -test.timeout 8h
PP04_STORE=native PP04_OUT=out/native-history.jsonl PP04_TIERS=10,100 \
  PP04_S3_ENDPOINT=http://127.0.0.1:7481 PP04_S3_BUCKET=… PP04_S3_{RT,ADM}_{ACCESS,SECRET}=… \
  ./pp04.test -test.run 'TestPP04HistoryScaling$'
# other scenarios: TestPP04Concurrency, TestPP04DeploymentRecovery, TestPP04ListingCeiling,
#   TestPP04FailClosed, TestPP04DispositionAndHoldRace, TestPP04PurgeBlocksCapture, TestPP04HoldRace, TestPP04ExportReadback
go test -tags pp04proto ./internal/evidence -run TestPP04ProtoScopedRead -v
python3 scripts/pp04/analyze.py out docs/pp04
```

### 3.4 Method notes

- Adaptive tiers, not a matrix: 10 / 100 / 300 / 1,000 retained turns on the fake transport (history grown through the real admit-and-complete path; marginal turn cost recorded every 10 % of growth); 10 / 100 on native storage, extended to 300 only for recovery. Native history was stopped at 100 turns once the cause of the limitation was conclusive and the linear call model had been validated; larger native points are labelled projections.
- Cold start (first op after seeding), warm steady state (windowed marginal cost) and restart (`Recover`) are separate scenarios. Native measurements were taken one scenario at a time; fake-transport campaigns ran on separate CPUs concurrently.
- Payloads: **small** (512 B input, 1 KB source, 1 KB output) and **moderate** (16 KB input, 3 × 32 KB sources shared per project, 24 KB output). Users: 4 per tenant, 2 projects/matters; independent-tenant runs use 16 tenants.
- An infrastructure fault early in the campaign (PostgreSQL lost access to its data directory when scratch-directory permissions were reset) invalidated the first runs; they were discarded as infrastructure faults, the cluster was moved to a dedicated directory and every campaign was re-run. The aborted outputs are retained privately.

---

## 4. Measured results and bottlenecks

### 4.1 Cost of one completed turn versus tenant history

| store | retained turns (window end) | p50 ms | p95 ms | namespace scans | versions listed | exact-version reads | PUTs | bytes written | bytes read |
|---|---|---|---|---|---|---|---|---|---|
| native | 10 | 1,501 | 1,779 | 14 | 2,911 | 400 | 27.0 | 36,940 | 634,956 |
| native | 50 | 5,601 | 6,197 | 14 | 17,086 | 925 | 27.0 | 36,941 | 1,785,244 |
| native | 100 | 9,961 | 10,842 | 14 | 35,986 | 1,625 | 27.0 | 36,941 | 3,318,946 |
| fake | 10 | 103 | 114 | 14 | 2,911 | 400 | 27.0 | 35,379 | 609,111 |
| fake | 100 | 563 | 825 | 14 | 35,986 | 1,625 | 27.0 | 35,409 | 3,167,596 |
| fake | 300 | 1,620 | 1,793 | 14 | 109,696 | 4,355 | 27.0 | 35,410 | 8,870,580 |
| fake | 500 | 2,647 | 3,059 | 14 | 170,176 | 6,595 | 27.0 | 35,438 | 13,552,424 |
| fake | 1000 | 6,885 | 7,901 | 14 | 359,176 | 13,595 | 27.0 | 35,439 | 28,189,424 |

The `namespace scans` value is the measured counter (14.0 per turn, from the history-10 run with the scan counter; the first campaign predates the counter). Each row is the mean of the 10 % window of turns ending at that history. `fake` p50/p95 are client CPU time only (no network).

![native turn latency](pp04/native-turn-latency.svg)

![fake reads and versions listed](pp04/fake-turn-reads.svg)

Fits (windowed marginal cost) **[M]**:

| | intercept | slope per retained turn | R² |
|---|---|---|---|
| exact-version reads | 295 | 14.0 | 1.000 |
| versions listed | 75 | 378 (= 14 scans × 27) | 1.000 |
| bytes read | 389 KB | 29 KB | 1.000 |
| PUTs / bytes written | 27 / 35–37 KB | 0 | — |
| native p50 | 1.03 s | 95 ms | 0.993 |
| fake (CPU-only) p50, to 1,000 turns | ≈ 0 | 7.0 ms (slightly super-linear: client-side key matching is O(N²)) | 0.991 |

Native time at 100 retained turns splits into ≈ 48 % listing (4.8 s), ≈ 43 % exact-version reads (4.3 s), the rest PUT/CPU. Native listing is ≈ 0.13–0.16 ms per version listed up to 60,000 versions and 0.23 ms near 99,000 (§4.6).

**PUT counts and bytes do not depend on history**; the entire growth is read-side verification.

### 4.2 Read-side and lifecycle primitives

| primitive | native N=10: p50 ms (reads/versions listed) | native N=100 | fake N=10 | fake N=100 | fake N=300 |
|---|---|---|---|---|---|
| `replay_identical` | 401 (120 / 817) | 2,460 (390 / 8,107) | 26 (120 / 817) | 125 (390 / 8,107) | 371 (990 / 24,307) |
| `load_turn` | 145 (39 / 272) | 822 (129 / 2,702) | 7 (39 / 272) | 39 (129 / 2,702) | 117 (329 / 8,102) |
| `verify_turn` | 307 (78 / 544) | 1,478 (258 / 5,404) | 16 (78 / 544) | 81 (258 / 5,404) | 231 (658 / 16,204) |
| `export_load_objects` | 320 (78 / 544) | 1,312 (258 / 5,404) | 15 (78 / 544) | 92 (258 / 5,404) | 239 (658 / 16,204) |
| `inventory_tenant` | 94 (20 / 272) | 791 (200 / 2,702) | 4 (20 / 272) | 47 (200 / 2,702) | 114 (600 / 8,102) |
| `turn_version_refs_strict` | 125 (39 / 272) | 689 (129 / 2,702) | 7 (39 / 272) | 43 (129 / 2,702) | 119 (329 / 8,102) |
| `turn_disposal_refs` | 89 (22 / 272) | 674 (112 / 2,702) | 7 (22 / 272) | 42 (112 / 2,702) | 119 (312 / 8,102) |
| `turn_namespace_refs` | 98 (21 / 272) | 686 (111 / 2,702) | 6 (21 / 272) | 46 (111 / 2,702) | 115 (311 / 8,102) |
| `startup_recovery` | 660 (290 / 272) | 5,002 (1,851 / 2,702) **FAILED: 5 s window** | 48 (290 / 272) | 683 (2,900 / 2,702) | 1,540 (8,700 / 8,102) |

Export path, native N=10: reference resolution (`TurnDisposalRefs`) 200 ms / 22 reads; exact read-back including that call 335 ms / 51 reads (read-back alone ≈ 29 reads, history-independent).
Fake export: N=10 snapshot_refs: 22 reads, 272 versions listed; N=10 readback_exact: 51 reads, 272 versions listed; N=100 snapshot_refs: 112 reads, 2,702 versions listed; N=100 readback_exact: 141 reads, 2,702 versions listed; N=300 snapshot_refs: 312 reads, 8,102 versions listed; N=300 readback_exact: 341 reads, 8,102 versions listed

Reading the table: `Load`, `VerifyRetainedTurn`, hold-protection refs, disposal refs and inventory all scale with tenant history because they are tenant scans. `LoadExportReadback` (exact versions) and `TurnTerminal` are history-independent.

### 4.3 Hold, disposition, export and race behavior

**Hold placement/release on a matter (half of the tenant's turns)** — placement scales with M·N:

| store | retained turns N | matter turns M | `Place` p50 | reads | listings | versions listed | `Release` p50 |
|---|---|---|---|---|---|---|---|
| native | 10 | 5 | 1,130 ms | 130 | 6 | 1,632 | 496 ms |
| native | 100 | 50 | 38,673 ms | 5,800 | 51 | 137,802 | 4,649 ms |
| fake | 10 | 5 | 92 ms | 130 | 6 | 1,632 | 22 ms |
| fake | 100 | 50 | 2,605 ms | 5,800 | 51 | 137,802 | 126 ms |
| fake | 300 | 150 | 19,148 ms | 47,400 | 151 | 1,223,402 | 316 ms |

**Disposition (fake storage, moderate payload; half the turns under hold, the other half swept and purged one by one)** — reads per purged turn grow super-linearly:

| retained turns N | turns purged | held turns untouched | purge p50 ms | purge p95 ms | reads per purged turn | listings per purged turn | versions before → after |
|---|---|---|---|---|---|---|---|
| 30 | 15 | 15 | 346 | 581 | 940 | 26.0 | 816 → 408 |
| 60 | 30 | 30 | 968 | 1,384 | 2,897 | 48.5 | 1626 → 813 |
| 120 | 60 | 60 | 3,113 | 10,637 | 9,962 | 93.5 | 3246 → 1623 |

**Concurrent hold placement vs new admissions:**

| store | history | place ms | concurrent admissions | admission errors | admission p50/p95 ms | versions checked | unprotected |
|---|---|---|---|---|---|---|---|
| fake | 60 | 8,064 | 20 | 0 | 1,952 / 2,159 | 1680 | 0 |
| native | 60 | 104,016 | 20 | 0 | 26,517 / 29,950 | 1680 | 0 |

**Disposition blocks captures in the same tenant** (fake storage; a purge takes the tenant protection lock for its whole shared-reference scan; a capture is issued 150 ms after the purge starts):

| retained turns N | purge duration | same-tenant capture during purge (baseline) | other-tenant capture during purge | result |
|---|---|---|---|---|
| 30 | 0.5 s | 0.6 s (0.2 s) | 0.1 s | ok |
| 60 | 1.6 s | 1.8 s (0.5 s) | 0.1 s | ok |
| 90 | 3.5 s | 4.0 s (0.6 s) | 0.1 s | ok |
| 120 | 6.0 s | 5.0 s (0.8 s) | 0.8 s | capture **failed closed**: timeout |

Partial disposition (a version shared with a still-held matter): with the same source bytes used in both matters, a purge deleted 405 versions instead of 408 — the 3 shared source versions were retained because the held matter still references them (`retained_shared`), and the held matter's versions were untouched (fake, 30 turns).

### 4.4 Concurrency and contention

**native, 50 retained turns before the run**

| scenario | clients | tenants | turns attempted | **successful** turns/s | p50 ms | p95 ms | failed (withheld) | PG lock waiters (avg) |
|---|---|---|---|---|---|---|---|---|
| same_tenant | 1 | 1 | 4 | 0.14 | 7,517 | 8,331 | 0 | 0.00 |
| same_tenant | 4 | 1 | 16 | 0.11 | 37,054 | 41,635 | 0 | 1.86 |
| same_tenant | 16 | 1 | 64 | 0.04 | 12,781 | 30,101 | 60 | 1.12 |
| independent_tenants | 1 | 16 | 4 | 0.36 | 2,953 | 3,246 | 0 | 0.00 |
| independent_tenants | 4 | 16 | 16 | 0.39 | 10,719 | 12,760 | 0 | 0.00 |
| independent_tenants | 16 | 16 | 64 | 0.43 | 37,795 | 39,800 | 0 | 0.00 |
| readers_verify | 1 | – | – | 0.45 | 2,415 | 2,561 | – | 0.00 |
| readers_verify | 4 | – | – | 1.39 | 2,861 | 3,194 | – | 0.00 |
| readers_verify | 16 | – | – | 2.02 | 8,044 | 8,276 | – | 0.00 |

**fake transport, 100 retained turns before the run (CPU-bound, one pinned CPU)**

| scenario | clients | tenants | turns attempted | **successful** turns/s | p50 ms | p95 ms | failed (withheld) | PG lock waiters (avg) |
|---|---|---|---|---|---|---|---|---|
| same_tenant | 1 | 1 | 8 | 1.64 | 611 | 659 | 0 | 0.00 |
| same_tenant | 4 | 1 | 32 | 1.40 | 2,874 | 3,102 | 0 | 1.86 |
| same_tenant | 16 | 1 | 128 | 0.83 | 19,090 | 23,935 | 0 | 1.76 |
| independent_tenants | 1 | 16 | 8 | 5.24 | 199 | 237 | 0 | 0.00 |
| independent_tenants | 4 | 16 | 32 | 5.52 | 691 | 949 | 0 | 0.00 |
| independent_tenants | 16 | 16 | 128 | 5.66 | 2,799 | 3,553 | 0 | 0.00 |
| readers_verify | 1 | – | – | 4.31 | 220 | 301 | – | 0.00 |
| readers_verify | 4 | – | – | 4.01 | 956 | 1,336 | – | 0.00 |
| readers_verify | 16 | – | – | 4.40 | 3,555 | 4,366 | – | 0.00 |

**fake transport, 50 retained turns**

| scenario | clients | tenants | turns attempted | **successful** turns/s | p50 ms | p95 ms | failed (withheld) | PG lock waiters (avg) |
|---|---|---|---|---|---|---|---|---|
| same_tenant | 1 | 1 | 8 | 2.21 | 462 | 516 | 0 | 0.00 |
| same_tenant | 4 | 1 | 32 | 1.81 | 2,155 | 2,438 | 0 | 1.89 |
| same_tenant | 16 | 1 | 128 | 0.95 | 16,559 | 22,254 | 0 | 1.82 |
| independent_tenants | 1 | 16 | 8 | 5.24 | 197 | 218 | 0 | 0.00 |
| independent_tenants | 4 | 16 | 32 | 5.71 | 700 | 797 | 0 | 0.00 |
| independent_tenants | 16 | 16 | 128 | 5.01 | 3,208 | 3,466 | 0 | 0.00 |
| readers_verify | 1 | – | – | 5.54 | 184 | 200 | – | 0.00 |
| readers_verify | 4 | – | – | 5.54 | 690 | 910 | – | 0.00 |
| readers_verify | 16 | – | – | 5.06 | 3,040 | 3,924 | – | 0.00 |


Interpretation **[M/J]**: writes are serialized by the paired fence (one owner session), so throughput does not scale with clients on a tenant or across tenants; added clients only add queueing delay. Independent tenants are cheaper per turn (their scans are small) but still queue behind each other. Concurrent *readers* do not take the fence. The paired fence is not changed in PP04.

### 4.5 Evidence amplification

| payload | submitted (input + sources) | returned | stored per completed turn | stored / (submitted + returned) | bytes read per turn at 0 history | + per retained turn |
|---|---|---|---|---|---|---|
| small | 1,536 B | 1,024 B | 35,439 B | 13.8× | ≈ 390 KB | ≈ 29 KB |
| moderate (3 × 32 KB sources shared per project) | 114,688 B | 24,576 B | 189,613 B | 1.36× | 5,269,807 B (history 5) | ≈ 28,455 B |

Write amplification is history-independent: 13.8× for the small payload (signed commit and event overhead dominates) and 1.36× for the moderate payload (each distinct byte string is stored once; sources shared by many turns are written once). **Read amplification is the cost**: a completed small turn reads ≈ 380× its returned content at zero history and ≈ 3,200× at 100 retained turns, all of it re-verified each time (SHA-256, Ed25519, retention).

### 4.6 Recovery scaling and listing ceiling

![recovery vs retained turns](pp04/recovery-vs-turns.svg)

| store / window | retained turns | recovery time | result |
|---|---|---|---|
| native, default 5 s window | 10 | 0.82 s | ok |
| native, default 5 s window | 30 | 2.35 s | ok |
| native, default 5 s window | 50 | 4.34 s | ok |
| native, default 5 s window | 70 | 5.00 s | **refused**: 2 turn(s) `storage_unknown` at the window |
| native, default 5 s window | 100 | 5.00 s | **refused**: 50 turn(s) `storage_unknown` at the window |
| native, 900 s what-if window | 100 | 8.18 s | ok |
| native, 900 s what-if window | 300 | 23.07 s | ok |
| fake (CPU only, no context enforcement) | 100 | 0.48 s | ok |
| fake (CPU only, no context enforcement) | 500 | 2.70 s | ok |
| fake (CPU only, no context enforcement) | 1000 | 5.87 s | ok |

Serving cost in a small tenant while the deployment grows (native, 10-turn tenant): deployment 10: 1.92 s per completed turn; deployment 30: 2.06 s per completed turn; deployment 50: 1.92 s per completed turn; deployment 70: 1.91 s per completed turn; deployment 100: 2.17 s per completed turn — **independent of deployment size**, because tenant scans are per tenant; only recovery is deployment-wide.

![native listing cost](pp04/native-list-cost.svg)

Native SeaweedFS, one tenant namespace padded with content-addressed filler versions under `data/objects/` (ignored by serving reads, counted by every listing), 32 concurrent writers (≈ 1,000 PUTs/s):

| versions listed | single scan | `Load` | one new turn | startup recovery (5 s window) |
|---|---|---|---|---|
| 5,000 | 0.8 s | 1.0 s | 12.6 s | 1.4 s ok |
| 25,000 | 3.2 s | 3.3 s | **error** after 54 s (turn withheld) | **refused** |
| 60,000 | 9.5 s | 9.5 s | **error** after 10 s (turn withheld) | **refused** |
| 99,000 | 22.7 s | 21.9 s | **error** after 10 s (turn withheld) | **refused** |

**Past 100,000 versions:** listing → `s3 transport: listing limit exceeded` after 18 s; `Load` → `s3 transport: listing limit exceeded`; inventory → `s3 transport: listing limit exceeded`; new turn → withheld, output bytes 0, model calls 0 (the 5 s write bound fired first); startup recovery → `retained recovery: storage_unknown (deployment inventory)`; **an unrelated tenant still completed a turn: True**.

---

## 5. Pilot capacity projections

Capacity is **not** the problem; the serving path is. All rows below are **[P]** built from the measured constants (`scripts/pp04/capacity_model.py`); assumptions are explicit and adjustable.

**Assumptions:** one customer = one tenant (so tenant partitioning does not help); 250 working days/year; V = 27 versions and 36 KB per turn (small payload; moderate in §4.5); native lab latencies; production defaults.

**Current-architecture thresholds (turns retained in one tenant/deployment):**

| Threshold | Turns | Basis |
|---|---|---|
| Startup recovery exceeds its 5 s window | **≈ 64** | measured boundary (ok at 50, failed at 70) |
| Turn p50 > 10 s | ≈ 91 | fit; measured 9.96 s at 100 |
| Turn p50 > 30 s | ≈ 290 | fit |
| One `Append` exceeds the 5 s write bound | ≈ 700 | fit; measured: scan of 25,000 listed versions ≈ 3.2 s, 60,000 ≈ 9.5 s |
| 100,000-version listing ceiling | ≈ 3,700 | arithmetic from 27 versions/turn; measured error at 100,100 |

**Days until each threshold is reached** (current architecture):

| users | turns/user/day | turns/day | recovery window crossed (day) | turn p50 > 10 s (day) | listing ceiling (day) | turns @30 d | @90 d | @365 d | GB written @365 d |
|---|---|---|---|---|---|---|---|---|---|
| 10 | 3 | 21 | 3.1 | 4.6 | 180 | 616 | 1,849 | 7,500 | 0.3 |
| 10 | 10 | 68 | 0.9 | 1.4 | 54 | 2,055 | 6,164 | 25,000 | 0.9 |
| 10 | 25 | 171 | 0.4 | 0.6 | 22 | 5,137 | 15,411 | 62,500 | 2.2 |
| 50 | 3 | 103 | 0.6 | 0.9 | 36 | 3,082 | 9,247 | 37,500 | 1.4 |
| 50 | 10 | 342 | 0.2 | 0.3 | 11 | 10,274 | 30,822 | 125,000 | 4.5 |
| 50 | 25 | 856 | 0.1 | 0.1 | 4 | 25,685 | 77,055 | 312,500 | 11.2 |
| 100 | 3 | 205 | 0.3 | 0.5 | 18 | 6,164 | 18,493 | 75,000 | 2.7 |
| 100 | 10 | 685 | 0.1 | 0.1 | 5 | 20,548 | 61,644 | 250,000 | 9.0 |
| 100 | 25 | 1712 | 0.0 | 0.1 | 2 | 51,370 | 154,110 | 625,000 | 22.5 |

Reading: at 10 users × 10 turns/user/day (≈ 70 turns per calendar day) **the 5 s recovery window is crossed within the first day**, a 10 s turn within about 1.3 days, and the listing ceiling in under 2 months. Even at a quiet 3 turns/user/day, 10 users reach the recovery boundary in about 3 days. Storage volume, by contrast, is small: ≈ 9 GB per year for 100 users at 10 turns/day with small payloads, so **storage capacity is not the constraint; namespace serving and recovery are** (§7).

**Under the recommended design (§8)** the per-turn constant is unchanged (≈ 1.0 s native on this lab, **[P]** from the measured intercept and the prototype's flat call counts), the history terms disappear, and the envelope in §9 follows from recovery time per retained turn (≈ 75–90 ms native, serial) and the 100k-reference listing cap applying to narrowed prefixes instead of whole tenants.

---

## 6. Failure and recovery observations

All results are from the executable campaign unless marked. Every failure surfaced as an explicit error; none produced output, dispatch or deletion.

| Case | Observation | Fail-closed? |
|---|---|---|
| Storage listing timeout during a turn (after admission, before dispatch) | `evidence write failed; nothing was released`; **0 model calls, 0 output bytes**. Restart recovery closed the open turn with `turn_interrupted`, still 0 model calls (fake) | yes |
| Listed exact version missing (event data object absent) | `Load` → not found; verify → not found; replay refused (`nothing was released`); recovery → `missing_material (tenant/turn)`; 0 dispatch (fake) | yes; note blast radius below |
| Pagination across many pages | 5,000–99,000 versions listed natively in 1,000-entry pages (5–99 pages; page size confirmed with `scripts/pp04/list-pages.go`) without error or duplicate identities | yes |
| Listing ceiling reached | `listing limit exceeded` after 18 s; `Load`, inventory fail; new turn withheld with **0 output bytes, 0 model calls**; recovery refused (`storage_unknown (deployment inventory)`); an unrelated tenant continued to serve (native) | yes |
| Recovery window exceeded | 25k listed versions: remaining turns `storage_unknown`; ≥ 60k: `deployment inventory`; ≈ 65+ turns: `storage_unknown` for the rest. Process cannot start (native) | yes — but it makes a *capacity* condition look like a *storage* fault |
| Concurrency beyond the queue bound (native, 16 clients, 50 retained turns) | 60 of 64 turns failed on the 5 s bounds with explicit evidence-write/fence timeouts; 0 output released | yes |
| Capture arriving during a disposal scan (≈ 120 retained turns, fake) | `admission reference fence: timeout`, `nothing was released`, 0 output bytes; unrelated tenant unaffected | yes |
| Concurrent hold placement vs new admissions (matter being held) | 20 concurrent admissions during a 8 s placement: 0 errors; **0 of 1,680 versions unprotected** afterward, including turns admitted mid-placement (fake and native, see §4.3) | yes |
| Plan-backed partial disposition, verified expiry, outstanding budget obligations during recovery, shared-version races | Covered by the existing C07/PP01–PP03 suites, which pass unchanged on this branch (§12); the benchmark additionally disposes 15–60 unheld turns per run: 50 % of versions removed, held matter untouched | yes |
| Transport that lies (silently omits the top event slot from a listing) | `Load` returned **11 of 12 events with no error** (fake) | **no — pre-existing trust assumption** |

Findings worth separate attention:

1. **Listing completeness is a trusted input.** The real client rejects malformed or inconsistent pages, but a complete-looking *short* listing cannot be detected by the backend (it matches the documented "assuming a trusted complete listing endpoint" assumption in `docs/retention-candidate.md`). Any index or checkpoint introduced later must not weaken this and must not be trusted as a completeness source on its own.
2. **A single damaged turn blocks startup for the whole deployment** (`missing_material` returned from `Recover`). That is correct fail-closed behavior for evidence, but its blast radius is the entire deployment; Stage B (scrub + per-turn quarantine instead of per-process refusal) addresses it. It is a design question for maintainers (§11), not a defect claimed here.
3. **Capacity looks like corruption.** At the ceiling or the recovery window, operators see `storage_unknown`; a capacity pre-check with an explicit, distinct reason is part of the recommendation.
4. **Past the ceiling, an admitted turn can be stranded.** Admission is O(objects) and succeeds; the first `Append` then fails. The turn is withheld and later closed by recovery — but recovery is itself refused at the ceiling. Backpressure must therefore refuse *before* admission.

Existing retained-storage qualification (C04 native drill, C09) is not rerun and is unchanged; this campaign only exercised the same contracts under growth.

---

## 7. Architecture comparison

Measured baseline for all comparisons: §4. "Authority" means the party whose bytes are the source of truth for preservation, deletion, authorization or delivery; per `docs/retention-candidate.md` that is the signed COMPLIANCE object chain, with PostgreSQL authoritative only for live authorization and ownership.

### A. Bounded current architecture (limits and backpressure only)

Impose a turn cap, raise the recovery window, add admission backpressure. **Measured/projected capability:** with the recovery window raised, recovery is linear (≈ 75–90 ms/turn); turn p50 stays ≤ 10 s only to ≈ 90 turns and ≤ 30 s to ≈ 290. A deployment-wide cap of ~100 turns is a **single day** of a 10-user pilot at 10 turns/user/day. **Verdict: insufficient on its own; retained as the backpressure component of R1.** Preservation authority, hold semantics, historical compatibility: unchanged. Complexity: very low.

### B. Scoped lookup and authenticated indexing

Sub-options, with what each removes and what must stay complete:

| Option | Removes | Must remain complete/authoritative | Index authenticity | Missing/stale/corrupt index | Verdict |
|---|---|---|---|---|---|
| B1 Scoped lookup by **verified hint** (in-process + PG hint; derived from request on replay) | tenant scan in #3–#6, #11, #12 per-turn costs | admission *enumeration* for inventory, sweep, recovery stays a storage listing | none needed: the hint only selects *which bytes to verify*; the marker is read by exact key and fully verified | fall back to the global scan (today's behavior); optionally repair the hint after a verified scan | **Recommended** |
| B2 Narrowed listings (`admissions/`, `events/<turn>/`) | 26 of 27 listed versions per turn; 100k cap now counts turns not versions (≈ 100,000 turns) | enumeration of `admissions/` stays exhaustive | n/a | n/a | **Recommended** (with B1) |
| B3 Single snapshot per lifecycle operation | O(M·N) → O(N + M·L) for holds/export snapshots; O(N²) → O(N·L) per disposal batch | inventory snapshot stays exhaustive | same verification as today | rebuild by re-scan | **Recommended** |
| B4 Authenticated recovery checkpoint (signed, retained, per tenant) | O(D·L) startup re-verification of terminal turns | open-turn discovery; full verification becomes a background scrub | signed with the commit key and bound to deployment/tenant/listing digest; verified at start | stale/forged/missing → full verification (today's cost) | **Stage B, gated by measurement** |
| B5 Authoritative catalog/index (DB or object) as source of truth | everything | — | — | — | **Rejected:** a second preservation/deletion/authorization authority; must never silently become one (issue constraint) |

Prototype (§7 evidence below) resolves the key uncertainty for B1.

**Scoped-read prototype [M].** `protoScopedReadTurn` (scratch, test-only) lists the hinted admission key and the turn's `events/<turn>/` prefix, reads and verifies the admission by exact key, then runs the existing `turnFrom` chain verification:

| store | retained turns | global scan: versions listed / reads / ms | scoped read: versions listed / reads / ms | identical result |
|---|---|---|---|---|
| fake | 10 | 270 / 38 / 0 | 12 / 29 / 0 | True |
| fake | 50 | 1350 / 78 / 0 | 12 / 29 / 0 | True |
| fake | 100 | 2700 / 128 / 0 | 12 / 29 / 0 | True |
| native | 10 | 270 / 38 / 175 | 12 / 29 / 93 | True |
| native | 50 | 1350 / 78 / 553 | 12 / 29 / 72 | True |

- **Identical output** to `readTurn` at every size (events, commit hashes, marker receipts compared).
- **Cost independent of history** (12 versions listed and 29 reads per turn read, versus growing).
- Hint failures — wrong turn, missing, foreign tenant, nonexistent key — each **fell back to the global scan and returned the correct 12-event chain**; a forged unsigned extra version beside the real marker behaved identically under the scoped and global paths.
- Residual: the global scan also detects a *second admission claiming the same turn* (ambiguity). Scoped reads detect it only through the predecessor binding of the chain (a chain built on another admission fails `compatibleMarker`), so a periodic scrub should keep the global ambiguity check. Turn identifiers are random per admission; collisions are not a realistic accidental case.

### C. Reduced-sharing storage layout (per-turn object scoping)

Store `data/objects/<turn>/<sha256>` (or per-matter) instead of tenant-wide content addressing.

- **Gain:** no cross-turn reference. Hold establishment, disposal and export need only the turn's own versions (O(L)); the shared-reference scan (#12), `retained_shared` outcomes and the cross-matter claim logic disappear. Simplest to verify and reason about.
- **Cost:** storage. **[P]** Counterfactual cost from measured stored bytes: re-storing each turn's sources adds Σ source bytes per turn — **+1 KB (+3 %)** for the small payload (35.4 → 36.5 KB) and **+98 KB (+52 %)** for the moderate payload (189.6 → 288 KB), plus one PUT/version per source per turn (27 → 28–30). The cost grows with how often sources are reused, which real matter workloads are expected to do; it is a bounded multiple of the *source* bytes only. Volume stays small at pilot scale (§5), so storage is not decisive; the decisive cost is a **format/version change**: new keys, new signed-commit object references, dual-layout readers, and re-qualification of the C04/C07 contracts.
- **Compatibility:** historical v1 evidence stays readable by an unchanged reader; new turns could be written in v2 under a new deployment namespace, but mixed holds/disposal across v1 and v2 would still need the shared-reference logic for v1. No in-place migration of retained evidence is possible or desirable.
- **Verdict:** **not required for the pilot envelope; defer.** Take it as a decision gate (Stage C) only if, after R1, the shared-reference scan or hold/disposal correctness remains the dominant cost or risk. After B3, a disposal batch costs O(N·L) once per batch, which is acceptable at pilot disposal volumes.

### D. Concurrency and ownership alternatives

The fence is **not** replaced. Measured: write throughput is flat across 1/4/16 clients; the scan inside the fence is what makes it a scaling limit, and R1 removes the scan. Safe opportunities that preserve single-writer, exact-version, admission, recovery and hold-race guarantees:

| Opportunity | Safe because | Estimated effect |
|---|---|---|
| Issue GET and GetObjectRetention of one `Read` concurrently | both are independent exact-version reads inside one operation | up to ≈ ⅓ of read time **[P]** |
| Parallel read fan-out in recovery, export read-back, snapshot verification (reads only) | no write, no fence; per-turn verification is independent | recovery wall time ÷ workers (≈ ÷4–8) **[P]** |
| Concurrent readers (already unfenced) | measured | — |
| Narrowing what runs inside the fence to the writes plus predecessor check | would require re-establishing the same invariants; **needs its own design review** | not assumed |
| Per-tenant or multiple owner sessions | changes the ownership model | **out of scope for PP04/PP09** |

### Comparison summary

| Criterion | A Bounded | B1+B2+B3 (R1) | B4 checkpoints | C Reduced sharing | D Parallel reads |
|---|---|---|---|---|---|
| Expected performance | caps history at ~100 turns | per-turn flat (≈1.0 s lab); lifecycle ops O(N·L) | startup O(open + new) | lifecycle ops O(L) | recovery ÷ workers |
| Preservation authority | unchanged | unchanged (hint is a cache) | unchanged (checkpoint is verified cache) | simpler (no sharing) | unchanged |
| Exact-version identity | unchanged | unchanged | unchanged | new key scheme | unchanged |
| Historical compatibility | full | full, no format change | full | dual-layout readers | full |
| Hold / disposal correctness | unchanged | unchanged (same checks, one snapshot) | unchanged | removes shared-version cases | unchanged |
| Failure recovery | unchanged | fallback = today | fallback = full verify | simpler | unchanged |
| Migration / versioning | none | additive PG table, no data migration | additive signed object (readers ignore) | new format | none |
| Backup / restore | unchanged | hint is rebuildable, not backed up as authority | checkpoint is a retained object | new layout to restore | none |
| Implementation complexity | low | medium | medium | high | low |
| Operational burden | low | low | medium (scrub cadence) | low | low |
| Storage / infra cost | none | one small PG table | one object per tenant per interval | + payload duplication | none |

---

## 8. Recommended design

**R1 — scoped, verified-hint lookup; everything that is authority stays where it is.**

1. **Turn locator (non-authoritative).** `Append`/`Load`/`VerifyRetainedTurn`/`TurnVersionRefs` receive or derive the admission key for the turn:
   - hot path: the Recorder already holds the `Admit` result; carry the admission key and version in the in-process `turn`;
   - replay: derive the key from the request (`admissionDigest(tenant, project, custodian, idempotency key)`), exactly as `Admit` does today;
   - cold path (API by turn id, hold, export, restart): a PostgreSQL hint `(tenant, turn, admission_key)` written in the same owner-session transaction as the admission, never read as authority.
   The marker is always read by exact key and verified (signature, coordinates, retention, predecessor chain). **Any mismatch or missing hint falls back to today's scan** and may repair the hint after a verified scan.
2. **Narrowed listings.** Replace tenant-wide scans with `admissions/<digest>` (exact), `events/<turn>/`, `data/events/<turn>/`. Keep a full `admissions/` enumeration (1 version per turn) for inventory, sweep and recovery, so the 100,000-version cap bounds ≈ 100,000 *turns* per tenant rather than ≈ 3,700. Make the transport walk iterator-based with a per-operation deadline rather than a single in-memory 100k-entry slice.
3. **One snapshot per lifecycle operation.** `records` builds one verified reference snapshot (one `admissions/` listing, one verified pass) and resolves each turn from it; disposal batches share it. Hold/export-snapshot cost becomes O(N + M·L). The tenant protection lock currently spans the whole scan (§2.4, §4.3). PP09 must keep the lock for the *decision and the exact-version deletes or claims* only, with the snapshot built beforehand and re-validated inside the lock against what changed since (new admissions acquire references only under the same lock, so the check is bounded). That change touches the C07 hold-race guarantee and needs its own focused review; if it is rejected, lock hold time stays O(N·L) per disposal batch and is bounded by the §9 history limits and an operator-visible maintenance window.
4. **Recovery.** Its own budget (configurable, default derived from deployment size) instead of the per-write 5 s; per-tenant enumeration (delimiter listing of tenant prefixes) so the deployment-wide cap disappears; parallel verification reads; progress and per-turn classification in logs; explicit `capacity` vs `storage_unknown` reasons.
5. **Backpressure before admission.** A cheap pre-admission check (PG turn counter per tenant/deployment, or the hint table's count) refuses new turns with an explicit capacity error *before* any dispatch when soft/hard thresholds in §9 are reached. This closes the "admitted but stranded" window (§6.4).
6. **Unchanged:** object layout, signed commit schema, exact-version receipts, fence, hold/disposal semantics, historical evidence. No data migration. Rollback = stop using the hint and narrowed lists (the full scan still exists and is the fallback).

Why this and not more: it removes the measured dominant terms (history × 14 scans, quadratic lifecycle ops, deployment-wide recovery cap) with read-side changes only, so the evidence format, qualification of exact-version identity and the single-writer fence are untouched. It keeps authority in the signed objects and adds no new authority.

**Stage gates:** **A** = items 1–5 (+ GET/retention concurrency, parallel recovery reads). **B** = authenticated recovery checkpoint + background scrub with per-turn quarantine, *only if* A's measured recovery exceeds the §9 budget at the target history. **C** = reduced sharing, *only if* lifecycle correctness cost remains dominant after B3. **Not planned:** fence replacement, authoritative catalog.

---

## 9. Proposed acceptance envelope

Targets are for the reference lab (4 vCPU VM, loopback SeaweedFS 4.55, PostgreSQL 16) and must be **re-qualified in PP09** on the real deployment target; the per-request latency of a real network or provider will move absolute numbers (≈ 665 storage requests per turn today).

| Dimension | Stage A (limited pilot) | Stage B (extended pilot) |
|---|---|---|
| Users / concurrency | ≤ 25 named users; ≤ 8 concurrently submitting | ≤ 100 users; ≤ 16 concurrent |
| Turns/day | ≤ 250 average; ≤ 60 in the busiest hour | ≤ 1,000 average |
| Retained history | ≤ 4,000 turns / ≈ 108k versions per deployment (soft 3,200, **hard 4,000**) | ≤ 100,000 turns (soft 80 %, hard 100 %) |
| Per-turn evidence overhead | p50 ≤ 1.5 s, p95 ≤ 3 s, **independent of history** | same |
| Throughput | ≈ 0.7–1 turn/s serialized by the fence; queue depth ≤ 16 | same |
| Startup recovery | ≈ 5 min for 4,000 turns serial (≈ 78 ms/turn); ≈ 1–2 min with 4–8 read workers **[P]**; target ≤ 5 min | ≤ 5 min via checkpoint + scrub |
| Storage | ≤ 150 MB (small) to ≈ 1 GB (moderate) at 4,000 turns; ≈ 108k versions | proportional; bucket version count monitored |
| Backpressure | admission refused with explicit `capacity_exhausted` at 100 % of hard limits, warning at 80 %; refuse when scan p95 > 2 s | same |
| Degraded service | storage unreachable → withhold output, no dispatch, `/readyz` fails; one tenant at its limit does not affect others; startup refuses only on integrity/unknown, never on capacity alone | per-turn quarantine instead of per-process refusal |
| Headroom | hard limits set ≥ 20 % below the degradation point measured in PP09 qualification (soft = 80 % of hard) | same |

Stage A supports a pilot such as **25 users × 8 turns/user/day for ≈ 20 working days**, or **10 users × 5 turns/day for ≈ 80 days**. Anything longer or larger needs Stage B.

**Assumptions:** one tenant per customer; synthetic payload shapes; native-lab latencies; 250 working days/year. **Estimates:** all Stage-A latency and recovery numbers after R1 are **[P]** until PP09 qualification. **Unresolved:** real storage/network latency; production hardware; real payload sizes and source reuse.

---

## 10. PP09 (#32) implementation and validation plan

Order of work (each step additive, behind the existing fallback so it can be rolled back by configuration):

1. **Contract tests first (RED on `main`).** `TestRetainedAppendCostIndependentOfHistory` (reads/lists constant to N = 1,000 on the counting fake), startup-recovery-window test at ≥ 100 retained turns on the native lab, ceiling-refusal-before-admission test.
2. **Transport:** iterator-based `Versions` with per-operation deadline; keep the cap as a safety valve but count per-operation results; delimiter listing for tenant enumeration; concurrent GET + GetObjectRetention in `Read`.
3. **Locator + hint:** carry the admission key in `turn`; derive on replay; additive migration `00NN_retained_turn_hint.sql` (tenant, turn, admission key; written in the owner-session transaction; no uniqueness that could block a valid admission); scoped `readTurn` with mandatory fallback and a metric for fallbacks.
4. **Lifecycle snapshot:** `records.Service` resolves references from one verified snapshot; disposal batch API; preserve the existing plan/union and fail-closed semantics.
5. **Recovery:** separate budget, per-tenant enumeration, parallel reads, distinct `capacity` vs `storage_unknown` classification (PP01 classification preserved).
6. **Backpressure:** pre-admission counter and thresholds; `/readyz` and an operator metric.
7. **Stage B decision:** measure Stage A recovery at the target history; implement checkpoint + scrub only if the budget is missed.

**Migration and compatibility:** none for stored evidence (no format change). The PG hint table is additive and rebuildable; dropping it restores today's behavior. Historical turns (admitted before the hint existed) resolve through the fallback scan and acquire a hint on first verified use.

**Rollback:** disable scoped lookup and narrowed listings by configuration; keep the table; no data to revert.

**Focused qualification (not a blanket C09 rerun):** (a) equivalence suite — scoped and global reads return identical entries for normal, interrupted, partially disposed and expired turns; (b) hint-failure matrix (stale, wrong turn, foreign tenant, forged, missing, concurrent repair) all fall back or fail closed; (c) existing PP01–PP03, hold-race and disposal suites unchanged; (d) native history ladder to the Stage A hard limit with flat per-turn overhead and recovery ≤ budget; (e) ceiling and recovery-window refusals explicit, before admission; (f) restart with the full Stage A history; (g) backup/restore of PostgreSQL only: hint loss must not change any evidence answer.

---

## 11. Residual risks and open decisions

**Risks / limits of this investigation**

- Native latencies come from one 4-vCPU VM with SeaweedFS, PostgreSQL and the client sharing 2 vCPUs; absolute seconds will differ on target hardware (call counts will not). Native history was measured to 100 turns (recovery to 300); larger native figures are projections validated against exact call-count fits.
- Fake-transport runs ignore request contexts, so the 5 s bound is exercised only natively.
- Disposal could be measured only on fake storage: native COMPLIANCE retention (≥ 1 day) refuses deletion. Native disposal cost is derived from measured read counts and read latency.
- Only one payload family per size was used; real source reuse affects deduplication and per-turn bytes.
- The prototype is evidence for B1 only; B3/B4 are reasoned from measured primitives, not prototyped.
- Listing completeness remains a trusted input (§6, finding 1).

**Open decisions for the maintainers**

1. Approve R1 (B1+B2+B3 plus recovery, backpressure) as the PP09 architecture and the Stage A envelope.
2. Should a single damaged turn continue to refuse startup for the whole deployment (current, fail-closed) or move to per-turn quarantine (Stage B)?
3. Where may the hint live — PostgreSQL only, or also a retained object? (Recommended: PostgreSQL only, rebuildable.)
4. Is the Stage A hard limit (4,000 turns) acceptable as a pilot constraint, or should Stage B be pulled into PP09?
5. Real target storage and expected network latency, to re-base §9.
6. Stage C trigger: accept "dominant cost after B3" as the gate, or require it up front.
7. May PP09 shorten the tenant protection lock to the decision/deletion step (snapshot built outside, re-validated inside)? It removes capture blocking during disposal but modifies the hold-race argument.

**Not done, by instruction:** no backend rewrite, no fence replacement, no production deployment, no historical-evidence modification, no blanket C09/PP01–03 rerun, no merge, no issue closure, no PP09 implementation.

---

## 12. Verification of this change

Run on this branch before publishing (local PostgreSQL 16.15, no storage lab needed for these):

| Check | Result |
|---|---|
| `gofmt -l .` | clean |
| `go vet ./...`, `go vet -tags retention_drill ./...` | clean |
| `go vet -tags pp04bench ./internal/records`, `go vet -tags pp04proto ./internal/evidence` | clean (tagged tooling is not compiled by normal CI) |
| `staticcheck v0.6.1 ./...` | clean |
| `go test -count=1 ./...` (with PostgreSQL) | all packages pass, including `internal/evidence` and `internal/records`, which carry the existing hold-race, disposal, plan-backed partial-disposition, recovery and budget suites (covering verified expiry and outstanding obligations during recovery) |
| `python3 -m unittest discover -s tests/contracts` | 115 tests OK |

Production code is untouched: the change adds one document, aggregate results, build-tagged harness/prototype tests and helper scripts. Exact-head CI result: see the pull request.

## Appendix — data provenance

- Raw measurements (JSON lines per scenario), logs, the discarded infrastructure-fault runs and the aggregate outputs are kept in a **private task-owned bundle**, not published: `pp04-private-artifacts.tgz`, SHA-256 `4353e0ed91448b3c384f779112709e37f170bc0929d3e193545156653c64863a` (synthetic data only; contains no credentials). The aggregates in `docs/pp04/` (`tables.md`, `summary.json`, charts) are generated from it by `scripts/pp04/analyze.py`.
- Software: Go 1.24.7; PostgreSQL 16.15 (Ubuntu); SeaweedFS 4.55 (`a98c9e27185cf1003eca095761a39973c60734db`, archive SHA-256 `f156c609eeaf9e5fcfeea33fd70411222005f83760aa95893c9d58eff006b45c`, binary SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36`, both verified against the pins in `docs/retention-qualification.md`). Hardware: Intel Xeon @ 2.30 GHz, 4 vCPU, 16 GB RAM.
- Resource footprint observed on the native lab: SeaweedFS RSS ≈ 0.8 GB and ≈ 220 MB of data after the full campaign (≈ 100,000 filler versions plus a few thousand real-turn versions); PostgreSQL RSS 260–370 MB; PostgreSQL CPU was negligible next to storage and client CPU in every scenario (raw `pg_cpu_ticks`, `weed_cpu_ticks`).
- Cleanup: SeaweedFS and PostgreSQL stopped; their data directories, generated lab credentials and downloaded archives removed. Lab credentials were disposable, loopback-only and never printed.
- Fake-transport figures are CPU time on a pinned core and do not enforce request contexts; native figures use the production default 5 s `EvidenceTimeout`.
