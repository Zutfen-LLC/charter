# PP09 bounded decision-scoped architecture prototype — report

> **Current disposition: `ARCHITECTURE_REVISION_REQUIRED` (maintainer NO-GO).** See the [closeout and architecture reassessment](architecture-reassessment.md). It withdraws the unqualified `PROTOTYPE_FEASIBLE` and supersedes the architecture and complete-custody claims below without changing any observed test result. The historical report is retained verbatim below this notice. Round-3 ordinary-checks run 2 timed out and its partial directory was deleted during recovery; run 3 is the retained completed attempt. No missing original was reconstructed. No architecture acceptance or downstream authorization follows from this PR.

**Status: PROTOTYPE_FEASIBLE (bounded prototype evaluation only).** This report records the measured feasibility findings of the bounded prototype authorized by the merged #45 design record and the maintainer instruction of 2026-11-30, executed at the prototype head on branch `prototype/pp09-decision-scoped` (base `8f8c15981900d2562f1cc88d8d1ea0732e229850`). A feasible prototype does not qualify Stage A/B, approve production implementation, or establish production readiness. No inherited mandatory qualification gate is qualified by this prototype. #32 remains open and blocked for production.

- Frozen acceptance matrix and actual dispositions: [matrix.md](matrix.md). All 48 prototype cases PASS at the executed head; negative-control rows refuse at their intended decision points; no acceptance criterion was weakened to obtain a passing result.
- Reproduction: [README.md](README.md).
- Sanitized raw run outputs, per-test measurements and the sealed evidence manifest are published under `docs/pp09-prototype/evidence/`; the private evidence root (full outputs, native server logs, per-test journal/receiver/metrics directories) is retained in maintainer-accessible host custody and sealed with SHA-256 checksums.

## Demonstrated properties (all against real components)

Every property below was demonstrated with real PostgreSQL, the pinned native SeaweedFS backend through the repository's production `s3transport.Client`, an independently durable filesystem journal, and a durable synthetic effect receiver. No native storage semantics were mocked; the only injected faults are transport-level (dropped PUT acknowledgments after real server commits, per-object exact-read failures before storage) — the same fault-injection pattern as the merged pp09-revision native receipts — plus genuine native loss states (short synthetic retention expiry followed by authorized records-credential deletion) and genuine bypass writes (unconditional records-credential PUTs).

### A — Logical membership and uniqueness (ADR §3, EQ-02/CA-01/CA-03/CA-04)

- PostgreSQL is authoritative logical admission membership: dual identity (admission coordinate + request identity) is durably bound in one transaction; transactional uniqueness gives exactly one winner under concurrent same-coordinate admission; retries resolve by stable operation/request identity with no new append, version, journal record or effect.
- Expected-head compare-and-swap publication: a stale expected head refuses; the resumed retry publishes exactly once at the correct position; no append beyond a committed terminal head (no native write occurs for the refused admission).
- Full request and subject binding: the same request identity with a different request digest or a different coordinate refuses.
- A direct native write through the records credential (bypass path) creates no logical membership; expected-set reconciliation reports it as an accounted orphan with an incomplete-coverage incident.
- Pending and ambiguous intents remain expected inventory, never an admissible miss.
- Capacity pause differs from unknown authority: at the tenant limit new reservations refuse while authorized historical reads and integrity checks still succeed; journal unavailability refuses dependent effects as an explicit unavailability state, never an empty-valid-frontier substitution.

### B — Native evidence authority (ADR §2, authorities table, EQ-01/EQ-03/CA-02)

- Staging followed by exact-version readback verifies the actual returned native version identity, bytes, signed deployment/tenant/turn/slot coordinates, payload digest, predecessor binding, COMPLIANCE retention mode and floor.
- Independent native veto: an otherwise eligible operation whose target exact-version readback fails refuses before logical commit — no membership, no journal effect record, no effect.
- Conservative ambiguous-write handling: a dropped PUT response (real server commit, dropped acknowledgment through the real transport) resolves only through the complete exact-coordinate observation (scoped listing + exact read); a foreign version at the exact coordinate quarantines and refuses; zero versions triggers exactly one bounded staging retry.
- Orphaned physical versions are accounted (charged, reported, never absence or membership).
- Exact-identity restoration limit: after genuine native absence (retention expiry + authorized deletion), re-uploading equal bytes produces a new version identity and the restoration refuses to certify the original identity; dependent readiness classifies the member only through its exact plan row.
- Native preservation control: deletion of an actively retained version is refused by the native backend through the production transport with bytes and retention readback unchanged.

### C — Independently durable effect continuity (ADR recovery, RC-01/RC-02)

- Every effect-enabling journal record binds deployment, authority epoch, prior frontier, operation identity, exact logical commitment digest, expected membership/reference change, recoverable transition data (sufficient to reconstruct the committed ledger row — verified by digest re-computation) and governing-state digest; the digest chain verifies.
- Dispatch happens only after journal append (fsync) and verified readback; an interrupted journal write authorizes no effect; a journal write whose protocol acknowledgment is lost is reconciled from the journal on recovery and dispatches exactly once.
- Coordinated rollback between anchors: with PostgreSQL and native storage restored together to an older consistent state and the journal current, dependent operations refuse (the frontier proves the stale copy), recovery repairs forward from the journal's transition data, and already-delivered effects are not re-dispatched.
- Loss of the independent authority refuses dependent operations with an explicit unavailability state.
- Separation of restoration domains: a PostgreSQL restore leaves the journal byte-identical; the journal is not reconstructible from the ledger (after rollback the journal proves commits the ledger has lost — the basis of the missing-expected-membership detection).

### D — Fenced publication and effect receiver (ADR §4, CA-02/CA-04/LC-01)

- The receiver enforces the current owner/publication epoch (a stale-epoch grant is refused and recorded); the ledger refuses stale-epoch commits; ownership transfers are journaled as governing-state continuity and advance the receiver fence.
- Single grant consumption: a duplicate grant submission is refused by the receiver with the duplicate attempt durably recorded for attribution and no second effect.
- No duplicate logical publication: across interruption at every protocol point (staging, readback, commit, journal, grant, dispatch acknowledgment) followed by recovery and retry, exactly one admission row, head advance, journal commit record and effect exist per operation.
- Uncertain acceptance: a receiver that durably records the effect but drops its acknowledgment produces an uncertain outcome with no blind resend; the durable receiver log resolves it; the recovery obligation survives repeated recovery passes; reserved capacity accounting is preserved.
- No new effect under stale or unverifiable authority (the jointly-restored state refuses dispatch; authority loss refuses dispatch).

### E — Decision-scoped integrity (ADR contract and proof boundary, EQ-01)

- An unrelated damaged historical record does not veto an otherwise eligible operation when its independence is positively established from authoritative scope evidence (the closure computed from committed membership, reference index and pending intents): the hold goes effective, and the operation never synchronously reads the damaged record (measured: zero injected-read increments during the operation).
- The paired negative control refuses: the same request with the damaged record inside the dependency closure (shared exact reference) refuses with the damaged member named; removing the fault restores the effect (paired-worlds discipline — only the fault differs).
- Unresolved shared references block irreversible deletion; the shared version survives the refusal.
- Relevant ambiguity (unknown reference), missing expected membership, and stale authority each prevent dependent effects at the intended decision point.
- No false absence or completeness: expected-set classification produces explicit distinct states (present, version-absent-unplanned, plan-backed loss, unknown, pending, orphan, alias); unknown is never reported as absence.
- Bounded synchronous scope: the measured native request count for a decision-scoped operation is bounded by the dependency closure size regardless of unrelated population growth (measured: 12 or fewer admission-scoped requests with a 6-member unrelated turn present; a full corpus scrub takes ~44 ms in the background, not on the operation path).

### F — Recovery and continuity (ADR recovery, case F)

Deterministic drills, each asserting durable resulting state (membership, heads, journal, effect counts, pending obligations):

- Interrupted reservation and staging: recovery resolves by stable identity with no new identity; an interrupted-after-stage publication completes on recovery; orphans from abandoned staged writes are charged.
- Interrupted logical publication and lost acknowledgments: committed-but-unjournaled rows are journaled from the authoritative ledger row then dispatched exactly once; journal and receiver acknowledgment losses both resolve conservatively.
- Interrupted independent durability: a partial journal record is detected by the digest chain; dependent operations refuse; the truncation is recorded by recovery.
- Ownership change: the old writer is fenced at both the ledger and the receiver; the new owner completes work; prior state is unchanged.
- Recovery between periodic anchors: the journal chain is the anchor sequence; bounded suffix replay re-establishes the frontier with no gaps or forks (verified across repeated crash-recovery cycles).
- Coordinated rollback of PostgreSQL and native storage (real restart of the private native instance from a consistent data-directory snapshot): refusal from the jointly stale state, forward repair from the journal, no re-dispatch of the already-delivered effect, new work proceeding only under the reconciled frontier.
- Loss/unavailability of the independent continuity authority: refusal with no new membership or effects; prior committed state remains durable.
- Exact-identity restoration limitation: the native retention control refuses deletion of the protected version; equal-byte re-upload cannot restore the original identity (B5).

### G — Monitoring and incident handling (ADR monitoring, synthetic budgets)

Measured against the ADR's synthetic test budgets (prototype measurements, not production SLOs):

- Complete seeded-corpus verification (both directions, 100% of expected and physical inventory): 44 ms (budget 60 s).
- Durable incident and quarantine of the smallest proved dependency closure (the damaged member's turn): 28–38 ms after classification (budget 5 s).
- Operator notification: 1.4 ms after the incident receipt (budget 10 s thereafter).
- Stalled scrub detection: 59.9 s after the last complete coverage (budget 60 s; the watchdog polls at 250 ms and fires one poll before the budget so detection lands within it).
- Incident receipts are independently durable (journal domain; verified to survive a PostgreSQL rollback), attributable (scope, generation, coordinates, first detection, deadlines, outstanding obligations), and enforce containment (quarantined scopes refuse operations; unrelated scopes unaffected).
- Clearance requires an authorized operator with a durable reason; a healthy re-read does not auto-clear; clearance without a reason is refused.
- Unestablishable monitoring authority broadens containment to the deployment and fails closed.
- No synchronous readability gate: healthy-path operations succeed with the monitor never started and zero background coverage.

### H — Residual v1 fully-unlisted population limitation (#46 relationship)

- Detectable missing v2 expected membership: an independently committed member whose logical row is lost is detected by journal-vs-ledger reconciliation (refusal with the missing-membership state, incident on recovery); repair is forward from the journal's proof, never synthesized; the already-delivered effect is not re-dispatched; the surviving physical version is accounted as an orphan, never as membership.
- Legitimate plan-backed removal: an exact (key, version) plan row makes the verified physical absence a legitimate, attributable, plan-backed gap with no incident, no completeness loss, and unaffected effects for the rest of the population.
- Unknown/unresolved membership: pending intents remain expected inventory; unplanned loss refuses completeness-dependent effects.
- Historical v1 population without independent authority: a v1-shaped namespace population with no journal/expected record is explicitly classified `unverifiable_historical_population` — no membership is synthesized, no completeness is certified from repeated listings (a repeated assessment returns the same classification), and the record states that a separate compatibility-activation gate or separately scoped v1 remediation is required. The v2 expected-membership authority does not repair v1.

**Disposition on the residual limitation:** the prototype demonstrates that v2's journal-backed expected membership detects omission of independently committed v2 members and distinguishes all four required classes (detectable missing, plan-backed removal, unknown/unresolved, historical-without-authority). It does not and cannot retroactively repair the v1 fully-unlisted population. The residual limitation therefore remains a separate decision: either a separately scoped v1 remediation (an expected-identity record at v1 admission publication, per the #46 follow-up proposal) or a compatibility-activation gate that accepts the documented limitation explicitly. This prototype recommends recording that decision as an explicit precondition on any v1→v2 compatibility activation; it does not silently expand into v1 redesign.

## Measured findings (observed, not projections)

All measurements from the executed full-suite run (48/48 PASS) on the disposable loopback topology (single host, containers, pinned versions below):

| Measurement | Observed |
| --- | --- |
| Full admission protocol (reserve → stage → readback → commit → journal → dispatch) | p50 25.3 ms, max 240.3 ms (n=172; the max is a first-call connection setup outlier) |
| Native conditional-create staging | p50 7.2 ms, max 211.3 ms (n=186) |
| Native exact-version readback (data + retention) | p50 3.9 ms, max 8.6 ms (n=183) |
| Ledger commit transaction | p50 2.5 ms, max 6.9 ms (n=183) |
| Journal append + fsync | p50 1.4 ms, max 9.1 ms (n=188) |
| Recovery pass | p50 5.8 ms, max 23.7 ms (n=18) |
| Scrub generation (full seeded corpus) | p50 43.3 ms, max 51.8 ms (n=9) |
| Incident durability after classification | 28–38 ms (n=4) |
| Operator notification after incident receipt | 1.4 ms (n=4) |
| Stalled-scrub detection after last complete coverage | 59.9 s (n=1, budget-bound by design) |
| Coordinated-rollback drill (two native restarts + recovery + repair + new admission) | ~36 s wall (dominated by the two native instance restarts, ~15 s each including readiness) |
| Native requests across the whole suite | 1,151 total (938 GET, 203 PUT; 203 = 1 conditional-create per admission attempt plus fixture/probe writes) |
| Effects recorded (synthetic receiver) | 180 executed, 2 duplicate attempts refused, 2 uncertain acceptances resolved via the durable log, 1 lost PUT acknowledgment reconciled, 1 lost journal acknowledgment reconciled |
| Incidents | 4 durable receipts (incomplete expected set ×2, stalled scrub, monitoring scope unavailable) — all in the journal domain |
| Forward repairs from journal proof | 1 (the coordinated-rollback drill) |
| Missing expected membership detections | 3 (H1, C5, F8) |

Observed measurements are reported separately from projections: no whole-turn latency, throughput, concurrency-tier, high-water or Stage A/B capacity claim is made from this prototype. The per-operation latencies above are loopback single-host diagnostics, not representative production topology results.

## Resource and storage observations

- Per admission: 1 native PUT (marker payload = the synthetic evidence payload plus a ~350-byte signed envelope), 2 native GETs (data + retention), 1 journal record (~450 bytes JSONL, fsync), 1 PG reservation transaction + 1 PG commit transaction, 1 receiver effect record.
- Journal write amplification: one durable append per effect-enabling commitment; no per-turn rewrite of prior records (the chain is append-only).
- Corpus sizes: the seeded corpus (6 members + fixtures) occupies ~2.6 KiB of native object storage and ~2.7 KiB of journal; the full suite wrote 203 objects and 188 journal records.
- The prototype's bounded resource envelope (≤32 expected members, ≤64 physical versions per test, ≤128 journal records, single-run wall ≤20 min) was respected; the full suite completed in ~3.5 minutes including the 60-second stalled-scrub budget test.

## Trust domain instantiation and assumptions (distinct from demonstrated properties)

| Domain | Prototype instantiation | Assumption / limitation |
| --- | --- | --- |
| PostgreSQL v2 logical ledger | Fresh disposable database per test; schema `v2` in pinned PostgreSQL 16.16 (Alpine image per the repository pin) | Single PG instance, single host; no HA/failover; the ledger is authoritative for logical membership only (demonstrated) |
| Native evidence authority | Pinned SeaweedFS 4.55 loopback `mini` (hash-checked), versioned Object Lock bucket with 1-day default COMPLIANCE retention; production `s3transport.Client`; isolated synthetic ed25519 signer key | Single-node mini topology — no cross-node/failover, replication or multi-gateway claims (native.md's unresolved primitive list stands); per-object retention overrides used ONLY for loss fixtures (6-second synthetic intervals, documented, not legal retention periods) |
| Governance authority | Ledger-held epoch/owner/holds/plans | Colocated with the ledger in the prototype database (the ADR's "distinct even if colocated" is satisfied at table/role level only — documented prototype simplification) |
| Independent continuity authority | Append-only fsync'd digest-chained journal in its own directory; separately resettable | Directory/permission-level administrative isolation on ONE host under ONE OS account: a common-mode administrator compromise or joint restore including the journal is NOT independently detectable (the ADR's "two stores under one restorable admin" limitation applies verbatim); process separation is not claimed as production-grade independent custody |
| Effect receiver | In-process synthetic receiver with a durable fsync'd effect log and injectable transport faults | Not a network service; external-provider exactly-once semantics are explicitly NOT claimed (uncertain acceptance is a durable recovery obligation) |
| Monitoring | In-process scrub loop + independent watchdog + journal-domain incident store + notification file | Single-process monitoring; no independent watchdog PROCESS (goroutine separation only); notification is a recorded file, not a paging system |

Prototype-only simplifications (documented, none weakening a demonstrated refusal property): crash injection is mid-protocol return with durable state rather than SIGKILL (state is fully durable, so the model is equivalent for the demonstrated properties); the F8 rollback lab restarts a dedicated private native instance from a stopped-and-copied data directory (a consistent snapshot, not a torn-media restore); fixture loss states use genuine native deletion after 6-second synthetic retention expiry.

Deviations: (1) intermediate prototype runs 1–6 were removed during correction iterations (the runner requires a fresh output directory); the retained non-green evidence is prototype-run-7 (43/47, full log and durable state) plus the branch's per-defect correction commits, and the final green prototype-run-8 — disclosed rather than reconstructed. (2) The local Go toolchain is newer than the go.mod pin (the hosted exact-head CI run is the authoritative toolchain result; same documented deviation as the #46/#49 campaigns). (3) The pinned PostgreSQL 16.16 Debian image was used for the ordinary full-suite regression run (matching CI's service container) and the pinned 16.16 Alpine image for the prototype runner (matching the repository pin) — both 16.16.

## Mapping to the 16 inherited mandatory qualification gates

The prototype exercises mechanisms; **no gate is qualified**:

- **EQ-01**: paired-worlds discipline (E1/E2/E6) and the explicit classification taxonomy (E4) exercise the revised outcome delta on the prototype's corpus. NOT qualified: the legacy operation corpus, exhaustive oracle equivalence, capture/append/load/replay sweeps, malformed-root regressions, the historical native counterexamples as tests.
- **EQ-02**: dual identity, transactional uniqueness, stable retry identity (A2–A5) at prototype scale. NOT qualified: contending-writer corpora, page/segment splits, hint/locator loss, profile overlap.
- **EQ-03**: expected-set join and explicit gap classes (E4, H2/H3) at prototype scale. NOT qualified: pagination ceilings, interrupted pagination, 100k-ref histories, trusted-listing limits.
- **RC-01**: locator-free continuity through the journal chain (C2/C3, F7). NOT qualified: 4,000-history and >100,000-version recovery, concurrent stale repair.
- **RC-02**: restore/membership/frontier recovery (F1–F3, F8). NOT qualified: torn-write matrices, settlement duplicates at capacity.
- **RC-03**: readiness-refusal shapes (B5/F10). NOT qualified: A/B hard-history recovery timing, shard/anchor loss.
- **CA-01**: reservation semantics and capacity (A1/A4/A9). NOT qualified: byte/partition/aggregate limit races, cross-tenant last-slot tiers.
- **CA-02**: publication-boundary faults (F2/F3). NOT qualified: settlement/charge accounting at capacity.
- **CA-03**: exact replay (A2). NOT qualified: post-restore replays with full counters, retirement rules.
- **CA-04**: capacity-pause vs unknown authority (A9) and obligation preservation (D6). NOT qualified: paused-state lifecycle operations, reclaim accounting.
- **LC-01**: hold/export/shared/disposal proof boundaries only (E2b, H2, B5/B6). NOT qualified: v1 lifecycle compatibility, overlapping holds, forced interleavings, v1 export readback.
- **RB-01**: forward-repair-only shape (C3/F8). NOT qualified: dual-format rollback, prequalified build/config, above-cap legacy fallback.
- **PF-01**: bounded synchronous scope (E5) and measured per-operation latencies. NOT qualified: whole-turn budgets, tiers, p50/p95/p99 with sample floors, 5 s operation bound at load.
- **PF-02/PF-03/PF-04**: measured journal/readback/scrub overheads only. NOT qualified: queue-inclusive gates, concurrency tiers, cold-start/rebuild budgets, memory/CPU/disk caps, capacity headroom.

## Remaining production policy decisions (not made by this prototype)

1. Exact trust/adversary and administration domains for production: tolerated coordinated failures, privileged override controls, journal/anchor and recoverable-intent placement (a separate host/credential domain for the independent authority — the prototype's single-host simplification must be replaced), who may activate/restore, and independent failure behavior; explicit provider-uncertainty and external-effect durability objectives. (Integrity adjudication §1.)
2. Candidate native backend/version selection, version-identity-preserving restore topology, and receiver/drain design; namespace/identity-domain/carryover closure proof; the approved restore objective and rollback candidate. (§2.)
3. Records/security/key custody policy: signing grants, key retirement/escrow/recovery, verification roots, metadata/tombstone retention, identity reuse horizon. (§3.)
4. Production scrub coverage periods, detection/containment/notification/repair windows, independent incident persistence and quarantine/clearance authority; Stage A queue bounds and Stage B lifecycle/restore/backup/throughput targets and headroom. (§4.)
5. The residual v1 limitation decision: separately scoped v1 remediation (expected-identity record at v1 admission) versus a compatibility-activation gate accepting the documented limitation.

## Compatibility implications

- No v1 behavior, key, fence, protection interval, lifecycle or migration changed; the ordinary repository checks, the full existing test suite and the tagged lanes pass unchanged at the prototype head.
- The prototype is entirely additive and build-tag isolated (`pp09proto`); routine CI does not compile or execute it.
- The merged #46 correction's reconciliation contract (plan-backed exact key+version rows, fail-closed unplanned losses, the fully-unlisted historical limitation) is preserved unchanged; the v2 expected-membership authority is designed to SUBSUME that reconciliation without design change, and the prototype demonstrates the detection boundary both ways (plan-backed vs unplanned vs historical).

## Recommended next gate

Maintainer review of this prototype PR at the exact pushed head, then — if accepted — the separately reviewable sequence step 3 from the integrity adjudication: versioned readers, isolated keys, v1 compatibility and closure/restore under controlled lifecycle, with original v1 bytes unchanged; separately review dormant v2 admission/append/recovery, barriers, budget and physical accounting. Stage A qualification remains a separate explicit authorization with the full 16-gate matrix; nothing in this prototype promotes or pre-qualifies any profile.

---

## Round-2 correction record (maintainer NO-GO on the reviewed head)

This section records the round-2 correction against the reviewed head `61292ce` per the maintainer
correction charter. The original report above is preserved unchanged; corrections and additions are
recorded here. The controlling contract is the merged #45 decision-scoped ADR, decision-scoped
acceptance matrix and integrity adjudication, which take precedence over this prototype's
round-1 assertions where they conflict.

### Finding dispositions (charter §2–§7)

| Finding | Charter § | Class | Disposition |
| --- | --- | --- | --- |
| F8 recovery readiness: logical repair treated as readiness; new work allowed after an unrestorable repair | §2 (CRITICAL) | Confirmed behavioral defect | Corrected. `RepairFromJournal` now verifies the exact native identity (exact-version readback, marker binding, retention) before claiming readiness and returns `repaired` vs `reconstructed-evidence-unrestorable` (plus a retryable error when the evidence state is unclassifiable). Unrestorable reconstruction records a durable incident; dependent effects refuse at the service's effect-boundary gate; delivered effects are never re-dispatched. F8 is now two paired worlds (F8a unrestorable refuses; F8b restorable recovers). RED at the reviewed head: `TestPP09R2RecoveryReadinessAfterUnrestorableRepair`. |
| No independent pre-staging intent: reserve → stage → commit → journal ordering | §3 (CRITICAL) | Confirmed architectural gap (missing mechanism) | Implemented. Every native staging write is preceded by an independently durable, readback-verified write-ahead INTENT record binding operation/request identity, both reserved identity axes, the exact intended coordinate, expected head, epoch, payload digest, bytes, planned references and the bounded possible physical writes (2). Zero native staging while the barrier is unavailable or unverified; the barrier is idempotent by stable operation identity; recovery re-establishes pending obligations from intents across ordinary-domain rollback (reservation row, turn seed and pending capacity accounting). RED at the reviewed head: `TestPP09R2ZeroNativeStagingWithoutIntentBarrier`. |
| Receiver accepted grants on epoch + dedup only; effect-log append errors ignored | §4 (CRITICAL) | Confirmed behavioral defect | Corrected. The receiver verifies the exact operation-bound authorized commitment (verified journal records: chain + authority signature + op/seq/digest binding), reconstructs its epoch fence conservatively from the authority across restart, returns errors on effect-log append failures (no acknowledgment without durable recording), and treats unreadable/corrupt effect-log observations as uncertain (never "no effect"). RED at the reviewed head: `TestPP09R2ReceiverVerifiesAuthorizedCommitment`. |
| Reconciler derived completeness from current ledger rows and native observations only | §5 (CRITICAL) | Confirmed architectural gap | Implemented. Decision-scoped integrity now consults the independent continuity authority: verified chain and authority signatures; journal-proven expected membership must exist in the ledger (missing membership refuses); governing-state continuity (ledger epoch vs the authority's governing records); plan rows are validated (recorded authority + legitimate state — an executed plan does not authorize re-execution); expected exact versions are classified verified-absent only through the exact-read observation, never from a listing omission; relevant terminal/head completeness (sequence coverage + independently recorded terminal transitions); pending/ambiguous obligations are accounted. RED at the reviewed head: `TestPP09R2IntegrityConsultsIndependentExpectedMembership`. E1/E2/E6 paired-world fixtures corrected (same operation and identities, only the exclusion proof varies); E3's four named conditions exercised in-test. |
| ScrubOnce marked incomplete generations complete and advanced the watermark; quarantine was memory-only | §6 (HIGH) | Confirmed behavioral defect | Corrected. Generations distinguish attempted vs independently complete (scope independently established from ledger turns UNION journal-proven scopes; every scope reconciled complete; invalid/omitted/unresolved scopes accounted). The complete-coverage watermark advances only for independently complete generations. Quarantine and incident state reconstruct from the journal on monitor restart; clearance requires verified repair (the scope verified in a complete generation after the incident) plus an authorized operator and durable reason; dependent effects observe containment through the real service and receiver. RED at the reviewed head: `TestPP09R2ScrubWatermarkRequiresCompleteCoverage`, `TestPP09R2MonitorRestartPreservesQuarantine`. |
| Same-host, same-account directory separation did not demonstrate independently administered continuity authority | §7 | Missing proof (disclosed limitation at round 1) | Demonstrated within the approved bounded scope: the journal authority holds an isolated synthetic credential (dedicated ed25519 keypair generated at authority setup, stored only in the authority's separately controlled storage, distinct from the evidence signer and every native credential); every record is authority-signed and every read verifies chain + signature, so a write or modification by a holder of the other domains' credentials is detected (forged records fail verification and dependent operations refuse). Restoration-domain separation (journal byte-identical across ledger and native restores) remains demonstrated. The same-host/same-OS-account common-mode compromise remains an EXPLICITLY ASSUMED limitation — independence is NOT silently redefined. |

### Round-2 validation evidence (private round-2 evidence root)

- RED at the unchanged reviewed head `61292ce` (six executable reproductions, each failing at its
  intended assertion): `red/red-run-1/prototype.log`.
- GREEN at the corrected head: the focused round-2 regressions (12/12), the FULL corrected
  prototype matrix — 61/61 PASS (the original 48-case matrix with the corrected expectations plus
  the round-2 supplementary cases; runner exit 0; clean teardown receipts), ordinary repository
  checks (gofmt whole-repo clean, plain vet and vet under every build tag in the tree, pinned
  staticcheck v0.6.1 clean, full untagged suite against disposable pinned PostgreSQL, tagged
  drill compile, `pp09feas` tagged lane, 115 contract fixtures), and the pinned-toolchain tagged
  lane (below).
- Round-2 aggregate measurements (corrected head, `evidence/round2/measurements.json`):
  265 admit attempts; 241 write-ahead intent barriers; 511 journal appends; 232 receiver effects;
  258 integrity checks (248 allowed, 10 refusals); 14 scrub generations of which 9 independently
  complete; 7 durable incidents; 2 forward repairs; 1 pending obligation re-established from an
  intent across rollback; observed latencies (loopback diagnostics, not production claims):
  full-admission p50 56.5 ms (max 1,317 ms first-call outlier), journal append+fsync p50 1.9 ms,
  ledger commit p50 2.3 ms, exact readback p50 3.4 ms, scrub p50 48.7 ms, incident durability
  p50 45 ms, notification p50 1.2 ms, stalled-scrub detection 59.9 s (budget-bound). The
  round-over-round latency increases (admission p50 25.3→56.5 ms; recovery p50 5.8→24.8 ms) are
  the corrected mechanisms' costs: one extra verified journal append+readback per admission
  (intent barrier) and the closure-scoped integrity verification at the dispatch boundary.
- Every round-2 runner attempt (green or failed) is preserved under a never-reused output
  directory in the round-2 evidence root (append-only).

### Pinned-toolchain tagged validation lane (charter §8)

The hosted ordinary CI does not compile or execute `pp09proto`-tagged code and is NOT represented
as prototype qualification. `scripts/pp09-prototype/run-pinned.sh` provides a bounded reproducible
lane that validates the tagged package with the EXACT repository-pinned Go toolchain: the
go1.24.7 linux-amd64 distribution tarball, hash-verified against the OFFICIAL go.dev checksum
(`da18191ddb7db8a9339816f3e2b54bdded8047cdc2a5d67059478f8d1595c43f`), extracted per-run, executing
tagged vet + compile + the tagged test suite against the pinned PostgreSQL image and the pinned
native binary. The lane's receipts (pins, log, cleanup) are retained in the round-2 evidence root.

### Corrected evidence-custody statement

The round-1 PR body's claim that failed intermediate runs were "preserved append-only" was
inaccurate: runs 1–6 were deleted during round-1 iteration and are irrecoverable. The
investigation, the recovered unmodified fragments (session records documenting the runs'
existence, commands and exit codes), and the disposition for maintainer adjudication are in the
round-2 evidence root (`CUSTODY-INVESTIGATION.md`). The retained non-green evidence
(`prototype-run-7`, 43/47) and the final green run (`prototype-run-8`) are unchanged and remain
covered by the round-1 sealed manifest. Round-2 practice preserves every attempt append-only.

### Round-2 remaining assumptions and limitations (beyond the round-1 lists)

- The dispatch effect-boundary gate verifies the operation's dependency closure (closure-sized
  native reads) on every dispatch; the measured per-admission cost therefore grows with the
  turn's committed membership. This is the decision-scoped design (bounded by closure, not
  namespace) at prototype scale; it is not a throughput claim.
- The intent record bounds physical writes at 2 (one conditional create plus one lost-ACK
  resolution retry) as the prototype's bounded possible-write range; production would derive it
  from the reservation's plan.
- Governing-state continuity is checked as ledger-epoch == journal-derived governing epoch; a
  crash between the ledger's ownership transfer and its journal record leaves a conservative
  refusal (retryable) until the transfer is re-recorded — a disclosed boundary, not exercised as
  a green path.
- The trust-domain demonstration (§7) is the bounded administrative/credential separation
  described above; it does not establish production-grade independent custody.

## Round-3 correction record (maintainer NO-GO on the round-2 corrected head 9b5299e)

This section records the round-3 authority-reconciliation correction per the maintainer charter
against the reviewed head `9b5299e`. Everything above is preserved unchanged. The correction is
architectural, not test-specific: ONE coherent authority contract (current verified independent
frontier, EXACT agreement of the ordinary domain's committed state with the independently
committed state, pending-intent authority, native expected-content verification, and operation-
specific authorization) is now established coherently across the applicable prototype decision
paths instead of per-path weaker evidence.

### Finding dispositions (charter §§2–§6)

| Finding | Charter § | Class | Disposition |
| --- | --- | --- | --- |
| Continuity checks established membership-coordinate presence without consistently verifying equivalence to the independently committed state | §2 (CRITICAL) | Confirmed behavioral defect | Corrected. `committedDisagreements` (internal/pp09proto/continuity.go) verifies for every journal-proven commit EXACT agreement on deployment, operation identity, request ID+digest (first admission axis), subject digest (second axis), key and exact native version ID, payload digest, bytes and committed sequence; journal-proven references must be present in the ledger's committed reference index; every dispatch obligation must bind the exact journal sequence and commit digest of its proven commit. Row presence, coordinates, an epoch match or a nonempty digest are never sufficient. `RepairFromJournal` refuses to bless a disagreeing row as already-present. RED at 9b5299e: `TestPP09R3CommittedStateEquivalence` (subject, request, missing-proven-reference and obligation-binding axes). |
| Native evidence verification established access and retention mode, not the expected signed content and bindings | §2 (CRITICAL) | Confirmed behavioral defect | Corrected. Present-classification (`verifyEvidenceMarker`/`verifyExpectedEvidence`) verifies the signed marker — signature, deployment/tenant/turn/slot coordinates, operation binding, sequence/predecessor and payload digest — against the OWNING committed membership, for admissions, shared references (owner resolved by reverse evidence lookup) and reverse-closure members. RED at 9b5299e: `TestPP09R3NativeEvidenceBindingNotVerified`. |
| A valid signed prefix did not establish that the journal is current and complete | §3 (CRITICAL) | Confirmed behavioral defect + missing mechanism | Implemented the minimum bounded continuity mechanism: every record is deployment-stamped; an explicit genesis initialization binds the authority identity (public key) and frontier to the deployment in the ledger's continuity binding; the acknowledged frontier advances only through verified append readback (a lower bound — the append-to-acknowledge window is the disclosed crash window). The assessment distinguishes current (incl. legitimately ahead), unbound, stale-prefix (frontier below the acknowledged frontier), missing-state, unavailable, unverified and authority identity mismatch; each non-current state refuses admissions, effects and recovery-time dispatch — an existing deployment never auto-bootstraps from recreated or foreign authority state, and the ledger-ahead repair path refuses to re-append over acknowledged state loss. RED at 9b5299e: `TestPP09R3StaleJournalPrefixAccepted`, `TestPP09R3MissingAuthorityStateBootstraps`, `TestPP09R3ReceiverHistoricalCommitmentAfterRegression` (receiver-side bound: the verified frontier may not regress below a previously authorized effect, from the durable effect log). The explicitly disclosed common-mode compromise limitation is PRESERVED (below). |
| Pending obligations were authoritative only after a successful recovery call | §4 (CRITICAL) | Confirmed behavioral defect | Corrected. The common admission gate and the effect-boundary contract enforce pending-intent authority: an intent without a commit record and without an exact-agreeing ledger reservation refuses ALL new admissions until recovery reconciles it (pre-reconciliation refusal); a reservation that DISAGREES with the recorded intent binding (now including subject digest, expected head, epoch and the reference set) refuses; conservative resource accounting is preserved across rollback and recovery (re-established pending bytes stay charged); and the bounded physical-attempt envelope is enforced from an independently durable attempt count (each physical write attempt is journaled BEFORE the write; staging refuses at the intent's bound; the count survives ledger loss). RED at 9b5299e: `TestPP09R3PendingIntentNotAuthoritativePreRecovery`, `TestPP09R3IntentBindingDisagreementAccepted`. |
| Dispatch, hold, export and disposition used different (and in places fail-open) proof contracts | §5 (CRITICAL) | Confirmed behavioral defect + missing proof | Corrected. ONE contract (`continuityRefusals`) gates all four: current verified frontier, exact committed-state agreement, pending-intent authority and governing-state continuity, plus closure-scoped expected-content verification, incident containment and operation-specific authorization. Proof-EVALUATION errors fail closed everywhere (an error is never a permissive outcome): the round-2 export path certified a manifest complete when the evaluation errored — now refused with an explicit `integrity-evaluation-error` gap state; exports with outstanding obligations are recorded `incomplete-pending-obligations` (never silently complete); irreversible disposition runs the same proof for every turn in its reverse reference closure before the native effect. RED at 9b5299e: `TestPP09R3ExportCompleteOnProofEvaluationError`, `TestPP09R3DisposalWithoutContinuityAuthority`. Genuine operation-specific distinctions are preserved (accounted pending obligations and closure-scoped damage do not block independently proved unrelated operations: `TestPP09R3UnrelatedOperationsNotBlocked`). |
| Same-account key separation did not demonstrate independent administration of the continuity authority | §6 (HIGH) | Missing proof | Implemented and demonstrated within the approved bounded scope (details in the administrative-separation report below): a dedicated synthetic OS identity (uid 4242) administers the separated authority daemon; the authority's key and journal files are 0600/0711 owned by that identity; the ordinary-domain process is denied by the OS on every direct file access; the narrow service API has no file-level, restore or rewrite operation; the full protocol runs end-to-end through the separated authority; reopen runs through the authority. Single-process or same-account key separation is NOT represented as demonstrated administration. |

### Cross-entrypoint invariant audit (charter §7)

Every mandatory prototype invariant traced through every applicable entrypoint. The common
authority contract is `continuityRefusals` (assessment + committed-state agreement + pending-intent
authority), evaluated as noted; "weak-evidence" entries are the round-2 forms the round-3 contract
replaced.

| Entrypoint | Current frontier (§3) | Exact committed state (§2) | Expected content (§2) | Pending intents (§4) | Containment | Operation-specific |
| --- | --- | --- | --- | --- | --- | --- |
| `Admit` (ordinary execution) | continuityGate: full assessment | exact agreement | staging readback verification | unaccounted intent refuses; disagreement refuses | gate precedes reservation | dual-identity CAS, capacity, terminal |
| `Admit` retry (stable identity) | same gate | same | resume re-verifies the staged marker | idempotent barrier; envelope from durable count | same | stable identity, no re-stage |
| `dispatch` | assessment refuses non-current | integrity (below) | closure markers | accounted in Outstanding; unaccounted refuses | incident containment check | epoch grant + exact commitment |
| `dispatchRecovered` (recovery-time) | assessment inside dispatch | integrity | receiver commitment verification | uncertain obligations resolved via receiver log | same | single consumption |
| `Recover` | journal verification + frontier-advance refusal on regression | missing-membership enumeration; disagreement blocks repair blessing | `RepairFromJournal` exact evidence verification | intents re-establish reservations + capacity | incidents reconstructed | journalFromLedger only under acknowledged frontier |
| `EffectuateHold` (lifecycle proof) | via DecisionScopedIntegrity | same | closure markers; legal-hold writeback with readback | accounted; unaccounted refuses | quarantine check | records credential, readback |
| `CaptureExport` (lifecycle proof) | via DecisionScopedIntegrity; evaluation ERROR fails closed | same | ReconcileTurn expected-set | Outstanding = explicit gap state (never complete) | quarantine refusal | authorized membership freeze |
| `DisposeShared` (lifecycle proof) | common proof per referencing turn; evaluation error fails closed | same | plan rows validated; native retention | accounted; unaccounted refuses | quarantine via integrity | exact plan row, reverse-closure joint authorization |
| `Receiver.Dispatch` (receiver boundary) | frontier-regression bound (durable effect log) | exact op-bound commitment binding | verified journal records only | uncertain acceptance = durable obligation | epoch fence | single grant consumption |
| `Monitor.ScrubOnce` / watchdog | scope from ledger ∪ journal; unestablishable = deployment containment | ReconcileTurn agreement | expected-set markers | pending = expected inventory; unaccounted refuses effects | quarantine reconstruction, clearance rules | operator notification budgets |
| `MarkTerminal` / `TransferOwnership` | verified append + acknowledged-frontier advance | terminal repair-forward (both directions) | journal signature | — | — | epoch monotonicity, once-only terminal |

Paths found substituting weaker evidence or ignoring proof errors at the reviewed head, all
corrected within the existing bounded scope: the round-2 export path (ignored evaluation errors —
fail-open, corrected), the disposition path (no continuity authority consulted at all —
corrected), the admission gate (presence-only membership — corrected), the intent barrier
(subset matcher — corrected), reconciliation present-classification (access+mode only —
corrected), the receiver (no frontier-regression bound — corrected), and `RepairFromJournal`
(presence-only already-present — corrected).

### Round-3 validation evidence (private round-3 evidence root)

- RED at the unchanged reviewed head `9b5299e`: thirteen assertion failures across ten test
  functions (four axis subtests), every one failing at its intended assertion —
  `red/red-run-1/prototype.log`; the RED-head copy of the driver (one journal-construction call
  differed at the reviewed head's signature) is preserved alongside it.
- GREEN at the corrected head: focused regressions, the FULL corrected prototype matrix — 80/80
  top-level test functions PASS (runner exit 0; clean teardown), the pinned-toolchain tagged
  lane, and the ordinary repository checks (below). Every runner attempt (green or failed) is
  preserved append-only under never-reused output directories.
- Final matrix and measurements: `final-matrix/final-matrix-run-1/` in the round-3 private
  evidence root (the authoritative complete-matrix run, executed at the corrected code head
  `d928fa9` from the clean committed tree); the sanitized result lines, aggregate measurements
  and cleanup receipts are published at `docs/pp09-prototype/evidence/round3/`. The final
  published head additionally carries only this documentation and evidence publication (the
  tagged prototype code is byte-identical); hosted CI ran green at BOTH heads.
- The round-1 evidence-loss disclosure is RETAINED unchanged (round-2 CUSTODY-INVESTIGATION.md);
  no attempt was made to reconstruct the irrecoverable round-1 originals.

### Administrative separation report (charter §6)

- **Demonstrated access controls.** The separated continuity authority daemon
  (internal/pp09proto/authorityd, build-tagged) runs as a dedicated synthetic identity (uid 4242)
  in its own container over a Unix-socket service API. The authority's key and journal files are
  owned by that identity with modes 0600 inside 0711 directories; the ordinary-domain test
  process (the identity holding the ledger, native runtime/records/admin, receiver and monitor)
  is denied (EACCES) on read, write, truncate, unlink and directory listing — verified by
  in-test probes (`TestPP09R3SeparatedAuthorityEndToEnd/enforced-access-boundary`).
- **Demonstrated restoration isolation.** The service API exposes no file-level, restore,
  rewrite or reinitialize operation (structurally absent; unknown-operation probes refused), and
  the ordinary identity cannot reach the files to restore them (EACCES). Authority-side
  restoration is an operator action on the authority container; an authority-side restore of a
  stale prefix is DETECTED by the stale-prefix mechanism (R3-4 controls) — the ordinary domain
  never silently accepts restored authority state.
- **Cryptographic authentication properties.** Every record is authority-signed over
  seq||chain; every read verifies chain and signature; records are deployment-stamped and
  verification requires the deployment binding; the deployment's ledger binding pins the
  authority public key (identity mismatch refuses). Non-authority writes fail verification
  (round-2 R2-8, retained), and through the separated authority no write path exists at all
  except verified appends.
- **Assumed trust relationships.** The runner host's Docker daemon and root (provisioning);
  the ledger domain as the custodian of the continuity BINDING (the journal cannot vouch for
  its own currency); the sign-time trust of the pinned native backend and evidence signer.
- **Unresolved common-mode failure classes.** Simultaneous compromise of the journal authority
  TOGETHER WITH the ledger-side binding holder (joint rollback to a coherent old state) is NOT
  independently detectable — the explicitly disclosed common-mode limitation, preserved from
  round-1/round-2, not solved here. An administrator of the authority daemon's host/container
  is likewise outside what this bounded topology can independently detect. Single-process or
  same-account key separation is NOT represented as demonstrated independent administration.

### Round-3 remaining assumptions and limitations (beyond the round-1/round-2 lists)

- The acknowledged frontier is a LOWER bound on the true journal frontier; the window between a
  verified append and its binding advance is the ordinary crash window (recovery reconciles it).
  An authority rollback to exactly the acknowledged frontier is indistinguishable from the crash
  window; a rollback BELOW it is detected. Closing the window fully would require atomically
  committing the binding with the journal append — impossible across independent domains by
  construction (that is the boundary the journal itself exists to hold).
- The committed-state agreement class is deployment-wide by design (the ordinary domain's
  committed-state trust is broken once any proven row disagrees; the round-2
  missing-membership check already used deployment-wide scoping, and charter C3.1 requires no
  new admission while a pending intent is unaccounted). Closure-scoped native damage and
  accounted pending obligations remain decision-scoped (E1/E6 discipline preserved).
- Ledger reference rows beyond the journal-proven set are closure members verified natively
  (the ledger is the authoritative owner of reference relationships, ADR authorities table); the
  journal-proven subset must be present (missing = disagreement). Documented as the pre-matrix
  amendment to criteria C1.2.
- The dispatch effect-boundary gate cost grows with the deployment's proven commits and the
  turn's closure (agreement loop + closure reads) — measured below; decision-scoped, not a
  throughput claim.
- The separated authority daemon serves one runner's authorities per process; a
  full daemon-restart drill is runner-side (the reopen control exercises reattachment); the
  in-process restart/reopen controls cover the mechanism in every lane.
- No production custody infrastructure was built or authorized; the separated authority is
  disposable synthetic topology provisioned by the runners and removed with them.
