# PP09 bounded decision-scoped architecture prototype — frozen acceptance matrix

**Status: frozen before any prototype execution (commit on `prototype/pp09-decision-scoped`, base `8f8c15981900d2562f1cc88d8d1ea0732e229850`).** This matrix is the executable contract for the bounded prototype authorized for evaluation by the merged #45 design record and the maintainer instruction of 2026-11-30. It does not qualify any of the 16 inherited mandatory gates, does not authorize production implementation, migration, deployment, profile activation or Stage A/B qualification, and does not reopen the rejected R1 synchronous census architecture. Read with the [decision-scoped ADR](../pp09-revision/decision-scoped-adr.md), [decision-scoped acceptance matrix](../pp09-revision/decision-scoped-acceptance.md), [adjudication](../pp09-revision/integrity-adjudication.md), [native feasibility record](../pp09-native-feasibility.md) and the [retained-storage acceptance matrix](../pp09-retained-storage-acceptance.md).

## Prototype scope and boundaries

- One disposable synthetic v2 namespace on the pinned native backend (loopback, single host): versioned Object Lock bucket with default COMPLIANCE retention of one day, fresh per run. No customer records, no real provider calls, no live client delivery, no production credentials, no v1 data.
- Real PostgreSQL (pinned repo-supported major) holding the v2 logical ledger in a fresh disposable database. The v1 product schema and migrations are untouched; v1 behavior is unchanged.
- A separately administered, separately resettable continuity journal (append-only, fsync, digest-chained) in its own directory outside both the PostgreSQL and native restoration domains.
- A synthetic recording effect receiver with a durable effect log and fault-injection hooks (no external network).
- Two tenants (`t1`, `t2`), two actors/ownership epochs (`owner-a`/epoch 1, `owner-b`/epoch 2).
- A small deterministic corpus of synthetic records and expected references (≤ 32 expected members) including the required fixtures: an independent damaged historical record, conflicting admission identities (alias), pending and ambiguous intents, a committed terminal evidence head, an uncommitted physical orphan, plan-backed partial disposition, and shared-reference plus hold/export proof boundaries.
- Deterministic executable fixtures; ordinary repository checks; targeted native validation through the repository's production `s3transport.Client` against the pinned backend. No mocked native storage semantics are used for claims about SeaweedFS: a loopback reverse proxy in front of the real pinned server performs request counting and injects only transport-level faults (dropped responses, per-object read failures) with real storage behind it — the same pattern as the merged pp09-revision native receipts.

## Trust domains and authority boundaries (prototype instantiation)

| Domain | Prototype instantiation | Boundaries |
| --- | --- | --- |
| PostgreSQL v2 logical ledger | Fresh database in pinned PostgreSQL; owns admission membership, both identity axes, publication heads, reference index, reservations, holds, export, disposal plans | Cannot by itself authorize effects (journal gate), cannot prove native bytes |
| Native evidence authority | Pinned SeaweedFS 4.55 loopback `mini` (hash-checked), versioned Object Lock bucket; production `s3transport.Client`; isolated synthetic signer key | Cannot create logical membership; provides independent veto through exact-version readback |
| Governance authority | Ledger-held owner/publication epoch, tenants, holds, plans | Distinct tables/roles even though colocated in the prototype database |
| Independent continuity authority | Append-only fsync'd journal + incident store in separate directories, separately resettable | Survives coordinated PostgreSQL+native rollback; gates all effects |
| Effect receiver | In-process synthetic receiver with durable fsync'd effect log | Enforces current epoch and single grant consumption |

Prototype-only simplifications (documented, not production claims): all domains run on one host under one OS account, so a common-mode administrator compromise is not independently detectable — the ADR's "agreement of two stores under one restorable admin is not independent evidence" applies and is retained as an explicit limitation; the journal's administrative isolation is directory/permission-level, not a separate host or credential domain; the receiver is in-process with injected transport faults rather than a network service. These simplifications are disclosed in the report and do not weaken any demonstrated refusal property.

## Dependency versions (frozen)

- SeaweedFS 4.55, source `a98c9e27185cf1003eca095761a39973c60734db`, executable SHA-256 `b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36` (repository pin).
- PostgreSQL 16.16 Alpine, image ID `sha256:a3c40a6a77a9a545ed6d766860c45f82ab8bc254148266e56c4139f91beec635` (repository pin).
- Go: repository pin `go 1.24.7`; local runs use a newer toolchain in a container (documented deviation; hosted exact-head CI is the authoritative toolchain result).
- Production transport `internal/evidence/s3transport` unchanged.

## Measurable success criteria (frozen before execution)

Every case below must PASS at the exact prototype head with real components for the disposition `PROTOTYPE_FEASIBLE`. A case fails if the intended decision was not reached (requests blocked before the intended decision, generic errors, or harness failures do not count as passing evidence). Negative-control rows must fail-open nowhere: each refusal must be the designed refusal at the intended decision point.

### A — Logical membership and uniqueness

| Case | Contract (ADR §) | Frozen expected outcome |
| --- | --- | --- |
| A1 full admission protocol | State transitions 1–4 | One reservation, one staged native version with exact readback (bytes, digest, signed coordinates, COMPLIANCE retention, predecessor), one logical commit with dual identity and CAS head advance, one journal record with full binding, one receiver effect. |
| A2 stable retry identity | 3 ("retry resolves by exact operation/transaction ID") | Re-submitting the same request (same request ID and request digest) returns the original identity; no new native version, journal record or effect. |
| A3 conflicting admission identities | 3, EQ-02 | Same admission coordinate with a different request ID refuses; same request ID with a different request digest refuses; the same request ID at a second coordinate refuses. No new membership, no effect. |
| A4 transactional uniqueness | 3, EQ-02 | Two concurrent admissions at one coordinate: exactly one commits; the loser is refused with a recoverable identity; one head advance; one effect. |
| A5 expected-head CAS publication | 3 | Commit with a stale expected head refuses; retry with the current head succeeds exactly once. |
| A6 no append beyond terminal head | 3 ("No appending past terminal") | Admission to a turn whose head is terminal refuses with no native write and no membership. |
| A7 native writes alone create no membership | 3, authorities table | A direct native write at a v2 key through the records credential (bypass path) leaves logical membership unchanged; expected-set reconciliation reports it as an accounted orphan and an incident. |
| A8 pending/ambiguous = expected inventory | 5 ("Pending and ambiguous rows are expected inventory, never an admissible miss") | A reservation left pending by an interrupted protocol run is counted by expected-set reconciliation as expected pending inventory, never classified as a miss or absence. |
| A9 capacity pause vs unknown authority | CA-04 | At the tenant admission-capacity limit, new reservations refuse (capacity) while authorized historical reads/verification of committed members still succeed; an unknown-authority condition refuses reads too, and the two outcomes are distinguishable states. |

### B — Native evidence authority

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| B1 staging + exact-version readback | 2 | Readback verifies the actual returned native version identity, bytes, digest, signed deployment/tenant/turn/slot coordinates, COMPLIANCE mode, retention floor and predecessor digest. |
| B2 independent native veto | 2, authorities table | An otherwise fully eligible logical operation whose target exact-version readback fails (injected per-object read failure through the real transport) refuses before logical commit: no membership, no journal effect record, no effect. |
| B3 conservative ambiguous write | 2 ("lost ACK … reconcile through an independently complete exact-coordinate observation") | A dropped PUT response yields a transport-ambiguous result; resolution uses only the complete exact-coordinate observation (scoped listing + exact read). Exactly one version with our digest and marker continues the protocol; an unexpected foreign version at the coordinate quarantines and refuses. |
| B4 orphaned/unresolved physical versions accounted | 2 ("charged orphan until exact removal") | Uncommitted physical versions (bypass write, interrupted-after-stage write) are reported as accounted orphans with pending charge; they are never treated as absence or membership. |
| B5 exact-identity restoration limit | Restore/readiness ("Re-uploading equal bytes under new IDs is not restore") | After a version becomes genuinely absent (short synthetic retention expiry + authorized records-credential deletion), re-uploading equal bytes produces a new version ID; restoration refuses to certify exact identity, and dependent readiness/effects refuse. |
| B6 native preservation control | 2, retention pins | Deletion of an actively retained v1-floor version is refused by the native backend through the production transport; original bytes and retention readback unchanged. |

### C — Independently durable effect continuity

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| C1 journal binding completeness | Recovery ("Receipt binds deployment/epoch, prior frontier, operation and exact commit/reference digest, expected inventory change and governing state continuity") | Every effect-enabling journal record binds deployment, authority epoch, prior frontier, operation ID, exact logical commitment digest, expected membership/reference change, recoverable transition data (sufficient to reconstruct the logical row) and governing-state digest; the chain verifies. |
| C2 verified independent ACK before effect | Recovery ("Exact readback of the authenticated current receipt gates effect") | Dispatch happens only after journal append (fsync) and journal readback verification; an interrupted journal write leaves no effect; a journal write whose ACK is lost (crash after durable append) is reconciled from the journal on recovery and dispatches exactly once. |
| C3 coordinated rollback between anchors | Recovery ("restore PG and storage coherently old … never vote using two jointly stale copies") | After PostgreSQL and native state are restored together to an older consistent snapshot with the journal intact, dependent operations refuse (frontier mismatch) rather than dispatch from the stale state; recovery replays the journal suffix forward and re-establishes current state; effects already delivered are not re-dispatched; undelivered committed effects dispatch once under the current grant. |
| C4 loss of independent authority | Recovery ("If the highest trusted frontier cannot be established … refuse dependent operations") | Removing/unmaking the journal refuses dependent operations (no dispatch, no new effect-enabling commits) with an explicit unavailability state; it is never treated as an empty/valid frontier. |
| C5 separation of restoration domains | Recovery + trust table | A PostgreSQL restore and a native restore leave the journal byte-identical and intact (separate domain); the journal is not reconstructible from PostgreSQL or native state alone. |

### D — Fenced publication and effect receiver

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| D1 epoch enforcement | 4 + authorities table | A dispatch grant under a stale owner/publication epoch is refused by the receiver and by the ledger; only the current epoch's grants execute. |
| D2 single grant consumption | 4 ("Serialize the receiver's single consumption") | A duplicate submission of the same operation-bound grant is refused by the receiver (recorded duplicate attempt, no second effect). |
| D3 no duplicate logical publication | 3 | After crash + recovery + retries, exactly one admission row, one head advance, one journal commit record and one effect exist per operation. |
| D4 uncertain acceptance | 4 ("uncertain acceptance is a durable recovery obligation, not permission to send again") | A receiver that durably records the effect but drops its acknowledgment produces an uncertain outcome: no blind resend; the durable receiver log is consulted; exactly one effect is accounted; the recovery obligation is durably retained until resolved. |
| D5 no effect under stale/unverifiable authority | 4, case F | After the coordinated rollback (C3 state, before reconciliation) a re-submitted request refuses to produce a new effect; after journal loss (C4 state) the same refusal holds. |
| D6 unresolved obligations preserved | 4, CA-04 | Pending/uncertain dispatch obligations and their reserved capacity survive recovery and rollback; they are neither dropped nor silently settled. |

### E — Decision-scoped integrity

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| E1 unrelated damage does not veto | Contract and proof boundary | With an unrelated historical record B damaged (exact read fails through the real transport) and its independence positively established from authoritative scope evidence, an otherwise eligible operation on record A succeeds with full effects. The operation's native reads do not include B's key (measured), and no full-namespace traversal occurs. |
| E2 same request refuses without proof | Case A row, negative control | The same otherwise eligible request refuses when B's independence cannot be established: B is made a relevant member (shared exact reference with the operation's closure) or the exclusion proof is removed. No dependent effect. |
| E3 relevant ambiguity blocks effects | Case A/C/D/E/G rows | Relevant ambiguity (unknown reference), missing expected membership, incomplete head (missing terminal marker where required) and stale authority each prevent dependent effects at the intended decision point. |
| E4 no false absence/completeness | EQ-01, EQ-03 | Expected-set reconciliation classifies verified present, verified version-absent, plan-backed loss, unknown, pending and orphan as distinct explicit states; unknown is never reported as absence and a partial observation is never reported as complete. |
| E5 bounded synchronous scope | EQ-01, PF-01 | Measured native request count for a decision-scoped operation is bounded by the operation's dependency closure size, not by namespace population (measured with a damaged unrelated record present). |
| E6 paired-worlds discipline | EQ-01 | Cases E1/E2 use the same request and fixed identities, altering only the fault/proof facts; the two outcomes differ exactly at the designed decision. |

### F — Recovery and continuity (bounded deterministic drills)

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| F1 interrupted reservation and staging | Recovery | A crash after reservation (before staging) leaves a pending reservation; recovery resolves it by stable operation ID (no new identity is acquired), completing or refusing deterministically. |
| F2 interrupted logical publication | CA-02 | A crash after verified staging (before logical commit) either commits on recovery (journal absent ⇒ commit+journal) or refuses with the staged version charged as an accounted orphan; never both, never neither. |
| F3 lost acknowledgments | CA-02, 4 | Journal ACK loss and receiver ACK loss both resolve conservatively (C2/D4) with no duplicate durable effect. |
| F4 interrupted independent durability | Recovery | A partial (truncated) journal record is detected by the digest chain; dependent operations refuse; the truncation is reported as an incident; no effect is authorized from the unverified suffix. |
| F5 ownership change | 4, LC-01 | Transferring to owner-b/epoch 2 fences owner-a: stale-epoch writes and grants refuse; the new owner completes work; prior committed state and effects are unchanged. |
| F6 receiver uncertainty | 4 | As D4, additionally verifying the obligation survives a second recovery pass. |
| F7 recovery between anchors | Recovery ("between periodic anchors") | With no periodic checkpoint beyond the journal chain itself, recovery replays the bounded suffix after the last durable record and re-establishes the frontier; gaps or forks refuse. |
| F8 coordinated rollback | Case F row | As C3, with durable resulting-state assertions (membership, heads, journal, effects, pending obligations). |
| F9 independent authority loss | Case F row | As C4, with durable resulting-state assertions. |
| F10 exact-identity restoration limit | Restore/readiness | As B5, refusing dependent readiness. |

### G — Monitoring and incident handling (synthetic budgets, not SLOs)

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| G1 seeded-corpus verification budget | Monitoring ("full seeded corpus verified within 60 s") | One complete scrub generation over the full seeded corpus (both directions, 100% of expected + physical inventory) completes within 60 s (measured). |
| G2 durable incident + quarantine budget | Monitoring ("within 5 s of classification") | From classification of an injected fault to a durable incident receipt and quarantine of the smallest proved dependency closure: ≤ 5 s (measured). |
| G3 operator notification budget | Monitoring ("within 10 s thereafter") | Operator notification is durably recorded within 10 s after the incident receipt (measured). |
| G4 stalled/truncated scrub detection | Monitoring ("within 60 s of last complete coverage") | Halting the scrubber is detected by the independent watchdog within 60 s of the last complete coverage (measured) and reported as an incident. |
| G5 incident custody and clearance | Monitoring | Incident receipts are independently durable (survive PostgreSQL rollback), attributable (scope, generation, protected coordinates, first detection, classification, deadlines, outstanding obligations), enforce containment (quarantined scope refuses operations), and clear only through authorized operator action after verified repair; timeout, new signature or one healthy read never auto-clears. |
| G6 unestablishable monitoring authority | Monitoring ("If scope … cannot be established, broaden containment and fail closed") | When the expected-set source is unavailable, monitoring broadens containment (deployment-level quarantine) and affected operations refuse rather than report health. |
| G7 no synchronous readability gate | Monitoring ("Do not require synchronous reads of unrelated historical evidence to prove a healthy monitor") | Healthy-path operations perform no unrelated-record reads for monitor health (measured via the request counter; cross-checked with E5). |

### H — Residual v1 fully-unlisted population limitation

| Case | Contract | Frozen expected outcome |
| --- | --- | --- |
| H1 detectable missing v2 expected membership | #46 relationship, 5 ("detect omission of an independently committed v2 member") | An independently committed v2 member whose logical row is lost (PostgreSQL restored older) is detected by journal-vs-ledger reconciliation as missing expected membership: incident, refusal of dependent effects; never a silent absence and never a synthesized row. |
| H2 legitimate plan-backed removal | Expected-set reconciliation ("A plan must bind identity, refs, authority and disposition") | An exact (key, version) plan row makes the corresponding verified physical absence a legitimate, attributable, plan-backed gap: no incident, and completeness-dependent effects remain available for the rest of the population. |
| H3 unknown/unresolved membership | Expected-set reconciliation | Pending/ambiguous intents remain expected inventory (never a miss); unresolved loss without a plan refuses completeness-dependent effects. |
| H4 historical v1 population without independent authority | #46, 5 ("Historical v1 populations lost before independent authority existed") | A v1-shaped namespace population with no journal/expected record is explicitly classified as an unverifiable historical population: no membership is synthesized, no completeness is certified from repeated listing, and the record states that a separate compatibility-activation gate or scoped v1 remediation is required. |

## Mapping to the 16 inherited mandatory qualification gates

The prototype exercises mechanisms, never the gates: **EQ-01** (E1/E2/E4/E6 paired worlds and classification), **EQ-02** (A2–A5), **EQ-03** (E4, reconciliation classes), **RC-01** (C2/C3, F7 locator-free continuity), **RC-02** (F1–F3, F8), **RC-03** (readiness refusal shapes in B5/F10), **CA-01** (A1/A4 reservation semantics, A9), **CA-02** (F2/F3 publication boundary faults), **CA-03** (A2 replay), **CA-04** (A9, D6), **LC-01** (hold/export/shared proof-boundary fixtures only), **RB-01** (C3 forward-repair-only shape), **PF-01** (E5 bounded synchronous scope, measured latencies), **PF-02/PF-03/PF-04** (measured overheads only: journal/readback costs, resource envelope). **No row above claims any gate as qualified.** Stage A/B capacity, whole-turn budgets, concurrency tiers, high-water histories and mixed lifecycle qualification are out of scope.

## Explicitly out of scope (frozen non-goals)

Full C09 qualification; rejected R1 feasibility campaigns; Stage A or Stage B capacity campaigns; large historical corpus generation; repetitive frontier-model review loops; PP05–PP08 work; v1 migration or activation; mixed-format serving; production feature code; changes to v1 runtime behavior, keys, fences, protection intervals or lifecycle; any weakening of the acceptance contract to obtain a passing result.

## Resource envelope (bounded)

Corpus ≤ 32 expected members and ≤ 64 physical versions; journal records ≤ 128; effects ≤ 16; single test-run wall budget ≤ 20 minutes; monitoring budgets per the ADR's synthetic test budgets (60 s / 5 s / 10 s / 60 s). No concurrent-load tiers, no multi-host topology.

---

## Actual dispositions (appended after execution; the frozen expectations above are unchanged)

Executed at the prototype head via the disposable runner (`scripts/pp09-prototype/run.sh`) on the pinned topology. Full verbose log, measurements and cleanup receipts: [evidence/](evidence/). The private evidence root retains per-test journal/receiver/incident/metrics directories and native server logs (maintainer-accessible host custody, sealed SHA-256).

| Group | Result |
| --- | --- |
| A1–A9 logical membership and uniqueness | 9/9 PASS |
| B1–B6 native evidence authority | 6/6 PASS |
| C1–C5 independent effect continuity | 5/5 PASS |
| D1–D6 fenced publication and effect receiver | 6/6 PASS |
| E1–E6 decision-scoped integrity | 7/7 PASS (E1, E2, E2b, E3, E4, E5, E6) |
| F1–F10 recovery and continuity | 10/10 PASS (F1+F2+F3 combined, F5, F6 via D4/D6, F7, F8, F9, F10) |
| G1–G7 monitoring and incident handling | 7/7 PASS |
| H1–H4 residual v1 population limitation | 4/4 PASS |
| **Total** | **48/48 PASS** (wall ~3.5 min; runner exit 0; teardown receipts `process_alive=0 listener7481=0 listener7491=0 scratch_absent=yes`, PostgreSQL container and network removed) |

Every negative-control row refused at its intended decision point (classified refusals named in each test); no case passed via a generic error, endpoint misreach, unexpected skip or success-only sample; no acceptance criterion was weakened. Measured budgets: scrub 44 ms (≤60 s), incident+quarantine 28–38 ms (≤5 s), notification 1.4 ms (≤10 s), stalled-scrub detection 59.9 s (≤60 s).

Findings during execution (all corrected in-tree before the passing run; each correction is a separately reviewable commit on this branch): a runner credential-order defect (provisioning used the records credential), a native readiness race (the mini's filer becomes ready ~3 s after the S3 listener), a missing schema column, per-test namespace isolation, a staged-admission CAS binding defect, a start-barrier deadlock, monitor cleanup blocking on never-started goroutines, and a 30 s context budget too small for the restart-heavy rollback drill. None weakened an acceptance criterion.

**Deviation — failed-evidence retention:** intermediate runs 1–6 were removed during iteration (the runner requires a fresh output directory and the same names were reused); the preserved non-green evidence is prototype-run-7 (43/47 pass, its full log, per-test durable state and cleanup receipts) together with the branch's correction commits, and the final green prototype-run-8 (48/48). The private evidence root's SHA256SUMS-root.txt manifest covers exactly the retained files (verified, 0 failures).

---

## Round-2 correction record (maintainer NO-GO; the frozen expectations above are preserved unchanged)

Round-2 executes the maintainer correction charter against the reviewed head `61292ce`. The frozen
case tables above are PRESERVED verbatim; this section records, with justification, every change to
an acceptance expectation or fixture required to correct them, plus the supplementary round-2
cases. The controlling documents are the merged #45 decision-scoped ADR, decision-scoped acceptance
matrix and integrity adjudication, which take precedence over the prototype's incorrect assertions.
Every round-2 case was first proven RED at the unchanged reviewed head where the finding is a
behavioral defect (six executable RED reproductions, preserved in the round-2 evidence root); the
corrected head must be GREEN for every case. The supplementary regression criteria were frozen
BEFORE any correction (round-2 evidence root, REGRESSION-CRITERIA.md).

### Corrections to published acceptance expectations (originals preserved above)

| Case | Original assertion (defect) | Corrected expectation | Justification (charter / ADR) |
| --- | --- | --- | --- |
| F8 | After coordinated rollback, repair from the journal is followed by new work proceeding "under the reconciled frontier" — asserted even when the native restore point predates the independently committed member (TestPP09F8CoordinatedRollback asserted a 4th effect). | Two paired worlds with the same protocol and journal proof: F8a — the exact native identity does NOT survive the restore: the repair outcome is `reconstructed-evidence-unrestorable`, a durable incident records the unresolved physical obligation, new same-turn work REFUSES at the effect boundary, the delivered effect is not re-dispatched; F8b — the exact native identity survives (ledger-only restore): the repair outcome is `repaired` (verified identity and authority), new work proceeds under the reconciled frontier. | Charter §2: logical reconstruction is not complete recovery or readiness; equal bytes under a new version ID are not restoration; the ADR's restore/readiness contract ("If the target cannot preserve exact identity and qualified custody, no dependent readiness or effect"). |
| F10 | "As B5, refusing dependent readiness" — the case's own test asserted only the protected-deletion refusal; it qualified the case by reference to B5. | Exercised in-test: genuine native loss, equal-byte re-upload refusal, unplanned-loss classification, and dependent readiness/effects refusing at the intended decision boundary with the member named; the unrelated scope stays unaffected. | Charter §8: all assertions that qualify a case by reference to another test. |
| E1/E2/E6 | E1 and E2 used different operations, different turns and different damaged records; the "paired worlds" claim was not established by the fixtures. | One fixed operation (hold on t1/turn-001) and one fixed damaged record B; the worlds differ ONLY in the exclusion proof (B outside the closure vs B joined to the closure by a shared exact reference); E6 additionally proves the fault — not the reference — caused the refusal (fault removed with the reference retained restores the effect). | Charter §5 / acceptance matrix EQ-01 "in each pair use the same otherwise eligible request and fixed identities; alter only the fault or proof facts listed". |
| E3 | Only the unknown-reference condition was exercised in-test; missing expected membership was a comment referencing F8/H1, the incomplete-head condition was asserted only via a healthy path, and stale authority only via a fabricated receiver grant. | All four named conditions reach and exercise their intended decision boundary in-test: unknown reference (named refusal), missing expected membership (journal-proven member lost from the ledger, refusal naming the member, repair restores the boundary), incomplete head (independently recorded terminal transition not established in current ledger state — refusal; restoring it clears the boundary), stale authority (receiver fence refusal + governing-state continuity refusal naming the mismatch; restoring the epoch clears it). | Charter §5/§8: every named negative condition must reach and exercise its intended decision boundary; healthy-path assertions do not qualify missing refusal proofs. |
| C1 | Commit-record binding only. | The write-ahead INTENT record is also asserted: operation/request identity binding, both reserved identity axes, exact intended key, expected head, epoch, payload digest, bytes, bounded possible physical writes, and journal order (intent sequence precedes the commit's). | Charter §3 (independently durable intent before native staging, established by the ADR §1 "Reserve before staging"). |
| C4 | Authority loss refuses new admissions. | Additionally: a receiver REOPENED over the same durable effect log while the authority is unavailable refuses dispatch at the protected boundary (no verifiable authorized commitment). | Charter §4 (conservative restart and recovery behavior; C4 is named for loss of independent authority across reopen/restart). |

### Supplementary round-2 cases (new mechanisms; frozen by the round-2 regression criteria)

| Case | Contract | Round-2 test(s) |
| --- | --- | --- |
| R2-1 recovery readiness | Repair distinguishes verified-identity recovery from unrestorable reconstruction; dependent effects refuse while evidence cannot be restored. | TestPP09R2RecoveryReadinessAfterUnrestorableRepair (RED at reviewed head), TestPP09F8CoordinatedRollback (both subtests) |
| R2-2 intent barrier | Zero native staging while the intent barrier is unavailable or unverified. | TestPP09R2ZeroNativeStagingWithoutIntentBarrier (RED), TestPP09R2IntentBarrierUnverifiedRefusesStaging |
| R2-3 intent reconciliation | Interruption between intent and native write; idempotent barrier by stable operation identity; pending obligations survive ordinary-domain rollback. | TestPP09R2IntentBarrierIdempotentByStableIdentity, TestPP09R2PendingObligationsSurviveOrdinaryRollback |
| R2-4 receiver authorization | The exact operation-bound authorized commitment is verified (chain + authority signature + binding); mismatched or absent proofs refuse; no effect from unverified journal state. | TestPP09R2ReceiverVerifiesAuthorizedCommitment (RED), TestPP09R2ReceiverRestartAndCommitmentVerification |
| R2-5 receiver durable recording | Effect-log append failures return an error with no acknowledgment; uncertain effect-log observations refuse redispatch. | TestPP09R2ReceiverRestartAndCommitmentVerification |
| R2-6 integrity continuity | Decision-scoped integrity consults the independent expected-membership and governing-state authority; unknown expected membership, stale authority and unverified continuity prevent dependent outcomes. | TestPP09R2IntegrityConsultsIndependentExpectedMembership (RED), TestPP09E3RelevantGapsPreventEffects |
| R2-7 monitoring completeness | Incomplete coverage never marks a generation complete nor advances the complete-coverage watermark; quarantine survives monitor restart; dependent effects observe containment. | TestPP09R2ScrubWatermarkRequiresCompleteCoverage (RED), TestPP09R2MonitorRestartPreservesQuarantine (RED), TestPP09R2ContainmentObservedByServiceEffects |
| R2-8 administrative separation | Isolated authority credential in separately controlled storage; non-authority writes detected; restoration-domain separation. | TestPP09R2TrustDomainAdministrativeSeparation |

### Corrected acceptance-matrix mapping (qualification-by-reference audit)

- F6 ("receiver uncertainty, as D4, additionally verifying the obligation survives a second recovery pass") is demonstrated by the pair TestPP09D4UncertainAcceptance + TestPP09D6ObligationsPreserved — both execute their own assertions (D4: uncertain acceptance resolution via the durable log; D6: the obligation survives two recovery passes with capacity preserved). The pair is the case's executable evidence; the mapping is now stated explicitly rather than implied.
- No other case qualifies by reference alone: F10 and E3's referenced assertions are now exercised in-test (above).

### Round-2 actual dispositions (appended after the round-2 final execution)

Executed at the round-2 corrected head (additive on the reviewed `61292ce`) via the disposable
runner (`scripts/pp09-prototype/run.sh`) on the pinned topology, from the clean committed tree.
Full verbose log, per-test journal/receiver/incident/metrics directories, native server logs and
cleanup receipts: round-2 private evidence root, `final-matrix/final-matrix-run-1/`. Every
round-2 runner attempt (including failures) is preserved append-only in that root.

| Group | Result |
| --- | --- |
| A1–A9 logical membership and uniqueness | 9/9 PASS |
| B1–B6 native evidence authority | 6/6 PASS |
| C1–C5 independent effect continuity (+ round-2 C4 reopen assertions) | 5/5 PASS |
| D1–D6 fenced publication and effect receiver (D1 corrected: stale-epoch debris blocks its own scope's effects; the new owner works an independent scope) | 6/6 PASS |
| E1–E6 decision-scoped integrity (paired worlds; E3's four conditions in-test) | 6/6 PASS |
| F1–F10 recovery and continuity (F8 = paired worlds F8a/F8b; F10 exercised in-test) | 10/10 PASS |
| G1–G7 monitoring and incident handling | 7/7 PASS |
| H1–H4 residual v1 population limitation | 4/4 PASS |
| R2-1..R2-8 round-2 supplementary cases (12 test functions) | 12/12 PASS |
| **Total** | **61/61 PASS** (61 top-level test functions incl. 2 F8 subtests; runner exit 0; wall ~5.5 min; teardown receipts `process_alive=0 listener7481=0 listener7491=0 scratch_absent=yes`; PostgreSQL container and network removed) |

RED evidence at the unchanged reviewed head `61292ce`: the six behavioral corrections each failed
at their intended assertion (see the round-2 evidence root, `red/red-run-1/prototype.log`):
recovery readiness after unrestorable repair, zero-native-staging intent barrier, receiver
commitment verification, integrity consulting independent expected membership, scrub watermark
under incomplete coverage, and monitor-restart quarantine preservation.

---

## Round-3 correction record (maintainer NO-GO; the frozen expectations above are preserved unchanged)

Round-3 executes the maintainer authority-reconciliation correction charter against the reviewed
head `9b5299e` (round-2's corrected head). The frozen case tables and the round-2 record above are
PRESERVED verbatim; this section records, with justification, every change to an acceptance
expectation or fixture required to correct them, plus the supplementary round-3 cases. The
controlling documents remain the merged #45 decision-scoped ADR, decision-scoped acceptance
matrix and integrity adjudication, which take precedence over the prototype's assertions. The
supplementary round-3 regression criteria were frozen BEFORE any correction (round-3 evidence
root, `REGRESSION-CRITERIA.md`, with one documented pre-matrix amendment to C1.2 below).

### Corrections to published acceptance expectations (originals preserved above)

| Case | Original assertion (defect) | Corrected expectation | Justification (charter / ADR) |
| --- | --- | --- | --- |
| C1 | Journal record expectations: intent seq 2i+1, commit seq 2i+2, frontier 4. | After the round-3 genesis record (seq 1), each admission contributes an intent record (seq 3i+2), an independently durable PHYSICAL-ATTEMPT record (seq 3i+3) and its commit record (seq 3i+4); frontier 7 for two admissions. C1 additionally asserts: every commit record binds the deployment identity; the genesis record binds the authority identity to the deployment; the deployment's ledger continuity binding (authority public key + acknowledged frontier 7) matches the journal; and each admission records exactly one physical write attempt. | Charter §3 (the authority identity and frontier are bound to the deployment; genesis initialization) and §4 (durable enforcement of the bounded physical-attempt envelope — the attempt count lives in the authority domain). |
| F7 | Frontier 8 after four admissions ("each admission contributes its write-ahead intent record plus its commit record"). | Frontier 13 (genesis + intent + attempt + commit per admission; the frontier record is the final commit). | Same mechanism as C1. |
| C4/R2-8 environment | The authority-loss and reopen drills recreate authority state with a fresh journal under the same key and continue operating. | The same reopen now REFUSES: an existing deployment never auto-bootstraps from recreated or foreign authority state (missing-state / identity-mismatch classifications). The RED driver's journal construction gained the deployment identity argument (round-3); the reopen-after-loss seam and the assertion are unchanged. | Charter §3: "Do not automatically bootstrap an existing deployment when required authority state is missing." |
| E2/E6 relevance fixture | A turn-refs INSERT from the operated turn to the damaged record's version makes the record a relevant dependency. | Unchanged fixture; the round-3 committed-reference agreement checks the journal-proven subset (a journal-proven committed reference missing from the ledger refuses), and ledger rows beyond the proven set are closure members verified natively — the added reference remains the relevance mechanism, and removing the fault with the reference retained still restores the effect. | ADR authorities table: the PostgreSQL ledger is the authoritative owner of reference relationships; charter C1.6 (independently proved unrelated operations are not blocked). Documented as the pre-matrix amendment to criteria C1.2 in the round-3 evidence root. |

### Supplementary round-3 cases (new mechanisms; frozen by the round-3 regression criteria)

| Case | Contract | Round-3 test(s) |
| --- | --- | --- |
| R3-1 exact committed-state reconciliation | §2 CRITICAL: journal-proven commits agree EXACTLY with the ledger on deployment, operation identity, both admission identity axes, exact native evidence identities, payload digest, bytes, committed sequence and journal-proven references; dispatch obligations bind the exact proven commit; each disagreement axis refuses at the admission gate, the effect boundary, the export boundary and the disposition boundary. | TestPP09R3CommittedStateEquivalence (RED at 9b5299e; four axis subtests), TestPP09R3DisagreementControlsAcrossPaths |
| R3-2 native evidence signed-content verification | §2 CRITICAL: present-classification establishes the expected signed marker (signature, coordinates, operation binding, sequence/predecessor, payload digest) — access and retention mode alone are not presence. | TestPP09R3NativeEvidenceBindingNotVerified (RED at 9b5299e) |
| R3-3 deployment/authority binding + explicit initialization | §3 CRITICAL: explicit genesis initialization binds the authority identity and frontier to the deployment; unbound deployments refuse ordinary operation; initialization is once-only. | TestPP09R3ContinuityStateClassification (unbound-refuses, explicit-initialization-proceeds), C1 binding assertions |
| R3-4 stale/incomplete prefix | §3 CRITICAL: an authenticated verified chain whose frontier is below the acknowledged frontier refuses admissions, effects and recovery-time dispatch; never silently re-bootstrapped. | TestPP09R3StaleJournalPrefixAccepted (RED at 9b5299e), TestPP09R3ContinuityStateClassification/stale-prefix, TestPP09R3RecoveryRefusesEffectsFromStaleAuthority |
| R3-5 missing authority state | §3 CRITICAL: absent or empty authority state for a bound deployment refuses; recreating files does not resurrect continuity. | TestPP09R3MissingAuthorityStateBootstraps (RED at 9b5299e), TestPP09R3ContinuityStateClassification/missing-state |
| R3-6 continuity state taxonomy | §3: current (incl. ahead-of-binding), unbound, stale-prefix, missing-state, unavailable, unverified, authority identity mismatch — each classified and each non-current state refusing. | TestPP09R3ContinuityStateClassification (8 subtests) |
| R3-7 restart/reopen | §3: ordinary reopening of a current authority proceeds; recovery refuses to authorize effects from a regressed authority. | TestPP09R3RestartReopenCurrentAuthority, TestPP09R3RecoveryRefusesEffectsFromStaleAuthority |
| R3-8 receiver current-frontier bound | §3+§5 CRITICAL: the receiver refuses a grant whose commitment verifies in a stale prefix when the current verified frontier regressed below a previously authorized effect (durable effect-log bound). | TestPP09R3ReceiverHistoricalCommitmentAfterRegression (RED at 9b5299e) |
| R3-9 pending-intent authority | §4 CRITICAL: unaccounted intents refuse new admissions pre-reconciliation; post-reconciliation positive control; exact intent-binding agreement; conservative capacity across rollback and recovery. | TestPP09R3PendingIntentNotAuthoritativePreRecovery (RED at 9b5299e), TestPP09R3IntentBindingDisagreementAccepted (RED at 9b5299e), TestPP09R3PendingIntentPostReconciliationControl |
| R3-10 bounded physical-attempt envelope | §4: each physical native write attempt is independently durably recorded BEFORE the write; staging refuses at the intent's bound; the count survives ledger loss; genuinely ambiguous (dropped-request) creates are bounded. | TestPP09R3PhysicalAttemptEnvelope, C1 attempt assertions |
| R3-11 unified effect authorization | §5 CRITICAL: proof-evaluation errors never permit a complete export; outstanding obligations are explicit gap states; disposition runs the common proof contract; dispatch requires the current frontier. | TestPP09R3ExportCompleteOnProofEvaluationError (RED at 9b5299e), TestPP09R3DisposalWithoutContinuityAuthority (RED at 9b5299e), TestPP09R3ExportOutstandingObligationsGapState |
| R3-12 administrative separation | §6 HIGH: the continuity authority is administered by a dedicated synthetic OS identity; enforced file-access boundary; narrow service API with no restore/file operations; end-to-end protocol through the separated authority; reopen through the authority. | TestPP09R3SeparatedAuthorityEndToEnd (3 subtests) |
| R3-13 unrelated operations not blocked | §5: accounted pending obligations and closure-scoped native damage do not block independently proved unrelated operations. | TestPP09R3UnrelatedOperationsNotBlocked |

### Round-3 actual dispositions (appended after the round-3 final execution)

Executed at the round-3 corrected head (additive on the reviewed `9b5299e`) via the disposable
runner (`scripts/pp09-prototype/run.sh`, now two-phase with the separated authority container) on
the pinned topology, from the clean committed tree. Full verbose log, per-test durable state,
native server logs, separated-authority daemon log and cleanup receipts: round-3 private evidence
root, `final-matrix/final-matrix-run-1/`. Every round-3 runner attempt (including failures) is
preserved append-only under never-reused output directories in that root.

| Group | Result |
| --- | --- |
| A1–A9, B1–B6, C1–C5, D1–D6, E1–E6, F1–F10, G1–G7, H1–H4 (round-1 frozen matrix with the round-2 corrections) | 48 case rows PASS (61 round-1+round-2 test functions) |
| R2-1..R2-8 round-2 supplementary cases | 12/12 PASS |
| R3-1..R3-13 round-3 supplementary cases (10 regression functions incl. 4 axis subtests + RED drivers; 9 mechanism functions incl. 12 subtests) | 19/19 PASS |
| **Total** | **80/80 top-level test functions PASS** (97 executed test entries incl. subtests; runner exit 0; teardown receipts `process_alive=0 listener7481=0 listener7491=0 scratch_absent=yes`, `pg_container=0 network=0 authd_container=0 authroot_absent=yes`; PostgreSQL, network and separated-authority containers removed) |

RED evidence at the unchanged reviewed head `9b5299e` (the round-3 evidence root,
`red/red-run-1/prototype.log`): all thirteen behavioral reproductions failed at their intended
assertions — committed-state equivalence (four axes: subject identity, request identity, missing
proven reference, obligation binding), native evidence binding, stale journal prefix, missing
authority state auto-bootstrap, pending-intent authority pre-recovery, intent-binding
disagreement, export certified complete on a proof-evaluation error, disposal without the
continuity authority, receiver execution from a regressed frontier, and terminal-record repair.
The remaining charter findings (administrative separation §6, the frontier state taxonomy §3, the
attempt envelope §4) were missing architectural proof rather than demonstrated behavioral
failures and are classified as such in the round-3 report.
