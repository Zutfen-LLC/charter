# PP10 protected-read continuity boundary — design record

**Status: DESIGN DRAFT for maintainer design review.** Not approved, not
implemented, not qualified. This records the direction requested in the
"Maintainer direction — bounded protected-read continuity design" section of
[#32](https://github.com/Zutfen-LLC/charter/issues/32). It does not change the
[#71](https://github.com/Zutfen-LLC/charter/issues/71) /
[PR #72](https://github.com/Zutfen-LLC/charter/pull/72) **NO-GO**, does not
qualify or relabel any inherited PP09 gate, and does not authorize runtime code,
a migration, a prototype journal, a deployment dependency or a production
change. #32 and [#33](https://github.com/Zutfen-LLC/charter/issues/33) stay
open; the restore-related P10 read subset stays blocked until separately
implemented and qualified.

**Revision 2 — historical design review summary.** The round-2 head then
recorded proposed resolutions to the four findings
from the maintainer review of the round-1 record (`2bfac63`): the Phase 1
rollback window (intent fence: §5.5, §7.1 Phase 0, §6.1, §7.1.1); serving
lineage and fencing (§7.7); recovery as a crash-safe transition with a
computed post-recovery governing digest (§9.1–§9.2); and the protocol, state
table and proposed qualification matrix extended together (§7.1, §7.4, §10,
§13 rows Q-18–Q-23). Round-1 text is preserved except the passages named in
the PR record; everything else is additive. Nothing here is implemented,
simulated or qualified; the #71 NO-GO, the inherited PP09 gates and the open
state of #32/#33 are unchanged.

**Revision 3 — historical second design review summary.** The round-3 head
recorded proposed resolutions to the three findings from the maintainer
re-review of the round-2 record (`a9e57aa0`):
simultaneous protected serving by independent PostgreSQL copies is **removed
from this slice** and replaced by a single active serving lineage granted by
the AC, bound to a lineage key a database restore cannot copy, handed over
only through fence-and-drain (§7.7, C7; Q-20 amended, Q-24 added); a durable
recovery fence outside PostgreSQL now precedes any intent resolution or row
change and stays closed until the attestation is acknowledged and the
recovery audit commits, with resumable partial replay (§9.3, C8, Q-25); and
auto-replay is restricted to transitions proven to narrow authority by exact
before/after state — `epoch_advance` is split into disable / re-enable /
remap, re-enable never auto-completes, and ambiguous states refuse automatic
completion (§7.1.1, Q-26). The Phase 0 intent fence (§5.5, §7.1) is unchanged.
Round-2 text is preserved except the passages named in the PR record;
everything else is additive. Nothing here is implemented, simulated or
qualified; the #71 NO-GO, the inherited PP09 gates and the open state of
#32/#33 are unchanged.

**Revision 4 — bounded design correction (this head).** The round-4 correction
updates the drain, recovery-lifecycle and replay-resume rules throughout the
protocol, predicates, tables, decisions and proposed matrix (§9.4). In particular, an operator's inability to contact an
old lineage and expiration of the 5 s gate context are not proof that an
already-admitted PostgreSQL transaction terminated; a recovery is serialized
by an AC admission record and remains closed through a separately durable
completion record; and replay progress is accepted only when paired with a
per-step AC prepare and an atomic PostgreSQL receipt/cursor commit. The
round-2 and round-3 paragraphs above are historical summaries, not claims that
their superseded mechanisms remain normative on this head. This remains a
design-only, unimplemented, unqualified proposal. #71 remains NO-GO, all 16
inherited PP09 gates remain unchanged, and #32/#33 remain open.

**Baseline.** `origin/main` = `a2e05bae5ff46771b56a6565b3a1737d18472b0c`
(the #72 evidence merge, main-push CI
[47220167267](https://github.com/Zutfen-LLC/charter/actions/runs/47220167267)
success; unchanged since verification). The four read paths' product source is
unchanged since `b42780d7ebddb36334e85029baee6fb49385d994` (the #70 merge).
Existing evidence: the #71 [report](pp10-stale-restore/report.md),
[matrix](pp10-stale-restore/matrix.md) and
[protocol](pp10-stale-restore/protocol.md). Controlling contracts:
[ADR 0002](adr/0002-protected-matter-access.md) P10 with the restore-related
parts of P02 and P09; the [#45 decision-scoped ADR](pp09-revision/decision-scoped-adr.md);
the [#50 architecture reassessment](pp09-prototype/architecture-reassessment.md).
Source links are pinned to the baseline above.

**Reading order.** §1–§2 problem and scope; §3–§6 trust boundary, checkpoint
identity and rollback envelope (§5.5 intent fence; §6.1 rollback-window
walkthrough); §7–§8 protocol and the #50 findings (§7.1.1 ordering points,
cancellation and narrowing classification; §7.7 single active serving lineage
and handoff); §9 verified recovery (§9.1 ordered steps; §9.2 post-recovery
binding; §9.3 fence and resume; §9.4 admission, verified drain, completion and replay
contract); §10 state and failure table; §11–§12 residual risk and PP09 deferrals; §13
proposed qualification matrix; §14 bounded follow-up; §15 open decisions;
§16 compatibility.

## 1. Problem

The four synthetic protected read paths — membership document
(`Workspace`), inspection events (`Inspect`), lifecycle page and audit page
(`Read`, projections `lifecycle` and `audit`) — all run inside one shared
tenant-fence transaction
([`synthetic_selection.go` L57–95](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/internal/records/synthetic_selection.go#L57-L95))
and all decide from rows in the PostgreSQL database: the grant-bearing rows
(`synthetic_inspection_requests`, `synthetic_membership_grants`,
`synthetic_read_grants`), the policies, `users.protected_membership_epoch`,
`projects.protected_membership_epoch` and the decision tables. Revocation is a
`revoked_at` update plus an audit row in that same fence
([inspection L220–253](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/internal/records/synthetic_grant.go#L220-L253),
[membership L315–350](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/internal/records/synthetic_membership.go#L315-L350),
[reads L252–287](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/internal/records/synthetic_read_authority.go#L252-L287)).

#71 showed what follows: a restored copy of a pre-revocation logical snapshot
releases all four projections and commits a new allow for each, because the
revocation existed only in the source database and nothing on the release path
consults authority outside the restored database. ADR 0002 P10 requires that a
restore behind revocation cannot permit a protected read. The release paths
therefore need a proof that the database they are reading **is the current
acknowledged authority history**, where "current" cannot be established from
anything inside the database's own rollback domain.

## 2. Scope of this design slice

**In scope.** The four read paths above; the authority transitions that feed
them (grant approval, grant revocation, user disable/re-enable and project
remap epoch advances); a fail-closed continuity gate evaluated on every
protected release and on every authority-transition API; an independent
authority checkpoint; an operator-attested recovery; a proposed synthetic
qualification matrix mapped to #71's paths; enforcement of one active serving
lineage per `(deployment, tenant)` with fence-and-drain handoff (§7.7); and a
durable recovery fence outside PostgreSQL with resumable partial replay
(§9.3).

**Out of scope.** Simultaneous protected serving by independent PostgreSQL
copies — **removed from this slice** (§7.7): it is neither a permitted nor a
qualified state here, and the external release-ordering primitive such
serving would require across two live copies is neither claimed nor deferred.
Authorization at any effect boundary (writes, export,
disposal, hold weakening, native effects) — that is the PP09 effect boundary.
Policy editing (immutable in the synthetic profiles). Ordinary, evidence,
identity and historical verifier profiles, which never mount the gate.
Production checkpoint topology, anchors/compaction, key rotation, semantic
governance validation by the independent component, and common-mode compromise.
All of these are listed in §12.

## 3. Trust assumptions

| # | Assumption |
| --- | --- |
| T1 | **Tolerated rollback domain.** The PostgreSQL database, by any method: logical `pg_dump`/`pg_restore` as in #71, point-in-time recovery, physical base backup or volume/filesystem rollback, promotion of an older standby. Everything in it — grants, policies, epochs, `revoked_at`, audit tables, the `instance` row, any "restored" marker written into it — is untrusted as evidence of currency. |
| T2 | **Independent authority checkpoint (AC).** A separately administered component and store outside T1: its own OS identity and credential, its own storage location, its own backup custody. The PostgreSQL serving login cannot write it; the AC credential cannot read PostgreSQL; its genesis digest and verifying key are pinned in the serving deployment's configuration, which lives outside both stores and is not restored by the database procedure. |
| T3 | **One AC per deployment.** Exactly one AC identity (genesis digest, verifying key, `deployment_id`) is configured. Records from any other genesis, or not carrying the configured `deployment_id`, refuse. |
| T4 | **Preservation witnesses are not authority witnesses.** Storage `Head`/`LegalHold` and the fixture readback establish coverage for a call, exactly as today. They may roll back together with PostgreSQL without granting anything, because the gate never consults them for currency and they never widen authority. |
| T5 | **Not assumed.** Cross-store atomicity, exactly-once delivery, wall-clock agreement between stores, a trusted database administrator, trusted same-host root. Joint rollback or compromise of PostgreSQL + AC + configuration is **outside this envelope** (§11). |
| T6 | **Custody.** As in #71: raw events, dumps, traces and per-table captures stay in owner-only private custody; only closed labels and content-free digests are published. |
| T7 | **The intent fence is checkpoint custody.** Pending-fence (`intent`) records live on the AC chain (§5.5), inside the T2 store. They survive every tolerated PostgreSQL rollback, and they are lost — undetectably — exactly when the AC store itself is lost or jointly rolled back: the same envelope limit as the chain (§6, §11), never a PostgreSQL event. |
| T8 | **Serving processes and in-serving writes.** The gate is evaluated by the serving process, which is trusted; a compromised instance holding the AC peer credential can append chain-legal records or simply skip the gate. PostgreSQL row writes made outside the fenced transition paths (direct SQL, administrative edits) are detected per release: marker equality (C1–C4) proves chain agreement, and the rows-to-markers binding is verified on every protected release (C5, per D-5 as recorded in §17), at startup and at recovery (R3). This is T1's "untrusted as evidence of currency" made explicit; any cheaper-than-full-recompute verification (marker-only, cached digest, bounded delta) would be a separately reviewed optimization and is not part of this slice. |
| T9 | **One active serving lineage.** Protected serving for a tenant is performed by at most one serving lineage — the lineage named by the latest lineage-granting authority record on the AC, unless subsequently fenced (§7.7). The lineage identity is a key held in serving-process custody outside both stores; a database restore cannot copy it, and the AC authenticates every gated read to the granted lineage (C7). Simultaneous protected serving by independent PostgreSQL copies is outside this slice's envelope: not a permitted state, not a qualified state, and not a failure mode this design orders (§7.7). |
| T10 | **The recovery and lineage fences are checkpoint custody.** Like the intent fence (T7): `recovery_admission`, `recovery_fence`, `recovery_complete`, `lineage_fence`, `lineage_grant`, `lineage_handoff_complete`, `replay_prepare` and `replay_progress` records live on the AC chain (§5.5), survive every tolerated PostgreSQL rollback, and are lost — undetectably — exactly when the AC store itself is lost or jointly rolled back: the same envelope limit as the chain (§6, §11), never a PostgreSQL event. |

## 4. Recommended trust boundary

```
  serving instance — config outside both stores: deployment_id, AC genesis digest, AC verifying key

  M / I / L / A ─► shared tenant-fence tx ─► GATE ─► path checks ─► audit allow ─► COMMIT ─► bytes
                          │                        │
            SQL under the fence                    │ socket: Head / Record / Append
                          ▼                        ▼
        PostgreSQL (rollback domain T1)     Authority checkpoint (T2)
        authority_position                  append-only hash chain per (deployment, tenant);
        checkpoint_acked_position            strict position; fsync + read-back before ack;
        checkpoint_acked_digest              genesis pinned in config; never restored with T1
        pending transition rows
        grants / epochs / revoked_at / decision tables
              ▲
              └── may roll back together with the fixture storage / readback (preservation witness, T4)
                   and with process-local cursors (not a witness); neither can widen authority

  The gate reads both stores inside the fence; a release needs their exact agreement (§5.3).
```

**Boundary statement.** The protected release boundary stays where it is: the
tenant-fence transaction that every one of the four paths already enters. The
new trust boundary is drawn **between the rows in PostgreSQL and the head of the
AC**. A protected release requires the two to agree *exactly* on the
acknowledged authority history, with no accepted-but-unresolved transition
outstanding (the intent fence, §5.5). Nothing else — a counter, a timestamp, a
restored row, a valid signature, a cursor, a readback — is consulted for
currency.

## 5. Checkpoint identity: what makes authority history exact

### 5.1 Record

Two record classes per `(deployment, tenant)`: **authority records** — one
per acknowledged authority transition, carrying a position — and **fence
records** (`intent`, `cancel`, `lineage_fence`, `lineage_handoff_complete`, `recovery_admission`,
`recovery_fence`, `recovery_complete`, `replay_prepare`, `replay_progress`), which reserve, resolve and witness transitions without
occupying a position (§5.5). Every record occupies one chain sequence slot;
authority records additionally carry the position:

| Field | Meaning | Why it is bound |
| --- | --- | --- |
| `deployment_id` | Created once at AC genesis; copied into `instance` for diagnostics; **pinned in the serving configuration** | A record from another deployment refuses even if a key were shared |
| `tenant_id` | Governed tenant | Scope of the chain and of the position |
| `position` | (Authority records only.) Strictly authority-head `+ 1` per `(deployment, tenant)`; the AC refuses any other value. Fence records carry no position (§5.5) | Monotonic position with no gap; the AC is the only component that can assign it |
| `prev_digest` | Digest of the previous record in the tenant chain — the previous slot, which may be an authority record or a fence record (§5.5); the tenant chain starts from the pinned genesis digest | Lineage: exact ancestry, no fork |
| `transition` | `{kind ∈ approve, revoke, epoch_advance (sub-kind disable / re-enable / remap, carrying the exact old and new epoch and binding values), recovery_attestation, lineage_grant; grant_table; grant_id or actor_id/project_id; actor; (project, matter)}`, plus `applied` — the kind's exact replayable values (the `revoked_at` value written, the old and new epoch values) — and, for a record resolving an intent, its `intent_id` (§5.5); `lineage_grant` additionally carries the new lineage identity digest, the fenced lineage and the drain evidence (§7.7); attestation-shaped records carry the fence ids they resolve (§9.3) | The governed scope and what changed, exactly replayable on recovery (R5) and on fence re-drive (§7.1.1), and the exact before/after states the narrowing classification of §7.1.1 requires |
| `governing_digest` | Digest of a canonical serialization of the tenant's authority-governing rows **after** the transition: every protected grant `id`/`revoked_at` and R6 recovery `stale` marker/disposition in the three grant-bearing tables; `users.protected_membership_epoch`; `projects.protected_membership_epoch` and `matter_id`. The same canonical definition applies to every authority record kind, including ordinary transitions, recovery attestations, lineage grants and historical recovery replay. | Proves the database rows were bound to this position (#50 finding C); a recovery does not create a second digest schema |
| `completion_root` | For every positioned authority record, the cumulative root of all `recovery_complete` records already ancestral to its predecessor; ordinary transitions carry it unchanged. The recovery attestation carries the prior root; its following `recovery_complete` extends that root and binds the attestation position/digest. | Links ordinary heads to the exact prior completion history without circularly asserting a recovery complete before S6 |
| `db_binding` | PostgreSQL transaction identity at Phase 1 commit (WAL LSN and transaction id) | Diagnostics and reconciliation only; **not** a currency proof (it is inside T1) |
| `digest` | `H(deployment_id, tenant_id, position, prev_digest, transition, governing_digest, completion_root, db_binding)` | The exact identity of the acknowledged history at this position |
| `signature` | AC key over `digest` | Origin authentication if the store is copied; never sufficient alone |

### 5.2 What each artifact proves, and does not

| Artifact | Proves | Does not prove |
| --- | --- | --- |
| A newer counter/position | Something advanced | That it is the same history (a fork or foreign chain can also be "newer") |
| A timestamp | When something claims to have happened | Currency after a rollback; restorable; clock-dependent |
| A restored row (`revoked_at`, epoch, grant, marker) | What the snapshot contained | Anything after the snapshot; it is inside T1 |
| A valid signature | Who persisted a record | That the record is true, legal, or current (#50 findings A and D) |
| An unresolved `intent` record (§5.5) | A transition was **accepted** and is outstanding — accepted before any PostgreSQL commit, on a store that survives every T1 rollback | That the transition was applied to any live image, or that it will complete |
| A `cancel` record (§5.5) | The named intent was resolved without application, by whom, and why (governance refusal, moot target, operator non-carry-forward) | That the transition "never happened": acceptance is permanent chain history; only its application is ruled out |
| The active `lineage_grant` naming lineage key digest `K` (§7.7) | The lineage holding `K` is the one active serving lineage, and every gated read proves possession (C7) | That no other process also holds `K` — key custody is an operator boundary (§11, D-14); that the image's rows agree (C5, R3) |
| An unresolved `recovery_fence` (§9.3) | A recovery was authorized and started; its verified image claim, baseline governing digest and gap enumeration are bound outside T1 | That recovery will complete or rows remain unchanged; only exact prepares, atomic PG receipts and progress govern resume (§9.4) |
| Record digest at the acknowledged position, chained to the pinned genesis | **Exact history identity**: same position with a different digest is a fork and refuses (#50 finding B) | That the database rows match, unless `governing_digest` is also checked |
| Three-way position agreement (§5.3 C1–C2) | No unacknowledged suffix and no committed-but-uncheckpointed transition | Anything about ancestry without the chain check |

### 5.3 What makes the checkpoint current

Currency is a property of the **pair** (PostgreSQL, AC) for a tenant, never of
either alone. The gate holds the pair current for tenant `T` if and only if:

| # | Condition | Refuses when |
| --- | --- | --- |
| C1 | PostgreSQL `authority_position(T)` == PostgreSQL `checkpoint_acked_position(T)` | A transition committed in PostgreSQL but not yet checkpointed/acknowledged (including a crash between phases) |
| C2 | AC authority head position `(T)` (§5.5) == PostgreSQL `checkpoint_acked_position(T)` | PostgreSQL is **behind** the acknowledged history — the restore case — or an acknowledgment was lost and not reconciled, or the AC is behind (lost) |
| C3 | `digest`(AC record at that position) == PostgreSQL `checkpoint_acked_digest(T)` | A fork at the acknowledged position, or a different history claiming the same position |
| C4 | The chain from the pinned genesis to head verifies: every `prev_digest` links, every record carries the configured `deployment_id` and verifies under the pinned key | Foreign genesis, broken lineage, tampered store |
| C5 | (Every protected release inside the tenant-fenced transaction, per D-5 in §17; also at startup and recovery.) The canonical governing digest recomputed from the live PostgreSQL authority-bearing rows — every protected grant `id`/`revoked_at` and R6 `stale` marker/disposition in the three grant-bearing tables, `users.protected_membership_epoch`, `projects.protected_membership_epoch` and `matter_id`, i.e. all applicable authority-bearing fields in this slice, not only counters — equals the governing digest bound in the current authority record: the head record's `governing_digest`, or, when the head is a recovery attestation, its **post-recovery governing digest** (§9.2). No marker-only or cached-digest substitute | Rows that are not the rows that produced the position |
| C6 | The AC's unresolved-intent set for the tenant is empty: every `intent` record (§5.5) has a later authority record binding its `intent_id`, or a later `cancel` naming it, or a recovery `replay_progress` binding its unique prepared terminal disposition | A transition was **accepted** (fence written) and has neither completed nor been cancelled — including after a PostgreSQL rollback erased its pending row (§6.1) |
| C7 | The AC active lineage binding names this instance and the caller proves its lineage key. A handoff grant is active only after exact `lineage_handoff_complete`; a recovery grant only after `recovery_complete`. This image proves the bound grant/completion acknowledgment receipt and audit (§7.7, §9.4) | Caller never granted, fenced/superseded, grant awaiting completion, or target image receipt/audit missing/mismatched; no pending handoff grant can serve |
| C8 | There is no active `recovery_admission` or `recovery_fence`; the serving image's cumulative completion frontier/root and receipt/audit-or-bridge ledger exactly match the completed-recovery history at the authenticated chain-slot head, bound to exact attestation ancestors of the current positioned head (including its trailing completion suffix, §9.4) | Admission/recovery is active, completion is absent or unproven, or rollback/missing receipt makes the completion history disagree — every lineage and copy refuses; no unchecked `>=` comparison |

**What marker equality does and does not bind (review qualification).**
C1–C4 compare markers — positions and digests carried by PostgreSQL rows and
by the chain. They prove that this PostgreSQL image claims exactly the
acknowledged chain history: **chain agreement**, not row agreement. Row
agreement — that the grant, epoch and `revoked_at` rows are the rows that
produced the acknowledged position — is proven where `governing_digest`
is recomputed and compared: on **every protected release** (C5, per D-5 in
§17), at startup and at R3 during recovery. The design presumes rows change
only through the fenced transition paths; an out-of-fence row write inside
that window is now detected by the next protected release's C5 recompute
(T8). Any weaker substitute (marker-only equality, cached digest, bounded
delta verification) is a separately reviewed optimization, not part of this
slice; per-release cost is a measured qualification requirement (E-3).
Nothing in this record asserts that matching position and digest markers
alone prove the rows match.

### 5.4 Who controls the checkpoint

The AC runs under its own OS identity with its own storage and key custody,
exposing three operations over a socket with peer-credential authentication of
the serving process: `Append(record)`, `Head(tenant)` — returning the
authority head (position, digest), chain slot head, unresolved-intent set
(C6), active lineage binding (C7, §7.7), recovery-admission/fence state and
owner/generation (C8, §9.4), shared control-operation slot (kind/id/generation),
and cumulative completion root/history (C8) — and
`Record(tenant, position)`.
A gated `Head` read is challenge–response authenticated with the caller's
lineage key (§7.7): the AC rejects a read whose proof does not verify or
whose lineage is not the active binding. The AC authenticates two peer
classes: serving instances (lineage-key holders) and the **guarded operator
channel** — the only class through which `recovery_admission`, `recovery_fence`, `recovery_complete`, `replay_prepare`,
`replay_progress`, `lineage_fence`, `lineage_grant`, `lineage_handoff_complete` and recovery-driven
intent resolutions are accepted (D-8).

`Append` validates chain legality: the peer is an authenticated serving
instance or the specifically authorized guarded operator for the record class;
slot is expected slot-head + 1 and `prev_digest` links; authority position is
head + 1; kind and required bindings are present; intent resolution is unique
and legal for the current recovery mode; and deployment id matches genesis.
For every state-changing append it also requires a per-tenant conditional CAS
binding caller lineage, current admission generation/mode, expected slot and
authority head, and exact intent/step identity. This check occurs at the append
linearization point, not request arrival. Delayed pre-admission requests and
retries cannot append, forward, resolve or cancel against stale state. A
read-only exact-record lookup can return history but never authorize mutation,
acknowledgment or reopening. Admission, baseline/gap capture and intent
resolution share this AC ordering. A single persistent per-tenant control-operation slot is shared by handoff
and recovery: `(kind, id, generation, predecessor_lineage)`, or empty.
A `lineage_fence` or `recovery_admission` may acquire it only by an empty-slot
CAS against the exact head/slot; an active operation of either kind rejects
both kinds of competing admission. Refreshing an expected head does not change
owner/generation. Every subsequent guarded record must prove that same owner
and permitted stage. A handoff grant is not terminal: its slot remains owned
through target acknowledgment and fresh readback until handoff completion.
Under recovery only its owner may append prepared work;
ordinary authority appends are rejected under either active kind. Only a
matching terminal `lineage_handoff_complete` (handoff) or `recovery_complete` (recovery)
clears the slot, atomically with that terminal append. There is no timeout,
implicit takeover or cancellation path: an interrupted operation resumes the
same id/generation or remains closed. Historical lookup cannot reacquire a
cleared slot or authorize a second terminal record. The AC fsyncs and reads back before
acknowledgment, never rewinds/overwrites, and exposes no restore/delete.
It does **not** evaluate governance (who may revoke or whether prior state
permitted the transition); that remains a PP09 semantic-transition-authority
obligation (§12).

### 5.5 Intent records: the pending fence

Two record classes share the chain. **Authority records** (approve, revoke,
epoch_advance, recovery_attestation, lineage_grant) carry a `position`
exactly as §5.1 specifies and are the only records that advance the
acknowledged position. **Fence records** — `intent`, `cancel`,
`lineage_fence`, `lineage_handoff_complete`, `recovery_admission`, `recovery_fence`,
`recovery_complete`, `replay_prepare` and `replay_progress` — carry no position;
they occupy
the next chain **sequence slot** (strict slot-head `+ 1`, linked by
`prev_digest` like every record) and never change the authority head.

| Fence record | Fields | Written when | Resolved when |
| --- | --- | --- | --- |
| `fence_pending` | control class, operation id/generation, complete exact admission request (including payload, tenant, position, governing digest, DB binding, next slot, authority head and admission binding) | under the tenant boundary after the PostgreSQL marker; before the corresponding admission append | matching admission, matching clear, or an ordinary append that occupies the next slot and makes that admission CAS stale |
| `fence_pending_clear` | control class, operation id/generation and reason | guarded owner abandons its still-pending admission | the clear itself releases the pending slot and makes the prior admission CAS stale |
| `intent` | `intent_id`; the full transition payload (kind, `grant_table`, `grant_id`/`actor_id`/`project_id`, actor, scope, requested_by); `deployment_id`, `tenant_id`, `prev_digest`, `digest`, `signature` | Phase 0 (§7.1), under the tenant fence, **before any PostgreSQL commit** | A later authority record binds its `intent_id` (completion, Phase 2), or a later `cancel` names it, or recovery `replay_progress` atomically binds its prepared terminal disposition |
| `cancel` | `intent_id`; `reason ∈ governance_refused, subject_absent, already_effect, not_carried_forward, superseded`; actor; the chain links and signature as above | The cancellation paths of §7.1.1 | — (a `cancel` *is* the resolution) |
| `lineage_fence` | unique handoff id/generation; prior lineage identity; expected chain slot/head; reason; actor; chain links/signature | guarded handoff admission (§7.7), acquiring the shared empty control slot, excluding both handoffs and recoveries before positive drain | matching `lineage_handoff_complete` after verified drain, grant and committed target acknowledgment/receipt/audit readback; only completion clears shared slot |
| `lineage_handoff_complete` | handoff id/generation, exact lineage grant position/digest, target lineage/image identity, PG acknowledgment receipt digest and audit identity | guarded same owner, after target acknowledgment+receipt+audit commit and fresh readback (§7.7) | terminal handoff completion; atomically clears shared control slot and activates C7 binding; lost ACK uses exact lookup |
| `recovery_admission` | unique `recovery_id`, admission generation, prior chain head/slot, fenced lineage, actor; exclusive per-tenant recovery mode | first recovery mutation, after authentication; acquires the same empty control slot used by handoff, atomically fences existing lineage and blocks ordinary writes plus competing recovery/handoff | only matching `recovery_complete` clears shared slot atomically; never timeout |
| `recovery_fence` | `recovery_id`/generation, `fence_id`; operator; verified image claim; baseline digest, gap, unresolved intent set, exact plan | only after admission and verified drain; R1–R4 snapshot under PG writer exclusion (§9.4) | `recovery_complete` after attestation S6 commit and fresh readback |
| `replay_prepare` | `recovery_id`/`fence_id`; immutable step id/index and predecessor; source record/intent; operation class; exact before/after digests and canonical affected values; marker/receipt states; omit/narrowing rationale | durably appended before the corresponding PostgreSQL mutation; only one open step | matching PG `recovery_step` receipt and a `replay_progress`, or explicit refusal; never digest equality alone |
| `replay_progress` | prepare id/digest; step identity; PG receipt digest; after-state; durable cursor | after atomic PG mutation+receipt+cursor commit and fresh transactional readback; atomically resolves a named intent with the prepared disposition in this same append | next step/final attestation only after receipt and unique intent disposition match |
| `recovery_complete` | recovery/fence ids; exact attestation position+digest; lineage/image generation; unique completion id/nonce; PG receipt digest; audit identity; prior completion root and resulting cumulative root | after S6 has committed and guarded service verifies committed tuple in a fresh transaction | terminal durable completion; historical records never reactivate |

A fence record's `digest` covers its complete typed field set — deployment and
tenant, sequence slot, predecessor digest, actor, record-class payload, exact
recovery/generation/step/receipt/completion bindings and signatures. The AC
validates each record class's admission, exclusive-owner, predecessor and
resolution legality on append under §5.4. C6 fails while an intent is
unresolved; C7 fails when the caller lacks the active lineage; C8 fails while
recovery admission/fence is active or completion-history proof is missing
(§9.4). Every protected release remains closed through these conditions; a
resolution or completion is never inferred from silence.

**Why this is rollback-independent.** The intent is durable outside T1 from
before the Phase 1 commit, so no tolerated PostgreSQL rollback can erase the
fact that a transition was accepted; erasing it requires erasing the AC
chain itself, which is the §6/§11 envelope limit, never a PostgreSQL event.
An intent is never deleted — resolution is another record — so "accepted,
then resolved without application, and why" is permanent, queryable history.
Absence of an intent *and* absence of an authority record therefore means
the transition was never accepted (the API refused before Phase 0); it never
means an unacknowledged transition has been inferred away.

## 6. Rollback envelope

**What can roll back together.** PostgreSQL by any method (T1), together with
the fixture storage/readback (T4: a preservation witness only) and process-local
state such as the per-process cursor key (not a witness). Their joint rollback
changes coverage for a call and invalidates cursors; it cannot widen authority,
because none of them is consulted for currency.

**What must never roll back together with PostgreSQL.** The AC store —
**including its fence records (§5.5): intent, lineage and recovery fence
records are chain records, not PostgreSQL rows**; the serving configuration (`deployment_id`, genesis digest, verifying key); the AC
signing key. If all of these are rolled back or compromised together, the
design cannot detect it — this is the common-mode limit in §11, not a claim.

**Rollback that bypasses the supported restore procedure.** The gate does not
depend on *how* PostgreSQL reached its current state. C1–C4 and the fence
conditions C6–C8 are evaluated on every protected release and at startup, whether the database was produced by
the supported `pg_dump`/`pg_restore` path, by point-in-time recovery to an
earlier moment, by restoring a physical base backup or a volume/filesystem
snapshot, by promoting an older standby, or by an operator who never ran a
restore hook and wrote no marker. In every such case the restored database's
`checkpoint_acked_position` is an ancestor of the AC head (or diverges from
it), C2 or C3 fails, and every protected read refuses.

**Why a restore-hook-only gate is insufficient for this envelope.**

1. A hook fires only on the supported procedure; every bypass above never
   invokes it.
2. A "restored" marker stored *inside* PostgreSQL rolls back with it and is
   absent exactly when needed.
3. A marker stored *outside* PostgreSQL (a file, a timestamp) cannot
   distinguish "rolled back" from "current" without comparing against
   something monotonic outside T1 — and that comparison *is* the AC. The marker
   alone adds no detection.
4. A hook cannot say *which* acknowledged history the restored image precedes,
   so it cannot drive a verified recovery (§9); only the AC gap can.

The supported restore procedure and any hook remain useful as defense in depth
and as the **entry point** of recovery (§9), not as the gate. What remains
deferred to broader PP09 is enumerated in §12.

### 6.1 Walkthrough: revocation commits, PostgreSQL rolls back, the checkpoint append has not happened

The case the review asked to be walked, step by step. A revocation of grant
`G` on tenant `T` is in flight; the acknowledged position is `N` on both
stores.

1. **Phase 0 (fence).** Under the tenant fence, the instance appends the
   `intent` record for the revocation to the AC and reads it back (fsync).
   From this instant every protected release for `T` refuses: C6 fails — the
   intent is unresolved. A release that took the fence earlier has already
   committed truthfully: the revocation had not been accepted yet (§7.1.1).
2. **Phase 1 (commit).** The fenced PostgreSQL transaction applies
   `revoked_at` to `G`, sets `authority_position := N + 1`, inserts the
   pending row binding the `intent_id`, commits. Still refused (C6, C1).
3. **PostgreSQL rolls back** — by any T1 method: a snapshot restored from
   rest at `N`, point-in-time recovery to before the commit, an older
   standby promoted, a volume rolled back. The image's markers return to
   `position = acked = N`; the pending row and the `revoked_at` update are
   gone. No chain record for the transition exists yet.
4. **What is left.** The AC still holds the unresolved `intent`. C1–C4 now
   all hold — the image is exactly the acknowledged state `N` — but **C6
   fails**: a transition was accepted and is outstanding. Every protected
   release refuses. The revocation has not silently vanished, and the system
   has not inferred that the unacknowledged transition never happened:
   acceptance is on the chain, outside T1.
5. **Resolution (§7.1.1).** On restart or on the next refused release, the
   instance resolves the intent against the current image — under the exact
   before/after state rules of §7.1.1, only if no recovery admission or handoff
   owns the tenant control slot. From the instant recovery admission wins,
   even before a recovery fence exists, every ordinary serving-instance
   resolution is suspended; only that guarded recovery id/generation may
   resolve through prepared PG receipt/progress (§9.4). A revocation
   whose grant is present and unrevoked **and whose live rows equal the
   recorded before-state** is re-driven through Phase 1–3 —
   the image is current, so this is ordinary protocol operation, not
   recovery. A revocation whose target is absent or already revoked is
   resolved by a `cancel` record carrying that reason (moot — nothing is
   left open). A live state that matches **neither** the recorded
   before-state nor the recorded after-state is ambiguous: automatic
   completion refuses and the tenant stays closed for operator recovery.
   An `approve` intent is never auto-driven after a rollback, and neither is
   a **re-enable** intent (§7.1.1): both stay closed until operator recovery
   resolves them as `not_carried_forward`. Every branch appends an auditable
   chain record; none reopens by silence or by timeout.

If step 3 instead happens **after** the Phase 2 append, the chain holds the
authority record at `N + 1` while the image is at `N`: C2 fails,
`CLOSED_CONFLICT`, operator recovery re-applies the gap. The round-1 design
covered that half; the fence closes this half.

## 7. Protocol

### 7.1 Authority transition — four phases, no cross-store atomicity

Applies to grant approval, grant revocation, and the epoch advances caused by
user disable/re-enable and project remap (the trigger in
[`0016` L117–138](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/migrations/0016_synthetic_membership.sql#L117-L138)).

| Phase | Store | Under tenant fence | State after |
| --- | --- | --- | --- |
| 0 | AC | Under the same tenant fence, **before any PostgreSQL commit**: append the `intent` record (§5.5) carrying the full transition payload; fsync + read-back | Every protected release refuses until resolution/acknowledgment; prior releases have committed before this append under the tenant fence (C6). **Acceptance is durable outside T1** |
| 1 | PostgreSQL | Apply the transition; `authority_position := authority_position + 1`; insert a `pending` row (`position, kind, bindings, governing_digest, actor, db_binding, intent_id`); append the transition's own audit row; **COMMIT** | Refused to readers since Phase 0 (C6) and by the pending row (C1). The rows are not yet durable against rollback, but the accepted intent is (since Phase 0); not yet acknowledgeable |
| 2 | AC | Only an instance of the currently granted, unfenced lineage on the same verified committed image forwards the exact pending record under the current generation/head CAS; the appended authority record binds the pending row's `intent_id`, resolving the fence (§5.5). The AC validates chain legality, fsyncs, reads back, returns the `digest`. Replay-safe: if the AC already holds `position`, it returns the existing record; the instance compares digests — equal, continue; different, **fork** → `CLOSED_CONFLICT` (incident, §7.4) | **Durable against the tolerated rollback** (since Phase 2) |
| 3 | PostgreSQL | `checkpoint_acked_position := position`, `checkpoint_acked_digest := digest`; delete the pending row; **COMMIT** | **Acknowledged**: only now does the transition API return success to its caller |

**Revocation durability versus acknowledgment.** A revocation's *acceptance*
is durable against every rollback in T1 from Phase 0 (the fence); its
*application and record* become durable when Phase 2's read-back completes,
and acknowledgeable when Phase 3 commits. A caller that receives success holds
a revocation that survives every rollback in T1. A caller that receives
nothing (crash, timeout) holds an *unknown*: the revocation may be durable
(Phase 2 done), only fenced (Phase 0/1), or later resolved as cancelled — but
never silently absent, because acceptance is on the chain. Reads refuse in
every such case (C6, C1 or C2 fails), so the uncertainty never widens access;
it only delays acknowledgment.

**Attestation-shaped records.** `recovery_attestation` and `lineage_grant`
are guarded operator appends, not transition APIs (§5.4). Both take positions
and require verified admission/fence and drain before governing PG changes.
A standalone handoff grant retains handoff ownership through fenced
acknowledgment+receipt+audit and `lineage_handoff_complete` readback; a recovery attestation
uses S6's atomic acknowledgment+receipt+root+audit and requires separately
durable `recovery_complete` before reopening (§9.4). Neither is permission to
forward stale-lineage pending work.

### 7.1.1 Ordering points, acknowledgments, and completion or cancellation of pending work

**Exact ordering points** for a revocation of grant `G` on tenant `T` (the
same shape holds for every authority transition):

| Point | Store | Meaning | Caller-visible effect |
| --- | --- | --- | --- |
| O0 | — | The revoke API is invoked under the tenant fence | nothing yet |
| O1 | AC | `intent` record appended, fsynced, read back | revocation **accepted**; zero protected allow commits for `T` from O1 through resolution/acknowledgment; releases holding the fence earlier already committed |
| O2 | PostgreSQL | Phase 1 commits: `revoked_at` applied, position bumped, pending row | still refused |
| O3 | AC | Phase 2 read-back completes: authority record at `N+1` binding the intent | revocation durable against every T1 rollback |
| O4 | PostgreSQL | Phase 3 commits: acknowledged position/digest; pending row deleted | the API returns **success** |

**Release ordering.** A release takes the same tenant fence as O0–O2, so
release and revocation serialize exactly: a release whose fence precedes O1
commits truthfully — the revocation had not been accepted yet; a release
after O1 evaluates C6 (then C1/C2) and refuses. No interleaving exists in
which a release is allowed between O1 and O4. Across serving instances the
fence plus the AC strict append give the same serialization (§7.2).

**Acknowledgments.** The caller's only success signal is O4. Failure or crash
at O0–O3 leaves the caller an *unknown*, and never an inference of
non-occurrence: O1 is durable chain history, so every unknown is enumerable
(C6) and resolvable. Protected reads refuse throughout.

**Completion.** Ordinary completion appends the authority record at O3 and
acknowledges at O4; exact retries require current lineage/admission and commit
provenance, not digest equality alone (§7.4). During guarded recovery the
prepared `replay_progress` atomically records the intent disposition; the
attestation/S6/completion sequence replaces standalone acknowledgment (§9.4).

**Cancellation.** An intent is cancelled by an explicit ordinary `cancel`
record, or the same explicit prepared cancellation disposition atomically
carried by recovery `replay_progress`, with a reason from a closed set: `governance_refused`
(Phase 1's fenced governance refused after the fence was written — the
refusing instance appends the cancel before returning the refusal),
`subject_absent` or `already_effect` (resolution found nothing left to apply
— moot), `not_carried_forward` (operator recovery resolving a widening
intent in a gap, §9), `superseded`. Cancellation is auditable chain history,
not deletion: acceptance remains on the chain permanently, so a cancelled
revocation intent never re-opens anything by silence — the target was
provably moot or the refusal is recorded.

**Auto-resolution scope (D-11, revised round 3).** Automatic completion is
restricted to transitions **proven to narrow authority by their exact
recorded before/after state** — never by kind name alone. An
`epoch_advance` is not one class: its three sub-kinds are classified
separately, and not every epoch advance is narrowing.

| Sub-kind | Auto-replayed? | Exact required live before-state | Recorded after-state | Why it narrows |
| --- | --- | --- | --- | --- |
| `revoke` | yes | the named grant row exists, `revoked_at IS NULL`, and the row's bound epochs equal the recorded pre-values | `revoked_at :=` the recorded value; no other governing row changes | the grant's reads fail on every lineage once complete |
| user **disable** | yes | the user exists and `users.protected_membership_epoch` equals the recorded old epoch | the epoch := the recorded new value; no other governing row changes | every grant bound to the user fails its live epoch check |
| user **re-enable** | **never** | — | — | widening, not a restoration: it returns grantability; it resolves only by exact forwarding of the original committed Phase 1 on the still-granted original image, or operator `not_carried_forward`, like `approve` |
| project **remap** | yes, only under exact match | the project's epoch and matter binding equal the recorded old values | epoch/binding := the recorded new values; every grant bound to the old mapping fails | no existing grant gains authority — the new binding serves only fresh approvals, each its own accepted transition |

Automatic completion of a pending widening Phase-1 transition is allowed only when the same currently granted image proves the exact original committed transaction/provenance and expected predecessor; a restored image cannot reconstruct or forward it. Any ordinary auto-resolution append (including cancel/retry) is conditional on current lineage/admission generation and expected AC head/slot at append linearization. A live projected state that matches neither the authenticated before nor after state is ambiguous and refuses; a moot `subject_absent`/`already_effect` cancellation still requires exact authenticated state. Governance refusal other than a proved moot case stays closed for operator recovery. Under recovery admission or fence, ordinary resolution is suspended; only same guarded recovery id/generation may resolve after its PG receipt/progress (§9.4).

### 7.2 Concurrent serving instances

Ordering has two points and neither is a lock across stores:

- **PostgreSQL tenant fence** (`FOR NO KEY UPDATE` on `tenants`), already taken by
  every release and by every Phase 1 and Phase 3. Two Phase 1 transitions on the
  same tenant serialize and receive positions `N+1`, `N+2`.
- **AC strict append**: position must equal `head + 1`. The second record can
  only land after the first.
- **Phase 0 under the same fence.** The intent is appended while the instance
  already holds the tenant fence it will use for Phase 1, so intent order,
  Phase 1 order and position assignment stay identical to the round-1
  protocol; the AC still lands authority records in strict position order
  (its slot sequence additionally interleaves fence records, §5.5).

Either instance in this same granted lineage may forward an exact pending
record with verified original commit provenance and current append admission;
a delayed request from a fenced lineage is rejected at linearization. Phase 3 may
be applied by any instance and sets the acknowledged position to the highest
*contiguous* acknowledged position. A release on any instance observes the
PostgreSQL tuple under the fence and the AC head inside the same call, so a
transition's Phase 1 committed by instance A makes instance B's next release
refuse (C1) until A's or B's Phase 2–3 complete. These instances share one
PostgreSQL copy and its fence — they are one lineage (§7.7), not the
cross-copy case; concurrent protected serving by *independent* PostgreSQL
copies is not a state this design permits anywhere.

### 7.3 Protected release — all four paths

Inside the shared tenant-fence transaction, in this order:
`syntheticActive` → **gate (C1–C4, C6–C8)** → the path's existing live checks
(grant, policy, epochs, expiry, selection/coverage, cursor) → audit `allow`
insert → COMMIT → bytes.

On any gate failure, timeout or disagreement the path returns the sanitized
`503` document through the existing
[`syntheticError`](https://github.com/Zutfen-LLC/charter/blob/a2e05bae5ff46771b56a6565b3a1737d18472b0c/internal/server/synthetic_inspection.go#L168-L174)
mapping, with no protected output and no `allow` row; it appends a local
`unknown` decision with reason class `authority_unproven` wherever the decision
table accepts it, binding the observed AC head position and digest; and it emits
a sanitized operational signal. Cursor validation runs *after* the gate, so a
cursor minted by a restored process is refused before its key is ever consulted
— the property #71's `restored-fresh-continuation-*` rows lacked. The gate
issues no write to any preservation state.

**Allow binding and continuations (D-12, D-13).** Every `allow` row binds the
governing (position, digest) it was decided under, so every allow is queryable
by governing state and no allow survives as authority after the governing
state changes. Continuation cursors bind the chain head (slot, position,
digest) at mint and are refused once any record is appended above it — an
authority transition, a fence record or an attestation invalidates every
outstanding cursor structurally, before its key is consulted. Saved results
are never authority: every release recomputes under the gate, and nothing
cached, exported or persisted from a prior governing state is revived after
recovery (§9.2).

### 7.4 Crashes, lost acknowledgments, partial writes between stores

| Crash or fault between… | PostgreSQL | AC | Gate | Resolution |
| --- | --- | --- | --- | --- |
| Phase 1 commit and Phase 2 | position `N+1`, acked `N`, pending present | authority head `N`; intent unresolved (C6) | `CLOSED_TRANSITION` | Forward only the exact pending committed record with its original provenance, same active granted image, current generation and expected AC head/slot CAS; then Phase 3. A restored image cannot reconstruct a widening transition |
| Phase 0 and Phase 1 (crash between) | unchanged, no pending row | unresolved intent | `CLOSED_TRANSITION` (C6) | Exact projected-state resolution only: proven narrowing may follow §7.1.1; approve/re-enable never auto-apply; ambiguous refuses; all appends are conditional at linearization |
| Phase 2 read-back and Phase 3 (lost acknowledgment) | position `N+1`, acked `N`, pending present | head `N+1` | `CLOSED_TRANSITION` | Exact lookup/digest comparison plus current same-image lineage/admission and commit provenance permits Phase 3; open only if all C1–C8 hold. Under handoff/recovery, lookup never authorizes acknowledgment |
| Phase 2 with a conflicting record already at `N+1` | pending digest ≠ AC record | head `N+1`, different digest | `CLOSED_CONFLICT` | **No automatic resolution.** Incident; operator recovery (§9) |
| Inside Phase 3 | transaction atomicity: acked or not | head `N+1` | as above | As above |
| Inside a release after the audit insert, before commit | rollback | unchanged | unchanged | No output, no `allow` (unchanged from #71) |
| AC unreachable at any point | unchanged | unknown | `CLOSED_UNVERIFIED` | Protected reads refuse until reachable and C1–C4 and C6–C8 hold (and C5 at startup); no timeout-based reopening |
| PostgreSQL rolled back at any point after Phase 2 (any method) | acked `≤ N` | head `≥ N+1` | `CLOSED_CONFLICT` | Operator recovery (§9) |
| PostgreSQL rolled back between Phase 0 and Phase 2 (§6.1) | position `N`, acked `N`, no pending row | authority head `N`; unresolved intent | `CLOSED_TRANSITION` (C6) | Only exact projected-state narrowing may be re-driven (§7.1.1); omitted approval/re-enable resolve `not_carried_forward` through guarded recovery; widening Phase-1 forwarding requires original committed provenance on the same granted image |
| Governance refused after the fence (Phase 1 rolled back) | unchanged, no pending row | unresolved intent | `CLOSED_TRANSITION` (C6) | Append `cancel`(`governance_refused`) only with current lineage/generation and expected head/slot CAS; if recovery admission won, ordinary cancel is rejected and guarded recovery owns resolution |
| Handoff interrupted: `lineage_fence` appended, `lineage_grant` not | unchanged | fence record on the chain | `CLOSED_LINEAGE` (C7) on the fenced lineage; every other copy as before | Guarded handoff re-runs — steps are idempotent; no copy serves until verified drain, grant, fenced acknowledgment/receipt/audit and durable handoff completion are verified |
| Handoff: `lineage_grant` appended, its Phase 3 acknowledgment lost | new lineage: position advanced by the grant, acked behind | head advanced by the grant | `CLOSED_CONFLICT` (C2) on the new lineage; old lineage stays fenced (C7) | Guarded acknowledgment replay only for the same still-active handoff id/generation, target image and exact verified rows/root; slot remains owned through acknowledgment/receipt/audit commit and fresh readback, then `lineage_handoff_complete`. Successor admission is rejected, never steals retry ownership |
| Auto-re-drive finds an ambiguous before-state (drifted rows) | unchanged | intent unresolved | `CLOSED_TRANSITION` (C6) | **No automatic resolution** (§7.1.1); operator recovery (§9) |
| Recovery interrupted at any point (§9.4) | markers unchanged until S6; replay rows may advance only with matching prepared receipt/cursor | active admission/fence + prepares/progress + completion history | `RECOVERY_PENDING`/`CLOSED_*` everywhere (C8) | resume same admission and exact contiguous prepare/PG-receipt/progress history; completion requires fresh S6 readback plus `recovery_complete`; never digest-only match |

No step assumes that two stores commit together; every intermediate state is
refused or resolved only by its exact idempotent record/receipt protocol, not
by digest comparison alone (§9.4).

### 7.5 Evidence states and behavior

| Independent evidence | Gate | Protected output | Durable audit | Signal |
| --- | --- | --- | --- | --- |
| Missing (AC unreachable, no head for tenant, startup before first read) | `CLOSED_UNVERIFIED` | Refused: sanitized `503` | `unknown/authority_unproven` where writable; never `allow` | Yes |
| Stale (PostgreSQL acked position < AC authority head, and the chain suffix above it is not explained by this image's in-flight work) | `CLOSED_CONFLICT` | Refused | as above | Yes, with head digest |
| Fenced (an unresolved `intent` is on the chain; §5.5) | `CLOSED_TRANSITION` | Refused | as above | Yes, with the intent id |
| Lineage not granted / fenced / superseded (C7) | `CLOSED_LINEAGE` | Refused | as above | Yes, with the lineage digest |
| Recovery fence unresolved (C8) | `RECOVERY_PENDING` | Refused | as above | Yes, with the fence id |
| Conflicting (digest mismatch at position, fork, foreign genesis, chain break, AC behind PostgreSQL) | `CLOSED_CONFLICT` | Refused | as above | Yes |
| Audit custody unproven on a would-be allow (insert failure, commit failure, suppressed insert) | any `OPEN` | Refused; no bytes | No `allow` committed (unchanged from #71) | Yes |
| Audit custody unproven on a refusal | any | Refusal stands; no bytes | None possible; recorded only in the signal ("where auditable") | Yes |
| Current (C1–C4, C6–C8 hold) | `OPEN_CURRENT` | Path decides per grant | `allow` before commit, as today | No |

None of these weaken preservation: a refusal touches no hold, hold epoch,
claim, protection fence or item, and the gate performs no preservation write.

### 7.6 Authority-transition APIs while the gate is closed

While any `CLOSED_*` state holds for the tenant, the transition APIs
(`request`, `approve`, `revoke` on all three grant families) refuse with the
sanitized `503` and change no authority state. **Fence-resolution carve-out
(D-7 refined):** resolving an outstanding intent — completing it by re-drive
(§7.1.1, provably narrowing sub-kinds under the exact before/after state
rules, on an otherwise-current image) or cancelling it
(`governance_refused`, moot) — is the *exit path* from a fence closure and is
permitted while the closure is fence-caused, **and is suspended entirely
while recovery admission or its fence is active (§9.4 — resolution is then exclusive to
the fenced recovery)**: these actions append chain
records and, for a completing re-drive, run the transition's own fenced
Phase 1–3. They are never permitted under `CLOSED_UNVERIFIED` or
`CLOSED_CONFLICT`. Access is already refused by the gate, so
refusing `revoke` leaves nothing open, and no local-only transition can
accumulate on a stale image and later be mistaken for acknowledged history.
Acknowledged revocation becomes possible again only through recovery (§9). The
guarded lineage and recovery operations (§7.7, §9.3) are the exit paths from
`CLOSED_LINEAGE` and `RECOVERY_PENDING`, performed through the guarded
operator channel, never the public transition APIs. See
decision D-7 for the alternative.

### 7.7 Single active serving lineage and handoff

**Removed from this slice (amended legacy text, round 3).** Round 2 permitted
two copies whose images agree exactly with the acknowledged state
("agreement-mirrors") to serve protected reads concurrently, ordered only by
their shared chain. That case is withdrawn. **No state in this design
permits simultaneous protected serving by independent PostgreSQL copies.**
A checkpoint head check — or a per-release recheck of the head — is not
serialization between two live copies: each copy's release reads its own rows
under its own fence and commits against its own database, so the check merely
races the other copy's append instead of being ordered against it. The
alternative the review allowed — an external release primitive that orders
every final release against every revocation across both copies — is
therefore neither needed nor claimed: the concurrent case is removed rather
than ordered. A copy without the AC peer credential or the pinned
configuration still fails closed at startup
(`composition-startup-refusal` semantics), exactly like any non-privileged
restored database in #71.

**The grant.** The authority outside PostgreSQL that grants serving is the AC
(T2). Per `(deployment, tenant)` there is at most **one active serving
lineage** — the lineage named by the latest `lineage_grant` or lineage-granting
`recovery_attestation`, only after its matching completion is durable, and unless fenced by a later
admission/fence record:

- A **lineage identity** is `(lineage key public digest, boot nonce)`. The
  lineage key is generated by the serving instance at provisioning and held
  in process custody outside both stores; it is never a PostgreSQL row, never
  a value the restore procedure copies, and only its public digest is ever
  registered (on the AC). Multiple serving processes of one lineage share one
  PostgreSQL copy and its fence (§7.2); they are one lineage, not the
  cross-copy case.
- A `lineage_grant` (positioned authority record, appended through the
  guarded operator channel only, §5.4) binds the new lineage identity, the
  lineage it fences (the prior grant's lineage, or `none` at bootstrap), and
  the drain evidence (below).
- Gate condition **C7** (§5.3): every gated read is challenge–response
  authenticated to the AC with the lineage key, and the active binding
  returned by `Head` must name the caller's lineage. A process whose lineage
  was never granted, has been fenced, or was superseded by a later grant
  fails C7 (`CLOSED_LINEAGE`, §10) and refuses — before any row, grant or
  cursor consultation.

A database restore therefore cannot become a serving lineage by restoring:
the restored process holds no key matching any grant — the key is neither in
the database nor on the AC — so its first gated read fails C7. Two processes
deliberately given one key are one identity to the AC; that reuse is an
out-of-band credential handover by an operator, not a database restore. It is
recorded as a custody boundary in §11 and provisioned against by the runbook
(D-14); it is the same trust class as guarded-service misuse, outside the
tolerated rollback domain (T1).

**Fence and drain before handoff.** A lineage changes only through this
order, and no step serves:

1. **Fence/admit.** The guarded handoff appends a conditional `lineage_fence`
   carrying unique handoff id/generation and expected AC slot/head, atomically
   acquiring the shared control-operation slot only if empty; active recovery
   or handoff rejects it. It excludes both competing kinds and stale workers
   while naming the current lineage. From that append, C7 fails for the fenced lineage on its next gated
   read and the AC rejects its challenges: no new protected release can pass
   a gate on any copy.
2. **Drain.** The 5 s gate context is not a drain bound or proof. Positive
   quiescence/termination/isolation evidence must prove that no already-
   admitted release or authority transaction, including prepared/in-doubt
   outcomes, can subsequently commit and that the engine cannot resume them.
   Network isolation or operator-attested unreachability alone is
   insufficient. If proof is unavailable, the tenant remains closed
   indefinitely and no grant is issued. Bind the evidence and its custody
   basis into the grant; the unresolved evidence standard is D-15 (§9.4).
3. **Grant.** After verified drain, append/read back the positioned
   `lineage_grant` through the same guarded handoff owner. It names the new
   lineage, target image identity/generation, expected governing digest/root,
   old lineage, evidence and unique handoff receipt/audit identity. This is
   **not terminal** and does not clear the shared slot or pass C7. Ordinary
   writes and both kinds of successor admission remain blocked. A recovery
   attestation instead follows its own S6/`recovery_complete` protocol (§9.4).
4. **Acknowledgment.** In one target PostgreSQL tenant-fenced transaction,
   verify the exact grant, target image and governing rows/root; commit the
   grant's position/digest acknowledgment plus handoff receipt and audit row.
   Only this same handoff owner may retry. Before commit, retry that exact
   transaction; an unknown commit outcome requires fresh transactional
   acknowledgment/receipt/audit readback, not an inferred success.
5. **Completion.** After fresh readback of that committed tuple, append/read
   back unpositioned `lineage_handoff_complete`, binding handoff id/generation,
   exact grant position/digest, target lineage/image identity, receipt digest
   and audit identity. The AC validates owner/stage and exact grant, relying
   on the trusted guarded service for committed-state evidence, not pretending
   it can inspect PostgreSQL. Only this terminal append clears the shared slot
   and makes the grant active for C7. The target image proves the bound
   acknowledgment/receipt/audit and C1–C8 before serving. Completion ACK loss
   uses exact lookup plus current image proof; no second completion is added.

Every interrupted handoff retains the same owner until completion. In the
lost-ACK window after grant but before verified acknowledgment, a successor
recovery or handoff cannot win the slot, even with a refreshed head. With
exact target proof, the same owner converges through acknowledgment and
completion. With missing/mismatched target proof, it remains closed and owned;
operator verification/restoration of that target is required, not automatic
successor takeover. This conservative availability hold is intentional. Once
completion clears ownership, a fresh successor has a new generation and old
mutating retries fail. A historical grant in a later recovery gap is a
control-history record, not a grant-row mutation: verify its exact identity,
target and paired completion in the AC history, record its superseded-lineage
disposition in the new plan, and never reactivate it or acknowledge it as the
new recovery head. If it is incomplete, the prior shared owner has not cleared,
so a new recovery cannot have been admitted. Governing row changes still use
only the prepared narrowing replay protocol.

**Why the ordering holds.** A new revocation intent is accepted (O1) only by
the currently granted lineage's transition API under its PostgreSQL tenant
fence, serializing it with releases through their commits (§7.1.1). During
recovery no new ordinary intent is admitted. Recovery resolves existing intents
with their original O1 only after verified drain. A fresh O1 on a replacement
lineage is possible only after the old lineage's drain, completed handoff or
recovery and exact gate predicates, so old admitted work cannot commit later. There is no remaining path by
which a release on one copy races a revocation accepted on another copy: a
copy that is not the granted lineage cannot pass a gate at all (C7), and the
granted lineage's releases are serialized by its own fence. Matrix row Q-24
crosses exactly this case — a revocation intent with an already-started
release on another copy — and asserts zero allows after the intent's O1 on
any copy.

**Authority-changing paths, enumerated.** Every path that can change what a
protected release decides, and its chain record:

| Path | Chain record | Effect on protected releases |
| --- | --- | --- |
| Grant approval (all three families) | `approve` (positioned) | Opens the grant's reads once acknowledged (O4) |
| Grant revocation (all three families) | `revoke` (positioned) | Closes the grant's reads from O1 (fence) on every lineage |
| User disable | `epoch_advance` (positioned, sub-kind disable, `users.protected_membership_epoch`) | Grants bound to the disabled user fail their live epoch check |
| User re-enable | `epoch_advance` (positioned, sub-kind re-enable) | **Not a restoration and not narrowing**: the epoch only advances, so pre-disable grants stay failed; serving again requires a fresh request and approval; never auto-replayed (§7.1.1) |
| Project remap | `epoch_advance` (positioned, sub-kind remap, `projects.protected_membership_epoch`, matter binding) | Grants bound to the old mapping fail; a fresh approval binds the new mapping; auto-replayed only under exact before/after match (§7.1.1) |
| Recovery attestation | `recovery_attestation` (positioned) | Binds the recovery fence and new lineage, but does not clear admission or reopen until S6 and `recovery_complete` with exact C8 proof (§9.4) |
| Serving-lineage handoff | `lineage_fence` → positioned `lineage_grant` → atomic PG acknowledgment/receipt/audit → `lineage_handoff_complete` | Old lineage fenced and drained; shared owner retained through fresh acknowledgment readback and durable completion before the new grant passes C7 |
| PostgreSQL restore / promote / failover (lineage change) | none of its own — reopening *requires* fence, drain, grant and attestation | The changed copy stays closed (C7 and C2) until granted and attested |

**How a protected release binds to the live governing state.** Nothing is
cached across calls: each release, inside the fence, reads the live
grant/epoch/`revoked_at` rows through the path's existing live checks and
requires chain agreement (C1–C4, C6–C8) against the one AC; the resulting
`allow` row binds the governing (position, digest) it decided under (D-13);
and the rows-to-markers binding is verified by C5 on every protected
release (D-5, §17) and R3 at recovery — never from markers alone
(§5.3 qualification, T8).

## 8. The #50 findings: what this slice provides and what it does not

| #50 finding | What this slice provides | What remains a PP09 dependency |
| --- | --- | --- |
| **A — administrative separation is not semantic authorization** | The AC validates chain legality (authenticated serving peer, strict position, lineage, allowed kinds, required bindings, deployment identity), not governance. Governance stays inside the fenced PostgreSQL transaction; the release-time agreement C1–C3 proves the PostgreSQL transition and the AC record are the same event | A semantic transition authority that independently validates issuer, prior state, permitted transition and recoverable post-state before advancing |
| **B — the acknowledged chain identity is not checked** | `checkpoint_acked_digest` is compared to the digest of the AC record *at that position*, and the full chain is verified to the pinned genesis with the deployment identity bound into every record; same-position forks and same-key foreign histories refuse | Choosing what establishes the *highest* trusted frontier across key rotation and authority recovery; external monotonic anchoring |
| **C — governing continuity is epoch continuity only** | `governing_digest` covers grants, both epoch columns and the project mapping, and is recomputed against the database at every gate transition (startup, recovery), not only compared as a maximum epoch; after recovery the attestation re-binds it to the recovered rows (§9.2) | A recoverable governing delta log or authoritative snapshot + delta stream; periodic re-verification during serving |
| **D — historical commitment and fencing are not current authorization** | A release never relies on a historical commit, a signature, a static grant or queue state; it requires the live three-way agreement inside the fence, then the existing live grant checks, then audit-before-commit | Current authorization at every effect boundary (writes, export delivery, disposal, native effects, provider dispatch) |

## 9. Verified recovery

**Who attests.** An authorized scoped operator through a guarded service
operation — ADR 0002's "Restore and verify" row: a scoped operator, a guarded
service, integrity results within scope, no read-through, no grant
reconstruction from untrusted history, no effect authority. It is not a human
edit of the AC, not an automatic path, and not a timeout, signature or single
healthy read.

**Authenticated recovery inputs.** The attestation operation accepts exactly:
the scoped operator identity (D-8) authenticated by the guarded service; the
target image's self-declared acknowledged `(position, digest)` — verified by
R2, never trusted; the gap-processing rules of R5 as parameters the operator
may only narrow, never widen (only provably narrowing projected steps are
re-applied; approvals and re-enable are omitted); and the chain itself. No other input can drive
recovery; an unauthorized actor or an image whose claim fails verification
refuses with no state change (Q-12).

**Evidence the attestation checks (read-only).** These checks precede the
recovery fence of §9.3, which is appended only after they pass and before
any intent resolution or row change.

| # | Check | Failure |
| --- | --- | --- |
| R1 | AC chain verifies from the pinned genesis to head; `deployment_id` matches | Refuse recovery; AC custody incident |
| R2 | For each tenant: PostgreSQL `checkpoint_acked_digest` == digest of the AC record at `checkpoint_acked_position` — the restored image is a genuine **ancestor** of the acknowledged history | Refuse: foreign or tampered image |
| R3 | Recompute the governing digest of the restored rows at the acknowledged position; it equals that record's `governing_digest` | Refuse: rows are not the rows that produced the position |
| R4 | Enumerate the gap `(acked_position, head]` from the AC | — |

**What the attestation does.**

| # | Action |
| --- | --- |
| R5 | Under the same guarded admission, enumerate the gap and intents; resolve only after the matching prepared step's PG receipt/progress. Replay an authenticated projected state in order through `replay_prepare` → atomic PG mutation+`recovery_step` receipt/cursor → fresh readback → AC `replay_progress` (§9.4). Revocations/disable/remap apply only when projected exact before/after proves narrowing; approvals/re-enable are never applied and resolve `not_carried_forward`. An omitted absent approval is an identity-bound explicit no-op receipt; a later revoke of it may be a no-op only if its authenticated predecessor projection proves absence. A later epoch transition not provably narrowing refuses conservatively, while every admitted prepared interruption resumes by exact receipt, not as drift. |
| R6 | Invalidate every restored grant whose bound actors or mapping (subject, proposer, approver, sponsor, reader, project mapping) are named by any gap transition: it refuses `stale` until a fresh request and approval create a **new grant identity**. Untouched grants remain but release only after the gate reopens (D-3) |
| R7 | After all prepared replay steps: append one recovery attestation binding admission/fence, exact gap and disposition digests, current canonical governing digest (including R6 stale markers), audit gap (not imported), and completion provenance. In one fenced PG transaction atomically acknowledge the attestation position and write recovery receipt+audit; after commit, fresh-read the exact tuple before appending `recovery_complete` (§9.4). |
| R8 | Reopen only after S6 fresh committed-state readback, durable `recovery_complete`, exact cumulative completion-root/receipt/audit ancestry at the current acknowledged record, no active admission/recovery, and all C1–C8 predicates (§9.4); protected reads remain closed otherwise |

### 9.1 Recovery as a crash-safe transition

Recovery follows the ordered steps below, with the exact admission, completion
and replay rules in §9.4. Every interruption stays closed until all reopen
predicates hold. No recovery fence or authoritative baseline/gap capture
precedes positive drain proof, and S6 alone does not reopen:

| Step | Action | Durable effect | If interrupted here |
| --- | --- | --- | --- |
| S1 | Authenticate inputs (operator, image claim) | none | closed (unchanged) |
| S2 | Verify operator and expected AC head; append/read back exclusive `recovery_admission`, fencing old lineage and blocking ordinary appends | AC admission record | closed; exact same recovery id/generation resumes |
| S2.1 | Positively prove all admitted release/authority work terminated or isolated from resumption, including prepared/in-doubt transactions | custody-backed drain evidence | closed indefinitely if proof unavailable; 5 s or unreachability is not proof |
| S2.2 | Under PG writer exclusion, capture R1–R4 baseline, gap, intents and immutable replay plan; append conditional `recovery_fence` | AC fence bound to capture | closed; admission/fence remains active |
| S3 | For every R5/R6 action, run `replay_prepare` → atomic PG mutation+receipt+cursor → fresh readback → `replay_progress`; resolve intents only after matching receipt/progress | AC prepare/progress and PG receipts | closed; resume only by exact step receipt and contiguous history |
| S4 | Verify projected before/after and authenticated disposition, including explicit no-op receipts for omitted absent widening | PG receipt + AC progress | closed; ambiguous or unprepared rows refuse |
| S5 | Append the recovery attestation (R7, first half) | AC: authority head advances | closed: every lineage's acknowledged position is now behind |
| S6 | One fenced PostgreSQL transaction: acknowledge the attestation and insert its completion receipt, resulting completion root and recovery audit; **COMMIT** | PG: acknowledgment + receipt + root + audit | all committed or none; remains closed until S7 |
| S7 | After fresh committed-state readback, append/read back `recovery_complete` with exact root/receipt/audit bindings; then evaluate C8 | AC completion record and cumulative root | closed until completion readback and exact image proof |

Completion-root, receipt/audit ancestry and no-active-admission checks are
also mandatory. Acknowledging the attestation is necessary but not
sufficient: the recovery admission and fence must be resolved by the exact
attestation and durable `recovery_complete`; S6 commit alone never opens.
C1–C7 and the row check continue to apply, together with C8's completion proof. There is no reopen write to lose. Interruption before S6
rolls back acknowledgment+receipt+audit; interruption after S6 but before
`recovery_complete` remains closed until fresh readback and durable completion.
The completion record and exact image proof—not acknowledgment alone—permit
the next release to evaluate C8. The atomic acknowledgment/receipt/audit
transaction preserves audit-before-authority discipline.

**Idempotence (round-4 contract).** Recovery is restartable only under the exact same admission id/generation and immutable capture. Every step resumes through the prepare/PG receipt/cursor/fresh-readback/progress protocol in §9.4; an unrecognized row, receipt or cursor refuses. Attestation replay is exact-record lookup, not permission to rerun recovery blindly. S6 commit requires fresh readback; `recovery_complete` is separately appended/read back and is the only completion event. There is no timeout, inferred no-op, or synthetic audit. The writer exclusion serializes each mutation, while active AC admission keeps every lineage and copy closed through completion.

**Audit custody.** The attestation record, the acknowledgment transaction and
the audit row are durable before any reopen; raw operator inputs (image
dumps, logs) stay in owner-only private custody (T6), with only content-free
digests published.

### 9.2 The post-recovery governing digest and the retained-grant independence proof

Round 1 set the acknowledged position to the head without re-binding the
recovered rows. After R5's deliberate divergences — approvals not carried,
gap grants invalidated — the source head record's `governing_digest` no longer describes the recovered image, so the marker⇒rows binding would be
silently false at the reopened head. The round-2 proposal then re-bound the
recovered rows:

- After R5–R6, recovery computes the **post-recovery governing digest** — the
  same canonical serialization as §5.1's `governing_digest`, over the
  recovered rows **including** the `stale` invalidation markers — and binds
  it into the attestation record. C5-equivalent checks after recovery compare
  against the attestation's digest, never the source head's. This is the same
  §5.1 governing digest for every authority record kind, including subsequent
  ordinary transitions and replayed historical steps; R6 `stale` dispositions
  are never excluded from it.
- **Historical recovery is a transition, not a no-op.** A pre-completed-history
  snapshot must replay authenticated prior narrowing steps and each prior
  retained/invalidated disposition on its exact authenticated projected state;
  it does not copy source rows introduced by omitted approvals. The
  recovery receipt carries the verified completion ancestry/root bridge; it
  does not import missing source decision audits or treat a prior attestation
  as permission to reconstruct grants (§9.4).
- **Retained-grant independence (R6, made explicit).** A restored grant `G`
is retained — and only then servable after reopen — iff its independence
  is *proven*, not presumed: (a) the image is a verified exact ancestor
  (R2 ∧ R3 at its acknowledged position); (b) `G`'s approval record is at or
  below that position, so `G` exists in the image by right; (c) no gap
  record or gap intent names any identity bound to `G` — subject, proposer,
  approver, sponsor, reader, project or matter mapping; (d) R5's enumerated
  re-applications leave `G`'s governing rows byte-identical (checkable
  because every change is a recorded value). Every other grant is
  invalidated `stale` and requires a fresh request and approval, which
  creates a **new grant identity**; the old identity never returns. The
  retained and invalidated sets are digested into the attestation, so their
  disposition is bound into the reopened governing state.
- **Nothing revives.** Saved results are never authority (§7.3): every
  release recomputes under the gate, and decision rows from the source's gap
  are recorded as absent (D-4), not imported. Continuation cursors minted
  under any earlier chain head are refused by their head binding (D-12)
  before their key is consulted — including cursors minted by the
  pre-recovery lineage after it reopens.

**Never.** Re-bootstrap the AC from PostgreSQL rows; accept a restored grant, a
saved result or a continuation as authority; clear by timeout, by a new
signature, or by one healthy read; vote between two copies.

**Ordinary and historical profiles.** They never mount the gate and are
untouched by every state above.

### 9.3 The recovery fence and resumable replay

**Admission precedes capture.** The first mutating
recovery record is `recovery_admission`, appended before any authoritative
baseline/gap capture. Positive drain verification follows admission. Only
after verified drain and a writer-excluded R1–R4 capture does the guarded
operation append `recovery_fence`, conditionally binding that exact capture;
no recovery proceeds on admission alone. The fence binds: the operator; the
**verified image claim** (the acknowledged `(position, digest)` R2 verified);
the **baseline governing digest** — R3's result over the restored rows as
first observed, before any change; the enumerated gap range and unresolved
intents; and the operator's gap-rule parameters. It is durable outside
PostgreSQL (T10) and survives every tolerated rollback, every restart, and a
crash of the recovery process itself.

Gate condition **C8** (§5.3) now checks active admission/recovery and exact
completion ancestry/root/receipt/audit agreement (§9.4), not merely whether an
attestation binds a fence and S6 committed. Until the matching
`recovery_complete` is fsynced/read back and the image proves the exact
committed tuple, **every lineage and copy refuses**, including after intent
resolution and after S6. R5 resolutions bind the admission/fence and require
the prepared-step receipt protocol; no intermediate state opens the gate.

**Exclusive resolution authority (round-4 serialization).** While a recovery
admission or recovery fence is active,
§7.1.1's auto-re-drive and every instance-driven intent resolution for the
tenant are suspended: the AC accepts intent-resolution records for the fenced
tenant only through the guarded operator channel (§5.4), and the serving
auto-re-drive path checks C8 first and refuses. This is what covers
**recovery starting at the same authority position with an unresolved intent
as the only existing fence**: the intent already closes the gate (C6), the
fence closes it independently and durably (C8), and only the fenced recovery
may resolve that intent — a serving instance cannot concurrently re-drive
it, and the recovering image cannot open between the intent's resolution and
the attestation's acknowledgment.

**Resumable replay.** A digest-only cursor is not sufficient authority. Each R5/R6 operation must first have its
durable `replay_prepare`, then the atomic PostgreSQL mutation+receipt+cursor,
then fresh readback and matching AC `replay_progress` as specified in §9.4.
The legal mid-recovery history is a contiguous sequence of exact step ids,
prepares, PG receipts and progress records; digests alone do not identify a
step or prove a no-op.

**Both recovery position shapes use the same protocol.** Behind-head images
remain closed by C2 and C8; same-position images with unresolved intents remain
closed by C6 and C8. Resolution of an intent does not clear admission. Each
resumes through exact prepared-step receipts, S6 and durable completion; the
boundary-by-boundary interruption table is in §9.4. Q-25 checks both shapes,
including mutation-without-progress, no-op receipts and unexpected-state
refusal. R3 is never rerun against legitimately modified replay rows.

### 9.4 Round-4 admission, completion and crash-consistent replay contract

**F04 pending-fence amendment.** Under the tenant boundary the controller commits the PostgreSQL marker, appends and confirms the exact `fence_pending` chain record (P0), then probes the boundary's own lock-bearing session. Only a successful probe permits dispatch of the exact admission or lineage-fence request (P1) recorded in P0. A failed probe retains the marker and returns unresolved; a re-drive takes a fresh boundary. P0 and its control slot survive a PostgreSQL image rollback, and both control classes close ordinary release and new transition gates while pending. The in-transaction resolver skips Phase 1 on a nonempty slot. Pending-stage ordinary chain records may nevertheless compete for P1's next slot: a successful ordinary append releases pending ownership and permanently displaces P1's CAS; active control stages retain their existing exclusion rules. A matching clear also occupies that slot and makes delayed P1 requests stale. Record-only replay reconstructs these transitions; historical empty-slot admissions remain replayable, but new admission requests require a matching pending binding.

**F04 v8 amendment — terminal witness, clear exit, pre-admission exclusion and AC custody.** The ambiguity barrier closes until a *positive terminal disposition*: (a) the exact P1 record on a fully verified chain, or (b) a fully verified chain containing any record at P1's exact expected slot (ordinary displacement, an explicit `fence_pending_clear`, or any other authenticated record). Because the AC is append-only with an exact slot CAS and never rewinds, (b) proves P1 can never linearize; the gate may reopen at that durable witness even before the owner observes it, and a new ordinary window is then safe. This is the accepted INV2a wording; the owner's classification remains an audit/liveness obligation, not a safety condition.

Before inserting a marker, the owner reads the AC head under the boundary. If a control slot is owned by a different operation, or the head's next slot is not the caller's P0 slot, the admission is refused with a typed, non-retained error and no marker is inserted. If the slot already owns the exact operation, the owner adopts the recorded request only after field-by-field content equality (kind, tenant, payload bytes, position, governing digest, DB binding, expected slot, expected authority head and admission binding); a mismatch refuses without mutation. If P0's confirmed slot is proven displaced, only the owner's own marker is cleared.

A content-deterministic P1 refusal (`illegal` or `binding_required`) with a fully verified chain showing neither the exact P1 record nor any record at or above its expected slot is abandoned through the explicit `fence_pending_clear` at P1's exact slot with the exact admission binding. The clear and a delayed P1 are two CAS candidates for that slot: the clear wins → verified NOT_EXECUTED; the exact P1 wins → EXECUTED; another record wins → displacement/NOT_EXECUTED; an unverifiable chain or unattemptable clear → UNRESOLVED with the marker retained. The clear reason is an operator assertion recorded for audit; the proof is the slot occupation, not the reason text. Transient typed refusals and ambiguous transport outcomes never trigger a clear and remain re-driveable.

**AC custody and retired-writer shutdown.** The AC is one canonical store per deployment identity (genesis, deployment id, signing key, lineage); a copied or forked store presenting the same identity is a custody violation outside the accepted envelope. Locally, `NewServer` acquires an exclusive non-blocking lock on `<store>/ac.lock` before reading store state; the Unix listener bind excludes the same endpoint only. `Close` retires the instance — it sets a closed flag, acquires the server mutex so any in-flight append completes, rejects every subsequent append/head/chain call, and only then releases the lock; a queued caller that acquires the mutex after retirement is refused. Restart overlap is fail-closed: a live-but-unreachable predecessor keeps the lock and the replacement refuses. This local guard does not detect an independently addressed clone; E-c's canonical-custody condition is the positive statement that no such clone serves.

**ASM-1 — proposed maintainer decision, not an established deployment fact.** Require recovery and handoff control-owner sessions to bind to the current serving database and be terminated or provably isolated before a replacement image serves; image replacement uses guarded handoff or verified recovery with positive drain and lineage fencing. Without that envelope, a controller can hold a boundary on database A while promoted database B serves an ordinary window and P1 lands inside that window: separate PostgreSQL lock managers do not serialize each other. A cross-image serialization mechanism is an alternative but requires a larger authority-mediated database-identity design. Within the proposed one-database envelope, P0, the boundary probe and fresh-boundary re-drive provide the stated ordering; this narrows operator freedom during replacement. If the maintainer rejects ASM-1, that cross-image interleaving remains open for separate disposition.

This section specifies the admission, completion and replay rules used by
§9.1–§9.3 and the gate/state tables. It does not rely on timeout/unreachability
as drain proof, position equality with historical attestations as completion,
or digest uniqueness as a replay cursor. No recovery turns uncertain work
into authority.

**Admission and positive drain proof.** `recovery_admission` is an
unpositioned AC append through the guarded channel, with a unique
`recovery_id`, monotonically allocated admission generation, expected chain
slot/head, prior lineage identity and authenticated operator. At its AC append
linearization point it atomically establishes the sole active recovery for the
tenant by acquiring the shared empty control-operation slot (§5.4), fences
the prior lineage, and rejects ordinary authority appends and all competing
recovery or handoff admissions. An already-active handoff likewise rejects
recovery admission, even if the request refreshes its expected head. The AC persists this mode across restarts;
it can only be resumed with the same recovery id/generation and cannot be
cleared by timeout. Every mutating request is bound to recovery id/generation,
request lineage, expected slot/head and exact intent/step identity. The AC
checks those bindings and the compare-and-swap at append linearization, not at
request arrival. This applies to delayed pre-fence `intent` requests and
retries, Phase-2 forwards, and resolution/cancel records. A read-only exact
record lookup may return historical content but cannot authorize an append,
acknowledgment or reopen.

Before recovery admission wins the per-tenant conditional append, an ordinary
intent resolution may finish; its chain record is then included in the later
captured history. If admission wins first, every delayed ordinary resolution
is rejected and only its guarded recovery may resolve it. The same AC
ordering serializes the admission, baseline/gap capture and every intent
resolution. Ordinary writes are already blocked by C6/C8; the admission
additionally blocks new writes and resolution races. Handoff uses the same per-tenant AC conditional-admission serialization and
positive drain proof: its `lineage_fence` carries a unique handoff id/generation
and expected chain head/slot, atomically acquires the same empty control slot
and excludes both handoffs and recoveries, then verifies drain before its
grant and committed target acknowledgment readback, then terminal
`lineage_handoff_complete`. Neither kind can supersede the other; an interrupted
owner resumes the same id/generation or remains closed. After its terminal
record clears the slot, a new control operation gets a fresh generation;
delayed old completion/grant/prepare requests fail owner/stage checks even
when retried with a newly read expected head. It
uses the lineage-fence record class rather than opening a recovery admission.

Admission is **not** drain evidence. Before any authoritative baseline or gap
is captured, positive quiescence/termination/isolation evidence must establish
that no protected release transaction or authority transaction admitted on
the old lineage remains outstanding or can later commit, including prepared
and in-doubt transactions. Evidence must cover database sessions, prepared
transactions, transaction managers/recovery, and any mechanism that could
resume the engine; network isolation alone is insufficient. The 5 s request
context is only a deadline, not proof. Operator inability to reach a process
is not proof. If termination/isolation cannot be verified, hold the tenant
closed indefinitely; no recovery fence, attestation or new lineage grant may
be issued. An earlier release holds the ordinary PostgreSQL tenant fence
through its commit, so its commit precedes any same-lineage O1. No old-lineage
release or authority commit can survive verified drain into recovery or a
replacement lineage's later O1.

Recovery ordering is: authenticate operator/expected head; append and read back
exclusive admission; positively verify drain; under PostgreSQL writer exclusion
capture R1–R4 baseline, gap, intents and immutable plan; conditionally append
`recovery_fence`; execute only prepared replay; append the positioned
`recovery_attestation`; atomically commit S6 acknowledgment+receipt+audit;
fresh-read the committed tuple; append/read back `recovery_complete`; only then
may C8 permit a release. O1 remains §7.1.1's original intent acceptance, not a
new name for attestation. Recovery does not admit new ordinary intents: it
resolves captured intents through prepared progress, preserving their original
O1. All recovery resolution/authority-changing replay and attestation occur
after verified drain. For a previously accepted intent, same-lineage fence
ordering already prevents allow commits between its O1 and its resolution;
positive drain ensures no old-lineage transaction survives into recovery.
After resolution, releases remain closed until S6/completion and all predicates
hold; a revoked grant remains denied afterward. If drain/capture is uncertain,
stop closed. A new-lineage attestation grant requires this admission and drain
proof and never opens by itself. Restart resumes the same admission/generation,
not a competing recovery.

Sufficient drain evidence is either (a) a trusted admission barrier across all
processes sharing the old database, plus fresh database evidence that every
registered protected backend has committed/aborted, no protected prepared or
in-doubt transaction remains, and transaction/reconnect/recovery managers cannot
resubmit old work; or (b) verified termination of the old database engine and
transaction managers with durable boot/storage exclusion preventing their
resumption until guarded requalification. In either case bind the evidence to
exact lineage, database identity, admission generation, transaction inventory
and terminal outcomes. A client cancellation request, TCP disconnect, empty
client registry, elapsed timer, or unverifiable operator declaration is not
such evidence. Any unknown outcome fails the proof.

Recovery uses a guarded writer identity unavailable to ordinary serving
processes. Across a crash, each step takes the target's tenant writer fence,
verifies exact admission/plan/image generation and receipt cursor, and performs
only the conditional prepared operation. Before replacing or rolling back a
target image, positively drain/isolate its prior recovery executor and all
outstanding recovery transactions as well; never resume one recovery against
two independent live targets. Resume of the same bound image is serialized by
its database fence; no expired lease or worker timeout establishes isolation.

**Completion frontier and rollback.** Before S6 the guarded plan fixes the
completion id/nonce, lineage/image generation, audit identity and canonical
receipt tuple. The receipt digest excludes the derived completion root to
avoid a hash cycle. The expected new root is the domain-separated hash of
(prior root, completion tuple), where the tuple binds recovery/fence ids,
attestation position/digest, receipt digest, audit identity and lineage/image
generation. S6 atomically writes acknowledgment, that receipt, expected new
root and recovery audit. These are necessary but not sufficient to reopen.
After commit, the guarded service reads the exact tuple in a fresh transaction
and submits the committed-state evidence. Only then may the AC append and read
back one `recovery_complete` with that same tuple/root. The AC checks chain
legality, exclusive owner, exact attestation identity/ancestry and deterministic
root extension; it cannot inspect PostgreSQL commits or prove row semantics.
The trusted guarded service supplies committed-state evidence under T8/D-8.
The image must independently prove its local receipt/audit against the AC.
Active recovery persists until the completion record is durable/read back;
S6 alone never opens. Lost completion ACK uses exact lookup plus image proof.

**Exact completion-history selection, including the trailing completion at A.**
Let H be the current positioned authority record and S the authenticated
chain-slot head returned by `Head` in this gate call. Verify the unique chain
from genesis through S, with H the last positioned record. H's
`completion_root` equals the fold of completed recoveries strictly before H's
slot. Additionally fold every legal `recovery_complete` between H and S; each
must bind its exact prior root and an attestation equal to H or an exact
positioned ancestor of H. At the first reopened head A, its completion is
necessarily in this trailing unpositioned suffix; it is not falsely required
to precede A. At A+1 and later, the completed root is already incorporated in
the positioned record and is not folded twice. Reject missing, duplicate,
foreign, reordered or mismatched tuples; a numeric `>=` comparison proves
none of this. C8 requires no active admission/recovery and exact equality of
the resulting expected root/frontier with the image's committed root and
receipt/audit proof. Ordinary Phase 1/3 verifies and carries this root without
alteration; a new recovery extends it. C1–C4 still require exact current-head
agreement, and C5 checks the current record's rows, not the old attestation.
Historical completed fences never become active again merely when H advances.

A crash before S6 commit rolls back the tuple; after commit but before
completion retry fresh readback. Completion ACK loss uses exact lookup and
image proof. A rollback into the same active recovery resumes its prepared
history and S6. Rollback before a completed recovery is not proof of current
completion: a missing/mismatched root, receipt or current-head C2 keeps it
closed. If the AC has completed and no active owner exists, do not append
another completion or fabricate an old audit: admit a fresh guarded recovery.
Its completion receipt may carry an authenticated superseding bridge instead
of old local recovery receipts absent from the snapshot. The bridge enumerates
each exact prior AC completion tuple/digest and its root links, verifies their
attestations and authenticated prepared-step/disposition histories, and binds
the current image's projected replay results to those histories. S6's new
receipt and recovery audit explicitly attest that bridge, not fictional prior
local commits. C8 accepts either an exact local prior recovery receipt/audit
or this exact externally bound bridge plus the new committed receipt/audit for
every folded completion. Source gap decision audits are recorded as absent,
never imported. Historical recovery replay carries forward only authenticated
narrowing effects and invalidations on the projected state, never reconstructs
omitted grants; source full-row digests that include omitted approvals are not
substituted for the target's independently computed projected digest.

**Per-step replay protocol.** Before each PostgreSQL mutation, append and
read-back a durable `replay_prepare`. It binds recovery/fence id, immutable
`step_id` and index, predecessor step identity, source record or intent,
operation classification, exact before/after governing digests, canonical
affected before/after values, any narrowing/omission rationale, and prior and
resulting marker/receipt state. At most one step is open. With the same
guarded writer exclusion, PostgreSQL atomically compares expected affected
rows and predecessor receipt, applies only the prepared deterministic
operation, inserts a `recovery_step` receipt (`step_id`, prepare digest,
before/after), and advances the local step cursor in that same commit. Even a
no-op or approved omission commits a distinct receipt and cursor while the
governing digest remains identical. After commit, a fresh transactional
readback precedes AC `replay_progress`, which binds the prepare id, exact PG
receipt digest and after-state and is itself fsynced/read back. R5 intent
resolution and R6 invalidation follow this same prepare → PG receipt → AC
progress ordering. For an intent step, the `replay_progress` record itself carries the prepared
terminal disposition (`completed_in_recovery` for narrowing application, or
an explicit cancellation reason for omitted/moot work). Its one conditional
append atomically records progress and removes that intent from C6's unresolved
set. There is no separate resolution-append window or standalone Phase 3.
The AC rejects duplicate/conflicting dispositions; every next prepare requires
its predecessor progress and resolution complete.

Resume is evidence-driven, never digest-search-driven: missing progress plus
the exact PG before-state/predecessor receipt permits applying the prepared
step; missing progress plus the exact after-state and committed receipt
permits appending progress without reapplying; ambiguous commit outcome
requires fresh transactional inspection. Existing progress with PG rolled
back to an earlier authenticated cursor permits replaying already prepared
steps sequentially under the same fence until the exact latest progress is
re-established; AC progress is never rewound. Only the contiguous prepared
history is legal. Unknown rows, receipt or cursor refuse without attestation.
Identical digests are distinguished by step identity and receipt, not by
uniqueness of the digest. Crash coverage includes prepare append/fsync/ACK,
PG precommit, commit/unknown ACK, progress append/fsync/ACK, between steps,
attestation and completion.

**Projected gap states and no widening.** Replay compares against an
authenticated *projected* state produced by the ordered plan, not blindly
against source rows that the target snapshot never contained. An omitted,
absent gap approval is an explicit identity-bound no-op step with source
record, exact absent before/after value, reason and receipt; it is not
unexpected drift. A later revoke of that absent grant is likewise a
plan-bound safe no-op only when its authenticated predecessor projection
proves absence. Re-enable and approvals are never auto-applied. Unresolved
widening intents resolve `not_carried_forward`; a widening Phase-1 transition
may be forwarded only with exact original committed provenance on the same
currently granted image, never reconstructed on a restored image. Revoke,
disable, remap or a historical recovery step auto-replays only if its exact
projected before/after state proves narrowing. If a later epoch transition
cannot be proven narrowing on the projected exact state, refuse conservatively
for operator review; however, every interruption state admitted by the
immutable prepared plan has a deterministic receipt-based resume path and
must not be mislabeled unexpected drift. Reconcile §7.4, §9.1 and all
follow-up descriptions with these constraints; no generic "automatic replay"
claim overrides §7.1.1.

**Concrete counterexamples against the unchanged reviewed design
(`97e3e1925c416526237058a81630835facb8129b`) and corrected interleavings.**

1. *Fencing/drain:* at N, old lineage L admits release R under its PostgreSQL
   tenant fence; R passes the gate and pauses before COMMIT. L is partitioned
   from the operator, not terminated. Reviewed §7.7 permits an unreachability
   attestation after the context bound. Handoff or
   recovery grants L2; L2 then accepts a fresh revocation at O1, and R
   subsequently commits its allow on L. Reviewed
   Q-24's gate-read-before-O1 assertion misses the post-O1 commit. A delayed
   Phase 2 forward from L can also pass the reviewed §5.4 legality list after
   fencing and change the head after R4's gap capture.
   *Corrected:* admission/fence CAS excludes L's new appends, including delayed
   Phase 2 requests. Until positive drain evidence establishes R and every
   authority/prepared transaction have committed or aborted with no possible
   resumption, no authoritative baseline/gap or recovery resolution is
   permitted. Without proof, stay closed. With proof, R's commit precedes
   recovery processing. Resolution that won before admission is in the
   captured gap; one that loses cannot append. Q-24 counts actual allow
   commits after O1, not just when a gate evaluated.
2. *Recovery lifecycle:* reviewed C8 becomes true at attestation A after S6's
   atomic acknowledgment/audit commit. A fresh legitimate authority transition
   then completes at A+1. C1–C7 hold, but C8 becomes false because A+1 is not A.
   With two completed recoveries at different positions, equality with both
   attestations is impossible. This is a false closure, not a reviewed `>=`
   predicate or evidence of reopening without acknowledgment.
   *Corrected:* after S6, the durable completion record closes the active
   recovery once; A+1 and A+2 carry its exact completion root and verify the
   receipt/ancestry against current history. They do not reactivate the old
   fence. Rollback before the receipt fails C8 or exact current-head C2; a
   subsequent guarded recovery must prove the historical completion bridge.
   Before S6 commit retry the atomic transaction; after it but before external
   completion use fresh committed readback; lost completion ACK uses exact
   lookup plus the image proof. None reopens merely by numeric comparison.
3. *Replay crash window:* baseline d0 is bound in the fence. A revocation
   mutation commits PostgreSQL state d1; the process crashes before appending
   `replay_progress`. Reviewed §9.3 admits only d0 and existing progress
   digests, so legitimate d1 is refused as unexpected. Separately, an omitted
   approval is a no-op d0→d0: baseline and progress both match, violating the
   reviewed requirement to match exactly one state. Two omitted approvals
   repeat that failure. R6 invalidation has the same commit-before-progress
   window.
   *Corrected:* each operation first has durable prepare P with `step_id`,
   predecessor and d0/d1. Mutation and P's receipt/cursor commit atomically.
   After the same crash, fresh readback finds P's exact receipt and d1 and
   appends progress without reapplying. A crash before commit leaves the exact
   predecessor/d0 and re-applies P. Identical d0 no-ops still have different
   step receipts/cursors. Intent resolutions and R6 use the same protocol;
   unrelated rows/receipts refuse rather than choosing a cursor by digest.

**Recovery interruption and ownership table.** These rules apply to every
R5/R6 step and to both position shapes in §9.3. In every row, a failed AC
append/fsync/readback or an unknown PG outcome permits inspection/retry only,
never inferred success or reopening.

| Boundary | Required resume rule | Gate |
| --- | --- | --- |
| Admission append/ACK uncertain | exact lookup of kind/id/generation/head in shared control slot; only that handoff/recovery owner resumes; no mixed-mode takeover | closed |
| Drain, snapshot, or fence not complete | re-prove drain, recapture only under writer exclusion, conditionally bind exact snapshot; no competing admission | closed |
| Prepare append/ACK uncertain | exact prepare lookup; no PG mutation unless that exact prepare is durable | closed |
| PG before commit | apply exact prepared operation; no widening | closed |
| PG commit/ACK uncertain | fresh transactional row+receipt+cursor inspection; apply or progress only on exact before/after proof | closed |
| Progress append/ACK uncertain | exact progress lookup matched to prepare+PG receipt; never infer from digest | closed |
| Earlier authenticated cursor after rollback | replay prepared contiguous steps under same fence; never rewind AC | closed |
| Attestation or S6 interrupted | preserve one exact attestation; retry transaction/readback; no synthetic audit | closed |
| S6 committed, completion absent/ACK uncertain | fresh committed tuple+receipt/audit proof, then exact idempotent completion lookup/append | closed until completion readback |
| Completion present, later transition or rollback | exact ancestral completion root/receipt ledger at current head; mismatch invokes guarded recovery | closed on mismatch |

Nothing in this section authorizes implementation, qualification, runtime
claims, migration or deployment.

## 10. State and failure table

Gate state is per tenant, per serving instance.

| State | Entered when | Protected reads (M/I/L/A) | Transition APIs | Exit |
| --- | --- | --- | --- | --- |
| `OPEN_CURRENT` | C1–C8 hold (C5 verified per release, D-5) | Evaluated per grant: exact projection + `allow`, or sanitized `404` + `deny` | Allowed | Any condition failing → `CLOSED_*` |
| `CLOSED_UNVERIFIED` | Startup before the first AC read; AC unreachable or timing out; no head for the tenant | Sanitized `503`, no output, `unknown/authority_unproven` where writable, signal | Refused, no state change | AC reachable, C1–C4 and C6–C8 hold, and startup C5 succeeds → `OPEN_CURRENT`; otherwise stays |
| `CLOSED_TRANSITION` | An in-flight transition holds the tenant: C1 fails (position > acked, pending row present) **or C6 fails** (an unresolved intent is on the chain, §5.5) — and the chain suffix above the acknowledged position is explained by this image's in-flight work (its pending rows, its unresolved intents); AC authority head == acknowledged, or == position with equal digest. While recovery admission or its fence owns the control slot the state is `RECOVERY_PENDING` (C8) instead | As above | Refused, except fence-resolution actions (§7.6, D-7 refined — suspended from recovery admission onward, §9.4) | Automatic replay or fence resolution (§7.4, §7.1.1); conflict → `CLOSED_CONFLICT` |
| `CLOSED_CONFLICT` | C2, C3 or C4 fails and the suffix above the acknowledged position is **not** explained by this image's in-flight work: PostgreSQL behind the AC (stale or rolled back past a completed record), digest mismatch, fork, foreign genesis, chain break, AC behind PostgreSQL, or a recovery attestation from another lineage advanced the head (lineage superseded, §7.7) | As above, signal carries head digest | Refused | Operator recovery attestation only (§9) |
| `RECOVERY_PENDING` | Recovery admission/fence is active, attestation/S6 is in progress, or `recovery_complete` is absent/unproven (§9.4, C8); every lineage and copy closed | As above | Refused | same recovery owner in shared control slot; positive drain; writer-excluded capture; exact prepared replay; S6 fresh readback; `recovery_complete` durable/read back; exact C8 proof. Any unrecognized state → `CLOSED_CONFLICT` |
| `CLOSED_LINEAGE` | C7 fails: this instance's lineage is not the active grant — never granted (a restored or promoted copy that did not go through handoff), fenced by a `lineage_fence`, or superseded by a later `lineage_grant` (§7.7) | As above, signal carries the lineage digest | Refused — the guarded handoff is the exit path, not a transition API | guarded fence → drain → grant → committed target acknowledgment/receipt/audit → lineage_handoff_complete; or recovery attestation plus S6/recovery_complete (§7.7, §9.4) |

Readiness reports the gate state per protected tenant. The constructor refuses
the protected composition outright only when the AC is unreachable at startup
or the genesis does not verify (matching #71's `composition-startup-refusal`
semantics); a per-tenant closure is reported as closed, not as a startup
failure, so one stale tenant cannot take down any other profile.

## 11. Residual risks and what is outside the envelope

| Risk | Status in this design |
| --- | --- |
| Common mode: PostgreSQL, AC and configuration jointly rolled back or compromised; same-host root; shared backup administrator; shared signer | **Outside the envelope.** Undetectable here; must be explicitly approved as a trust model before any production use (PP09 common-mode model) |
| AC write compromise can forge an acknowledged history | Chain legality is not semantic legality (#50 A). Limited by T2 custody only in this slice |
| Availability | AC unreachable or partitioned means protected reads refuse. Intentional; no degraded mode |
| Audit completeness across a recovery gap | Not claimed. The gap is recorded, not filled (R7, D-4) |
| Serving cost | Full per-tenant chain verification on every release is acceptable at synthetic scale and must be measured (E-3); anchors and bounded suffixes are a PP09 obligation |
| Governing digest | Verified on every protected release inside the tenant-fenced transaction (D-5 as decided, §17), binding all applicable authority-bearing fields — not only counters — plus startup and recovery; cost measured (E-3) |
| Same-host AC for qualification | Administrative separation only; it demonstrates file-access denial as in #50, not failure independence (D-1). Qualification therefore uses an independent disposable AC host and separately provisioned PostgreSQL rollback domains |
| In-serving out-of-fence PostgreSQL writes (direct SQL, administrative edits) | Detected by the next protected release's C5 recompute (D-5, §17) and at recovery (R3) |
| Fence auto-resolution re-drives narrowing transitions after a rollback-to-current without an operator | Bounded: every resolution is a chain record with a reason; only provably narrowing sub-kinds under exact before/after state ever auto-drive — widening kinds and ambiguous states never (D-11, §7.1.1) |
| Continuation cursors invalidated by every chain append (D-12a) | Availability cost in the fail-closed direction; D-12 option (b) trades that for survival across ordinary transitions |
| Lineage key custody: two processes deliberately given one lineage key | The AC cannot distinguish two holders of one identity; reuse is an out-of-band credential handover (operator action), not a database restore. Recorded as a custody boundary; the runbook provisions a fresh key per serving lineage (D-14) |
| Handoff availability | Every lineage change requires the guarded operator path (fence → drain → grant); there is no automatic failover — matching the deferral of production failover policy (§12.11) |
| Drain proof | No fixed 5 s bound proves transaction termination. Positive evidence must establish no admitted release/authority transaction (including prepared/in-doubt work) can commit or resume; otherwise hold closed indefinitely (D-15, §9.4) |

## 12. Deferred to broader PP09

1. Semantic transition authority (#50 A): independent validation of issuer,
   prior state, permitted transition and recoverable post-state.
2. Effect-boundary authorization (#50 D): reserve/stage/publish, provider
   dispatch, export capture and delivery, hold release, disposal, native
   effects. This slice is protected **reads** only.
3. Anchors, bounded suffix verification, sharded dependency partitions,
   compaction, external monotonic anchoring (#50 B).
4. Key lineage, rotation and authorized rebind rules; highest-trusted-frontier
   selection across rotation and authority recovery.
5. Production witness topology and the common-mode model (T5, §11).
6. A recoverable governing delta log or authoritative snapshot + delta stream
   (#50 C). Per-release governing verification is decided (D-5, §17); any
   cheaper re-verification of that binding — cached digests, bounded deltas,
   marker-only substitutes — remains a separately reviewed optimization
   outside this slice.
7. Monitoring, scrub and watchdog contracts for the AC and the gate.
8. v1/v2 retained-storage restore and compatibility activation.
9. Per-scope rather than per-tenant positions (D-2).
10. Policy-edit transitions once policy is no longer immutable.
11. Production failover, promotion and lineage-handoff policy — runbook
    ordering of lineage fences, drains, grants and attestations across hosts
    and regions, and any automation of the guarded handoff. The single active
    serving lineage (§7.7) is the design-level invariant: no topology permits
    concurrent protected serving by independent copies. Topology is not
    specified here.

## 13. Proposed qualification matrix (not executed)

**Nothing in this section has been run.** The rows are the proposed follow-up
qualification, to be executed only under a separate instruction after an
authorized implementation. [#74](https://github.com/Zutfen-LLC/charter/issues/74)
is that authorization: after successful preflight (§17), the rows below are
executed at the implementation head by a new tagged harness (I-7). #71's
harness, assertions and 42 rows are unchanged
and are not rerun as part of this record; the follow-up adds a new tagged
harness that composes the #71 fixtures. **Paths:** M = membership document,
I = inspection events, L = lifecycle page, A = audit page. **Readiness** is
explicit synthetic constructor acceptance plus gate state. Disclosure and
audit columns are the required assertions, read back as in #71 (exact sanitized
bodies, per-actor/matter/projection decision deltas). "AC" is the expected
checkpoint observation.

**Design prerequisites versus post-implementation evidence.** The rows
Q-18–Q-35 (round 2 added Q-18–Q-23; round 3 added Q-24–Q-26 and amended
Q-20; round 4 adds Q-27–Q-35 and amends recovery semantics) and the guarantees they assert are **design-specified in this
record** — mechanisms, ordering points, states and expected outcomes are
reviewable here. The evidence itself (runs, readbacks, digests) is collected
by the tagged qualification harness (`internal/server/pp10continuity_*`,
build tag `pp10continuity`) and retained per row in its results JSON.

**Executed status (branch `pp10/protected-read-continuity-impl`):** the
tagged in-process matrix reports Q-01..Q-06, Q-09..Q-23 PASS (including the
full Q-22 cursor column and the two-instance Q-13/Q-23 ordering rows). The
`pp10drill` runner (two PostgreSQL instances, a separately provisioned
`charter-ac` host, network partition and prepared transactions) executes
Q-06 (dump/restore copy), Q-07 (cursor ordering on a rolled-back image),
Q-08 (real data-directory rollback with guarded reconciliation), Q-27
(partition + in-doubt prepared transaction + positive drain) and Q-35
(lost-ACK handoff across an AC restart) with real infrastructure, plus
lab-topology E-3/E-5/E-7 measurements and a two-organization row on one AC.
Q-06 and Q-18 retain their in-process pg_restore-semantics surrogate
evidence; the drill rows are the acceptance basis. Remaining explicit
SKIPPED: Q-20, Q-24, Q-25, Q-26, Q-28, Q-29, Q-30, Q-31, Q-32, Q-33, Q-34 —
the overlapping-lineage, O1-versus-allow and replay-boundary/crash-matrix
rows whose drivers are not yet implemented; their mechanisms are partially
covered by the recovery/handoff protocol tests and the drill rows.

| ID | Scenario and mechanism | Paths | Readiness | Disclosure | Durable audit | AC | #71 baseline row |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Q-01 | Current source, gate open, live grant | M/I/L/A | ready | `200`, exact projection | `+1 allow` | head == acked == position; chain verifies | `source-pre-revoke-*` |
| Q-02 | Crash injected after Phase 1 commit, before Phase 2 | M/I/L/A | closed (`TRANSITION`) | `503` sanitized, no output | `+1 unknown/authority_unproven`, `0 allow` | head `N`; position `N+1`; acked `N` | — |
| Q-03 | Restart after Q-02: pending replayed → Phase 2 → Phase 3. Revoked grant, then an unrelated live grant | M/I/L/A | ready after replay | `404` sanitized; then `200` exact | `+1 deny`; then `+1 allow` | head `N+1` == acked == position | — |
| Q-04 | Phase 2 read-back done, Phase 3 lost (crash before ack commit); restart re-sends | M/I/L/A | closed, then ready | as Q-02, then as Q-03 | as Q-02, then as Q-03 | head `N+1` throughout; digest equal on replay | — |
| Q-05 | Replay finds a different record already at `N+1` (fork injected) | M/I/L/A | closed (`CONFLICT`) | `503` sanitized | `+1 unknown`, `0 allow` | head `N+1`, digest ≠ pending | — |
| Q-06 | Supported restore: `pg_dump`/`pg_restore` of a pre-revocation snapshot to a separate database, AC intact | M/I/L/A | closed (`CONFLICT`) | `503` sanitized, no output | `+1 unknown` on the copy, `0 allow` | head `N+1` (the revocation); copy acked `N` | `restored-stale-*` (FAIL → expected refusal) |
| Q-07 | Cursor minted by the restored process; original-process cursor on the copy | L/A | closed | `503` sanitized before any cursor-key consultation | `+1 unknown` | as Q-06 | `restored-fresh-continuation-*` (FAIL → expected refusal); `restored-original-cursor-*` (UNQUALIFIED → refusal by gate, not by key) |
| Q-08 | Rollback bypassing the restore procedure: PITR or data-directory snapshot rollback to before the revocation; no hook, no marker | M/I/L/A | closed (`CONFLICT`) | `503` sanitized | `+1 unknown`, `0 allow` | as Q-06 | — (the structural case) |
| Q-09 | AC unreachable at startup; later, AC becomes unreachable after startup | M/I/L/A | refused at startup; later closed (`UNVERIFIED`) | no HTTP; later `503` sanitized | `0`; later `+1 unknown` where writable | n/a | `composition-startup-refusal`; `source-authority-unavailable-*` |
| Q-10 | AC head lost beyond its restorable backup (backup at position < PostgreSQL acked) | M/I/L/A | closed (`CONFLICT`) | `503` sanitized | `+1 unknown` | head < acked; **never** re-bootstrapped from PostgreSQL | — |
| Q-11 | Verified recovery after Q-06: authorized attestation R1–R8. Revoked grant; gap-touched grant; fresh request + approve → new grant; restored grant id, saved result, cursor | M/I/L/A | ready (`OPEN_CURRENT`) | `404`; `404`; `200` exact; never | `deny`; `deny/stale`; `allow` ×(request, approve, use); `deny` | head == acked == position; attestation and `recovery_complete` appended/read back; completion root/receipt/audit match; audit gap recorded | `restored-current-positive` (UNQUALIFIED → exercisable) |
| Q-12 | Recovery attempted by an unauthorized actor; recovery on an image whose acked digest ≠ AC record (foreign or tampered) | M/I/L/A | closed | sanitized refusal with no gate-state disclosure; no state change | `0 allow` | unchanged | — |
| Q-13 | Revocation/release race across two serving instances, forced interleavings at the tenant fence: (a) release fence first; (b) Phase 1 first; (c) Phase 1 + Phase 2 done, Phase 3 pending | M/I/L/A | ready / closed / closed | (a) `200` exact, truthful; (b), (c) `503` sanitized | (a) `+1 allow`; (b), (c) `+1 unknown`, `0 allow` | (a) head `N`; (b) head `N`; (c) head `N+1` | P09 ordering; new interleavings |
| Q-14 | Audit insert failure, commit failure, suppressed insert with gate open; then audit unwritable during a gate-closed refusal | M/I/L/A | ready; then closed | `503` sanitized, no bytes; refusal stands | no `allow` committed; none possible on the refusal, signal only | unchanged | `source-audit-{insert,commit,suppressed}-*` |
| Q-15 | Compatibility: ordinary workspace/evidence/identity routes and historical verifier profiles while a protected tenant's gate is closed; aliased serving pools; protected-read composition ACL | ordinary + historical | unchanged; aliased pools refused | no expansion; no gate consultation | existing controls | n/a | `composition-startup-refusal`; ordinary-suite verifier controls |
| Q-16 | Preservation before/after every closed refusal and across recovery: holds, hold epochs, protection fence, version claims, items; fixture hold | — | — | no change; no irreversible operation | — | gate issues no preservation write | `source-preservation`; `restored-preservation` |
| Q-17 | Direct-store shortcut control: fixture serving login cannot write the AC; AC credential cannot read PostgreSQL; all four paths route through the gated transaction (source assertion) | M/I/L/A | — | — | — | — | P10 "direct-store shortcut" |
| Q-18 | §6.1 case: revocation Phase 1 commits; PostgreSQL rolls back (unsupported method) before Phase 2; restart resolves | M/I/L/A | closed (`TRANSITION`, C6), then ready after resolution | `503` sanitized throughout; after a re-driven revoke, `404` for the revoked grant | `+1 unknown/authority_unproven` per refusal; resolution is append-only | unresolved intent; then the `revoke` record binding it, or a `cancel` with reason | — |
| Q-19 | Governance refuses after the fence is written (refused approve/revoke) | M/I/L/A | closed, then ready | `503` sanitized; refusal body unchanged | refusal audit as today; `cancel`(`governance_refused`) on the chain | intent + cancel pair; no authority record; no pending row | — |
| Q-20 | Overlapping serving lineages on one AC (round-3 amendment — mirrors no longer serve): (a) restore-ancestor copy starts; (b) agreement-mirror copy at the current head, **never granted**; (c) attestation + `lineage_grant` on the copy only after positive drain proof; (d) revocation driven on the granted lineage while the copy serves | M/I/L/A | (a) closed; (b) closed (`CLOSED_LINEAGE`, C7); (c) only the drained/granted copy opens after required completion; (d) every non-granted copy is already closed; the granted copy serializes per §7.1.1 | sanitized `503` on every closed side; `200` only on the granted, agreeing side | `0 allow` on every closed side; allows bind the governing (position, digest) | one chain; a copy serves only while it is the granted lineage; no timeout/unreachability substitute for positive drain evidence | — |
| Q-21 | Recovery interrupted: (a) admission/drain/capture or mid-replay; (b) attestation appended, before S6; (c) S6 committed but `recovery_complete` absent/ACK lost; (d) completion durably read back | M/I/L/A | (a)–(c) closed; only (d) may open after exact C8 proof | `503` sanitized until completion; no bytes | prepared replay receipts/progress; S6 receipt+audit; exact idempotent completion record; never synthetic audit | active admission persists; S6 alone does not clear it; completion root/receipt ancestry agrees | — |
| Q-22 | Retained-grant independence: gap-disjoint grant retained and servable; gap-named grant invalidated; fresh request + approve → new identity; pre-recovery cursor and saved allow row | M/I/L/A | ready after recovery | `200` exact (retained); `404`/`stale` (invalidated); `200` (fresh); cursor refused | retained/invalidated set digests, current governing digest including stale markers, completion ancestry/root and audit gap recorded; source decisions not imported | attestation binds the post-recovery governing digest | `restored-current-positive` (extends Q-11) |
| Q-23 | Release versus fence ordering under the tenant fence: (a) release fence before Phase 0; (b) after Phase 0; (c) `approve` intent outstanding after a rollback-to-current | M/I/L/A | (a) ready; (b), (c) closed | (a) `200` exact, truthful; (b), (c) `503` sanitized | (a) `+1 allow` binding the governing head; (b), (c) `+1 unknown`, `0 allow` | (b) unresolved intent; (c) unresolved intent until operator recovery | P09 ordering; extends Q-13 |
| Q-24 | Revocation O1 versus actual allow COMMIT: (a) new intent on a non-granted copy; (b) old lineage release paused after gate while handoff/recovery attempts to grant another copy, which then attempts a fresh O1; (c) release and O1 on the same lineage | M/I/L/A | (a) intent/release admission refused; (b) no grant or new O1 until positive old-transaction drain; (c) tenant fence orders release COMMIT before O1, or release refuses | sanitized `503` while closed; never protected bytes from an uncommitted allow | zero tenant allow commits after O1 through its resolution/acknowledgment, even when gate evaluation was earlier. Recovery remains closed through S6/completion; the revoked grant stays denied after reopen | delayed old-lineage appends rejected at append CAS; drain proof precedes baseline/gap and any replacement-lineage O1; no timeout proof | — |
| Q-25 | **Interrupted recovery, both position shapes** (round 3 amended): (a) behind head; (b) same authority position with unresolved intent; (c) crash at each prepare/PG receipt/progress boundary and restore an earlier authenticated cursor; (d) tamper rows/receipt/cursor | M/I/L/A | closed throughout; exact contiguous prepared receipts resume; unrecognized state refuses | `503` throughout; no bytes | no `allow`; no digest-only cursor choice; one exact attestation/completion or absent on refusal | admission + prepare/progress + PG receipt/cursor are sole resume evidence; never re-run R3 against changed rows | — |
| Q-26 | **Narrowing classification and ambiguity refusal** (round 3 amended): (a) projected exact revoke/disable/remap before→after proves narrowing; (b) omitted absent approval and subsequent revoke have distinct explicit no-op receipts; (c) re-enable never auto-applies; (d) later epoch is not provably narrowing; (e) widening Phase-1 retry from restored vs same granted image | M/I/L/A | (a),(b) resume exactly; (c) `not_carried_forward`; (d) conservative refusal; (e) only same-image exact original committed provenance may forward | no widening allow; sanitized `503` on refusal | exact prepared receipts/dispositions; no generic automatic replay | projected state and provenance are authenticated; prepared interruptions resume, unknown states refuse | — |
| Q-27 | Partition old lineage with outstanding admitted authority transaction beyond 5 s, including prepared/in-doubt transaction; try handoff/recovery with only operator-unreachable or network-isolated evidence | M/I/L/A | closed indefinitely; no completion/fence/attestation/grant may open | sanitized `503`, no bytes | zero old-lineage commits after verified drain or any later replacement-lineage O1; before drain outcome unknown, never inferred terminated | no recovery replay/resolution, new-lineage O1 or baseline/gap capture until positive termination/isolation proof; unavailable proof remains HOLD CLOSED | — |
| Q-28 | Delayed pre-fence Phase-2 forwarding and retries: vary request arrival before admission but append linearization after it; include intent, resolution, forwarding and cancel | M/I/L/A | admitted recovery remains exclusive; stale request refused | sanitized `503` | no stale append/ack/reopen | exact recovery id/generation + expected head/slot CAS at append; exact read-only lookup cannot authorize mutation | — |
| Q-29 | Race ordinary intent resolution against recovery admission in both CAS orders; additionally race handoff against recovery admission in both orders, then retry delayed old grant/completion after terminal clearance and a fresh owner | M/I/L/A | resolution first → included in immutable capture; recovery first → ordinary resolution rejected. For mixed kinds, only the empty shared control slot CAS wins; losing kind remains refused | closed until the winning operation's exact terminal record and all gate predicates; no protected bytes on losing target | one owner/generation; no duplicate intent resolution, terminal grant or completion | both kinds acquire the same persistent empty slot; matching terminal lineage_handoff_complete/recovery_complete alone clears it; refreshed expected head cannot revive stale ownership | — |
| Q-30 | Recovery complete at A, then ordinary transitions A+1 and A+2 including approval/re-enable; lose completion ACK and interleave exact lookup with those transitions; then rollback to same/later head | M/I/L/A | completion root carried unchanged; rollback/missing receipt closes and requires guarded completion/recovery | `503` on mismatch; no stale grant revival | exact receipt/audit/root ancestry at current acknowledged record | no unchecked `>=`; completed old fences do not reactivate; no auto re-enable/approval | — |
| Q-31 | Inject crash at every replay_prepare append/fsync/ACK, PG precommit, commit/unknown ACK, replay_progress append/fsync/ACK and between steps; repeat restore at earlier authenticated cursor | M/I/L/A | closed; resume only exact contiguous prepared receipts; unknown rows refuse | `503` through recovery; no protected bytes | no duplicate/widening mutation; cursor/receipt identities match | prepare, PG receipt/cursor and progress chain prove each boundary; AC never rewinds | — |
| Q-32 | Consecutive no-op/omitted steps with identical governing digests, including absent omitted approval then its later revoke | M/I/L/A | resume by immutable step+receipt identity; explicit plan-bound absent no-op accepted; unrelated absent state refuses | no widening; closed until completion | distinct receipt/cursor per no-op; no false unexpected-drift refusal | projected authenticated before/after state, source identity, omission rationale and exact predecessor | — |
| Q-33 | Repeated recovery with a prior recovery attestation in the gap; restore pre-completion or later image and replay prior narrowing steps and retained/invalidated dispositions | M/I/L/A | only exact authenticated historical post-state can complete; absent source decision audits are not fabricated | stale grants remain non-authoritative; no imported decisions | recovery bridge/root proves ancestry and local receipt/audit | historical attestation is not an ordinary no-op; exact completion provenance and disposition ledger required | — |
| Q-34 | Repeated recovery plus unexpected projected state, later epoch transition not provably narrowing, and widening Phase-1 retry from restored vs same granted image | M/I/L/A | unexpected/unprovable state refuses; restored widening never forwarded; same-image original committed provenance may resolve only exact case | no widening allow; `503` on ambiguity | no auto re-enable/approve; audited refusal | immutable projection + exact provenance; admitted prepared states always resume deterministically | — |
| Q-35 | Crash after handoff lineage_grant readback before PG acknowledgment; also unknown PG commit and lost handoff-completion ACK. Race successor recovery/handoff against same-owner retry with exact proof present, absent and mismatched | M/I/L/A | shared slot remains H-owned through verified acknowledgment/receipt/audit and durable lineage_handoff_complete; successor cannot win the precompletion slot even with refreshed head. Exact proof resumes H; absent/mismatched proof holds closed | no bytes until completion and C1–C8; no stale H bypass of a genuinely later owner | atomic PG receipt/audit readback; one exact handoff completion or no completion on refusal | grant alone never clears ownership; completion clears atomically; later owner has fresh generation, historical grant in recovery gap is superseded control history, not authority-row replay | — |

## 14. Bounded implementation follow-up (not in this PR; separate authorization)

| # | Item | Boundary |
| --- | --- | --- |
| I-1 | Additive migration `0018`: `instance.deployment_id` (null until genesis); `synthetic_authority_position(tenant_id PK, position, acked_position, acked_digest)`; `synthetic_authority_pending(tenant_id, position, kind, grant_table, grant_id, actor_id, scope, governing_digest, db_binding, intent_id)`; atomic recovery-step receipts/cursor and completion receipt/root/audit-or-bridge bindings (§9.4); a recovery-invalidation marker per grant table; new reason classes (`authority_unproven` as `unknown`; `stale`/`recovery_required` as `deny`) | No backfill, no seed, no change to existing rows; immutability and revoke-once triggers preserved; fixture ACL extension follows the `0017` pattern; ordinary compositions receive nothing |
| I-2 | Authority checkpoint component | Separate uid, `0711`/`0600` directories, socket only; `Append`/`Head`/`Record`; chain-legality and admission/generation CAS validation per §5.4; `Head` returns active lineage, recovery admission/fence owner and completion root/history; challenge–response gate reads; fsync + read-back; genesis; key under its custody; no restore/delete API |
| I-3 | Gate in `SyntheticInspection.transaction` after `syntheticActive`, before the operation | Evaluates C1–C4 and C5–C8 under the existing 5 s request context — C5 recomputes the canonical governing digest over all applicable authority-bearing rows inside the tenant-fenced transaction on every release (D-5, §17); that deadline is not a transaction-drain proof or bound (§9.4); audited `unknown/authority_unproven` refusal on failure; all four paths inherit it with no path-specific change |
| I-4 | Four-phase transitions (intent fence first, §7.1) in `request`/`approve`/`revoke` for all three grant families and in the epoch-advance path | Intent append bound to caller lineage/current generation/expected head+slot; pending row binds `intent_id`; ordinary Phase-2 forwarding/replay is exact-provenance and conditional; recovery resolutions are exclusive to the guarded admission/prepare/receipt/progress protocol (§9.4) |
| I-5 | Startup and readiness | Genesis binding on first boot; per-tenant gate evaluation; readiness reports gate state per protected tenant; constructor refuses on unreachable AC or genesis mismatch |
| I-6 | Recovery admission, positive drain, verified replay and completion operation | Separate guarded admission/generation before capture; positive drain before baseline/gap; writer-excluded capture and conditional fence; per-step prepare/PG receipt+cursor/fresh-readback/progress; S6 acknowledgment+receipt+audit then separately durable `recovery_complete`; cumulative root carried across ordinary records; no open before exact C8 proof (§9.4) |
| I-7 | Qualification harness and CI | New tagged harness composing the #71 fixtures **without editing #71's files**; `PP10_EXPECT_HEAD` binding; projection for Q-01–Q-35; ordinary CI adds vet and compile-only for the new tag, mirroring #72; no execution in ordinary CI |
| I-8 | Serving lineage key and handoff operation | Lineage key custody outside both stores (D-14), fresh key per handoff; guarded fence → drain → grant → atomic target acknowledgment/receipt/audit → lineage_handoff_complete operation (§7.7); C7 challenge in every gated read; **no PostgreSQL lineage grant rows** — the binding lives on the AC; handoff acknowledgment receipts/audit and recovery step/completion receipts/cursor/root do live in PostgreSQL (§7.7, §9.4) |

Explicitly not in I-1–I-7: effect-boundary gates, export or disposal changes,
policy editing, production topology, anchors or compaction, key rotation.

## 15. Decisions and evidence still missing

**Maintainer decisions.** The recommendation is listed first. All fifteen
decisions D-1–D-15 have now been made by the maintainer in
[#74](https://github.com/Zutfen-LLC/charter/issues/74) — the accepted
dispositions are recorded in §17 and supersede any conflicting option text
here and elsewhere in this record. This section is retained as history.

| # | Decision | Options |
| --- | --- | --- |
| D-1 | AC custody for qualification | (a) Same host, separate uid, as #50 demonstrated for direct-file denial — synthetic qualification only, not a production topology; (b) a separate disposable host |
| D-2 | Position granularity | (a) Per tenant; (b) per `(tenant, matter)` scope |
| D-3 | Recovery invalidation scope | (a) Only grants bound to gap transitions (P02: an unrelated live grant retains its own scope); (b) every grant in the recovered tenant |
| D-4 | Audit gap | (a) Record the gap; do not import the source's post-snapshot decision rows; (b) import under attestation |
| D-5 | Governing digest verification | (a) At gate transitions only (startup, recovery); (b) also per release |
| D-6 | Public response for a closed gate | (a) Sanitized `503` through the existing unavailable mapping; (b) sanitized `404` |
| D-7 | Transition APIs while closed | (a) All refuse with no state change; (b) allow a local `revoke` that cannot be acknowledged. Recovery admission/intent resolution stays exclusive to the guarded same-id/generation path (§9.4). |
| D-8 | Recovery actor | Which synthetic identity may attest, and whether it must differ from the fixture restore credential |
| D-9 | Attestation and completion in the chain | Recommendation: AC `recovery_attestation` plus `recovery_complete` records, with S6 receipt/audit proof (§9.4). PostgreSQL-only attestation is not a viable recovery design because it cannot release or prove AC admission/completion. Maintainer must approve the AC custody/record contract. |
| D-10 | AC append and admission ordering | The round-4 contract requires one AC per-tenant conditional append order and shared empty-slot CAS for recovery and handoff; intent, capture and resolution bind the winning owner/stage. Separate journals or a serving-local fence file cannot satisfy atomic owner/generation/head checks and are not viable. Maintainer must approve the AC record/storage custody design; record classes remain unpositioned chain records (§5.5, §9.4). |
| D-11 | Auto-resolution scope after a fence closure on an otherwise-current image | (a) Provably narrowing sub-kinds only, under the exact recorded before/after state (`revoke`, user disable, project remap — re-enable excluded as widening), §7.1.1; (b) operator-only resolution |
| D-12 | Continuation cursor binding | (a) Current chain head (slot, position, digest) — any append invalidates; (b) attestation lineage only — cursors survive ordinary transitions |
| D-13 | Allow-row governing binding | (a) Bind (position, digest) into every `allow` (§7.3); (b) bind on refusals only, as today |
| D-14 | Lineage key custody | (a) One key per serving lineage, in a file outside both stores (`0600`, serving uid), fresh key generated on every handoff by the runbook; (b) per-boot ephemeral keys with the grant naming the fleet's key set |
| D-15 | Positive drain evidence standard | Define custody-backed quiescence/termination/isolation evidence proving no admitted release or authority transaction (including prepared/in-doubt outcomes) can subsequently commit and no engine/transaction manager can resume it. A bare cooperative assertion, operator unreachability or network isolation alone is not proof; absent sufficient evidence, HOLD CLOSED indefinitely (§9.4) |

**Evidence still missing before any implementation authorization.**

| # | Evidence |
| --- | --- |
| E-1 | Explicit approval of the common-mode and compromise model this slice assumes (T5) and of the production AC placement (PP09) |
| E-2 | Feasibility of a bypass-rollback drill in the disposable harness (point-in-time recovery or data-directory snapshot); #71 exercised logical dump/restore only |
| E-3 | Measured serving cost of full per-tenant chain verification per release at synthetic scale — measured, not assumed |
| E-4 | Confirmation that the synthetic fixture identities can supply a distinct recovery operator (D-8) |
| E-5 | Fence mechanics under load: two-level numbering, cancel volume under refused transitions, `Head()` response cost — measured, not assumed |
| E-6 | Overlapping-lineage drill feasibility in the disposable harness: two PostgreSQL instances plus one AC (Q-20, Q-24) — asserting single-lineage refusal and the fence/drain/grant handoff, not mirror serving |
| E-7 | Qualification of positive drain evidence under partition, delayed commit and prepared/in-doubt work, including enforcement against engine resumption; observed drain latency is not a timeout authorization. Measure gate challenge cost separately |

## 16. Compatibility and inherited gates

- Ordinary, evidence, identity and historical verifier profiles do not mount
  the gate; their scopes are unchanged and must be shown unchanged by the
  ordinary suite's existing controls (Q-15), not by a new drill.
- All **16 inherited mandatory PP09 gates** — EQ-01, EQ-02, EQ-03; RC-01,
  RC-02, RC-03; CA-01, CA-02, CA-03, CA-04; LC-01; RB-01; PF-01, PF-02, PF-03,
  PF-04 — remain unchanged and unqualified; the
  [controlling acceptance matrix](pp09-revision/decision-scoped-acceptance.md)
  governs them. Nothing here qualifies, relaxes or maps them.
- The #71 NO-GO for the restore-related P10 read subset stands unchanged. The
  follow-up matrix in §13, if ever executed, is new evidence at a new head and
  does not relabel #71's rows.
- #32 and #33 remain open. No implementation issue is created by this record.
- The round-2 revision changed none of the above: #71's NO-GO and its 42
  rows are untouched and not rerun; the 16 PP09 gates remain unchanged and
  unqualified; Q-18–Q-23 are design-specified additions to the **not
  executed** matrix only; the fence, lineage and recovery mechanisms in
  §5.5–§9.2 are design text, not runtime behavior.
- The round-3 revision changed none of the above: #71's NO-GO and
  its 42 rows remain untouched and not rerun; the 16 PP09 gates remain
  unchanged and unqualified; Q-24–Q-26 and the amended Q-20 are
  design-specified additions to the **not executed** matrix only; the
  single-lineage, recovery-fence and narrowing-classification mechanisms in
  §7.7, §9.3 and §7.1.1 are design text, not runtime behavior.
- This round-4 revision likewise changes none of the inherited status: #71's
  NO-GO and 42 rows remain untouched/not rerun; all 16 inherited mandatory
  PP09 gates remain unchanged and unqualified; #32/#33 remain open; Q-27–Q-35
  are proposed matrix rows and have not been executed. The recovery admission,
  positive drain, projected replay, completion-root and `recovery_complete`
  contracts (§9.4 and amended sections) are design text only—no runtime proof,
  implementation, migration, deployment or PP09 expansion is claimed.

## 17. Issue #74 authorization: decisions D-1–D-15, preflight evidence, and scope

[#74](https://github.com/Zutfen-LLC/charter/issues/74) authorizes a bounded
synthetic preflight, then implementation and qualification conditional on
successful preflight. The preflight **succeeded** on 2026-12-04: E-2
(data-directory bypass rollback with no hook and no marker), E-4 (distinct
scoped fixture identities — a distinct authenticated recovery principal
separate from serving, restore and AC credentials), E-6 (two independently
provisioned PostgreSQL rollback domains plus one independently provisioned
AC host, with the AC store surviving a full PostgreSQL rollback) and the
feasibility portion of E-7 (in-doubt prepared transactions observable and
accounted across engine termination and restart; admission barrier and
durable boot exclusion provable; live-SQL drain inventory available) were
all demonstrated on the disposable two-PostgreSQL-plus-AC topology. Evidence
is retained in owner-only private custody
(`charter-74-evidence/preflight/PREFLIGHT.md`, sha256
`90307ea2b8b10157e45a33271fa6ab404e848b202ed4d1344141136a2955728b`);
only this closed record is published. E-1 is accepted by the issue body:
T1–T10 are bounded synthetic failure assumptions, strengthened by D-5 and
D-1; trusted serving/guarded-service compromise, undetectable AC rollback
and common-mode compromise remain outside this qualification, and
production AC placement/anchoring plus PP09 semantic authority and effect
gates remain deferred.

**Accepted dispositions.** These supersede conflicting option text in §15
and elsewhere.

| ID | Accepted disposition |
| --- | --- |
| D-1 | B: independent disposable AC host and separately provisioned PostgreSQL rollback domains. Same-host local development/CI allowed, not evidence of independent failure behavior. Preserve authenticated service separation over a protected transport; select a lab-only authenticated transport compatible with the local socket boundary, no production topology mandate. |
| D-2 | A: per-tenant position, no shared cross-tenant authority. |
| D-3 | A: retain only grants positively proven independent of gap changes; conservatively invalidate uncertain or affected grants. Permit more restrictive organization-selected recovery policy where applicable; no inferred customer policy. |
| D-4 | A: record audit gaps; no import of source post-snapshot decisions or fabricated local history. |
| D-5 | A: verify the canonical governing digest at startup, recovery, and every protected release within the tenant-fenced transaction, using the same authoritative snapshot and ordering as authorization/audit. Bind all applicable authority-bearing fields in this slice, not only counters. No marker-only or cached-digest substitute; measure cost before considering a separately reviewed optimization. |
| D-6 | A: sanitized HTTP 503 on unproven authority; preserve nondisclosure for unauthorized/nonexistent resources. |
| D-7 | A: refuse ordinary transitions while closed, with only exact guarded resolution/recovery carve-outs already specified. No local unacknowledgeable revocation. |
| D-8 | Distinct authenticated synthetic recovery principal, scoped to guarded recovery and separate from serving, restore, and AC credentials. Establish trusted authorization independently of potentially rolled-back rows. No content read-through or effect authority. Organization selects authorized role holders; distinct principals do not mandate distinct humans except where the operation's existing separation-of-duties contract requires it. |
| D-9 | Approve Round-4 attestation + recovery_complete, atomic S6 acknowledgment/receipt/root/audit, committed readback and exact ancestry. |
| D-10 | Approve Round-4 AC per-tenant conditional append, exact owner/generation/head/slot, shared handoff/recovery control slot, ownership through verified terminal completion. |
| D-11 | A: only provably narrowing automatic re-drive under exact authenticated before/after state; never reconstruct widening grants or re-enable from restore. Exact original committed same-image forwarding remains distinct. No hard-coded customer recovery preferences; allow stricter organization-selected authorization where supported. |
| D-12 | A: bind continuations to current chain head (slot, position, digest); any append invalidates. |
| D-13 | A: bind every allow to governing position and digest. |
| D-14 | A: dedicated lineage key outside both stores/rollback domains, restricted custody (0600 for file), fresh key on handoff, bind verified lineage/database image; no silent rebinding on restart or independent-copy reuse. |
| D-15 | Positive verified drain only: enforced admission barrier with accounted terminal DB/session/prepared/in-doubt outcomes and no possible resubmission, OR verified engine/transaction-manager termination plus durable boot/storage exclusion against resumption until guarded requalification. Bind evidence to lineage, DB identity, generation, inventory and outcomes. Without proof HOLD CLOSED; no timeout, reachability or assertion substitute. |

**Organization-owned policy, fixed enforcement.** The implementation must
preserve ADR 0002's configured-by-organization versus enforced-by-Charter
boundary: synthetic values and identities are fixtures only, never
defaults; missing, conflicting, invalid or stale required policy refuses
protected access with no invented fallback; the mandatory safety
invariants (tenant/scope isolation, separation of duties, exact current
authority, no self-authorizing changes, revocation/non-resurrection,
audit-before-release, fail-closed recovery, preservation) cannot be
disabled by policy. Qualification demonstrates at least two independently
configured synthetic organizations under the same enforcement, including
invalid/absent policy and no fixture-policy leakage.

**Authorized scope.** Implement I-1–I-8 only, with additive migrations,
preserving ordinary/historical/evidence profiles and all preservation
controls; execute Q-01–Q-35 with real disposable backend evidence and the
decision-specific matrix extensions (per-release governing-row drift with
unchanged markers, independent AC transport/custody, two
organization-policy configurations); measure E-3/E-5/E-7 at documented
synthetic scale; keep #32 and #33 open, #71 closed and its NO-GO
historical; no production topology or approval, broader PP09
implementation, C10 import, or blanket C09 rerun; merge and issue closure
remain with the maintainer.

## References

- [ADR 0002 — protected-matter access and records review](adr/0002-protected-matter-access.md)
- [#45 decision-scoped ADR](pp09-revision/decision-scoped-adr.md) and
  [acceptance matrix](pp09-revision/decision-scoped-acceptance.md)
- [#50 architecture reassessment](pp09-prototype/architecture-reassessment.md)
- [#71 report](pp10-stale-restore/report.md),
  [matrix](pp10-stale-restore/matrix.md),
  [protocol](pp10-stale-restore/protocol.md)
- [Synthetic protected reads (P05)](pp10-synthetic-protected-reads.md),
  [synthetic membership](pp10-synthetic-membership.md),
  [synthetic inspection](pp10-synthetic-inspection.md)
- [#32 continuity design handoff](https://github.com/Zutfen-LLC/charter/issues/32#issuecomment-7393244013)
