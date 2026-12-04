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

**Revision 2 — design review round.** This head resolves the four findings
from the maintainer review of the round-1 record (`2bfac63`): the Phase 1
rollback window (intent fence: §5.5, §7.1 Phase 0, §6.1, §7.1.1); serving
lineage and fencing (§7.7); recovery as a crash-safe transition with a
computed post-recovery governing digest (§9.1–§9.2); and the protocol, state
table and proposed qualification matrix extended together (§7.1, §7.4, §10,
§13 rows Q-18–Q-23). Round-1 text is preserved except the passages named in
the PR record; everything else is additive. Nothing here is implemented,
simulated or qualified; the #71 NO-GO, the inherited PP09 gates and the open
state of #32/#33 are unchanged.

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
walkthrough); §7–§8 protocol and the #50 findings (§7.1.1 ordering points and
cancellation; §7.7 serving lineage and fencing); §9 verified recovery (§9.1
crash-safe transition; §9.2 post-recovery binding); §10 state and failure
table; §11–§12 residual risk and PP09 deferrals; §13 proposed qualification
matrix; §14 bounded follow-up; §15 open decisions; §16 compatibility.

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
qualification matrix mapped to #71's paths.

**Out of scope.** Authorization at any effect boundary (writes, export,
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
| T8 | **Serving processes and in-serving writes.** The gate is evaluated by the serving process, which is trusted; a compromised instance holding the AC peer credential can append chain-legal records or simply skip the gate. PostgreSQL row writes made outside the fenced transition paths (direct SQL, administrative edits) are not detected per release: marker equality (C1–C4) proves chain agreement, while the rows-to-markers binding is verified only at gate transitions (C5) and at recovery (R3). This is T1's "untrusted as evidence of currency" made explicit; per-release or periodic in-serving re-verification stays deferred (D-5, §12.6). |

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
records** (`intent`, `cancel`), which reserve and resolve transitions without
occupying a position (§5.5). Every record occupies one chain sequence slot;
authority records additionally carry the position:

| Field | Meaning | Why it is bound |
| --- | --- | --- |
| `deployment_id` | Created once at AC genesis; copied into `instance` for diagnostics; **pinned in the serving configuration** | A record from another deployment refuses even if a key were shared |
| `tenant_id` | Governed tenant | Scope of the chain and of the position |
| `position` | (Authority records only.) Strictly authority-head `+ 1` per `(deployment, tenant)`; the AC refuses any other value. Fence records carry no position (§5.5) | Monotonic position with no gap; the AC is the only component that can assign it |
| `prev_digest` | Digest of the previous record in the tenant chain — the previous slot, which may be an authority record or a fence record (§5.5); the tenant chain starts from the pinned genesis digest | Lineage: exact ancestry, no fork |
| `transition` | `{kind ∈ approve, revoke, epoch_advance, recovery_attestation; grant_table; grant_id or actor_id/project_id; actor; (project, matter)}`, plus `applied` — the kind's exact replayable values (the `revoked_at` value written, the epoch values set) — and, for a record resolving an intent, its `intent_id` (§5.5) | The governed scope and what changed, exactly replayable on recovery (R5) and on fence re-drive (§7.1.1) |
| `governing_digest` | Digest of a canonical serialization of the tenant's authority-governing rows **after** the transition: every protected grant `id`/`revoked_at` in the three grant-bearing tables; `users.protected_membership_epoch`; `projects.protected_membership_epoch` and `matter_id` | Proves the database rows are the rows that produced this position (#50 finding C) |
| `db_binding` | PostgreSQL transaction identity at Phase 1 commit (WAL LSN and transaction id) | Diagnostics and reconciliation only; **not** a currency proof (it is inside T1) |
| `digest` | `H(deployment_id, tenant_id, position, prev_digest, transition, governing_digest, db_binding)` | The exact identity of the acknowledged history at this position |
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
| C5 | (Gate transitions only: startup, recovery, not per release) the governing digest recomputed from PostgreSQL rows equals the governing digest bound in the current authority record — the head record's `governing_digest`, or, when the head is a recovery attestation, its **post-recovery governing digest** (§9.2) | Rows that are not the rows that produced the position |
| C6 | The AC's unresolved-intent set for the tenant is empty: every `intent` record (§5.5) has a later authority record binding its `intent_id`, or a later `cancel` naming it | A transition was **accepted** (fence written) and has neither completed nor been cancelled — including after a PostgreSQL rollback erased its pending row (§6.1) |

**What marker equality does and does not bind (review qualification).**
C1–C4 compare markers — positions and digests carried by PostgreSQL rows and
by the chain. They prove that this PostgreSQL image claims exactly the
acknowledged chain history: **chain agreement**, not row agreement. Row
agreement — that the grant, epoch and `revoked_at` rows are the rows that
produced the acknowledged position — is proven only where `governing_digest`
is recomputed and compared: C5 at gate transitions (startup, recovery) and
R3 during recovery. Between gate transitions the design presumes rows change
only through the fenced transition paths; an out-of-fence row write inside
that window is outside the per-release envelope (T8), with per-release or
periodic re-verification deferred (D-5, §12.6). Nothing in this record
asserts that matching position and digest markers alone prove the rows match.

### 5.4 Who controls the checkpoint

The AC runs under its own OS identity with its own storage and key custody,
exposing three operations over a socket with peer-credential authentication of
the serving process: `Append(record)`, `Head(tenant)` — returning the
authority head (position, digest), the chain slot head, and the
unresolved-intent set (C6) — and `Record(tenant, position)`.

`Append` validates **chain legality only**: the peer is an authenticated serving
instance; every record's sequence slot is slot-head `+ 1` and `prev_digest`
links; an authority record's `position` is authority-head `+ 1`; `kind` is in
the allowed set; the required bindings are present (`applied` values for
authority records); an authority record may bind an `intent_id` only if that
intent is unresolved, and a `cancel` must name an unresolved intent — one
resolution per intent; `deployment_id` matches the AC's genesis. It then fsyncs, reads the record back, and only then
acknowledges. It never rewinds, never overwrites, and exposes no restore or
delete operation. It does **not** evaluate governance (who may revoke, whether
the prior state permitted the transition): that stays in the fenced PostgreSQL
transaction, and the release-time agreement C1–C3 proves that the PostgreSQL
transition and the AC record are the same event. The full semantic transition
authority that #50 finding A requires is a PP09 obligation (§12).

### 5.5 Intent records: the pending fence

Two record classes share the chain. **Authority records** (approve, revoke,
epoch_advance, recovery_attestation) carry a `position` exactly as §5.1
specifies and are the only records that advance the acknowledged position.
**Fence records** — `intent` and `cancel` — carry no position; they occupy
the next chain **sequence slot** (strict slot-head `+ 1`, linked by
`prev_digest` like every record) and never change the authority head.

| Fence record | Fields | Written when | Resolved when |
| --- | --- | --- | --- |
| `intent` | `intent_id`; the full transition payload (kind, `grant_table`, `grant_id`/`actor_id`/`project_id`, actor, scope, requested_by); `deployment_id`, `tenant_id`, `prev_digest`, `digest`, `signature` | Phase 0 (§7.1), under the tenant fence, **before any PostgreSQL commit** | A later authority record binds its `intent_id` (completion, Phase 2), or a later `cancel` names it |
| `cancel` | `intent_id`; `reason ∈ governance_refused, subject_absent, already_effect, not_carried_forward, superseded`; actor; the chain links and signature as above | The cancellation paths of §7.1.1 | — (a `cancel` *is* the resolution) |

A fence record's `digest` covers its own field set — `deployment_id`,
`tenant_id`, slot, `prev_digest`, the intent payload or the cancellation
reason, and the actor — and its `signature` is the AC key over that digest,
exactly as for authority records. The AC validates fence legality on every
append as §5.4 specifies. The
gate's C6 fails while any intent is unresolved — **that is the pending
fence**: from the instant a transition is accepted, every protected release
for the tenant refuses until the intent completes or is explicitly cancelled.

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
**including its fence records (§5.5): intent records are chain records, not
PostgreSQL rows**; the serving configuration (`deployment_id`, genesis digest, verifying key); the AC
signing key. If all of these are rolled back or compromised together, the
design cannot detect it — this is the common-mode limit in §11, not a claim.

**Rollback that bypasses the supported restore procedure.** The gate does not
depend on *how* PostgreSQL reached its current state. C1–C4 and the fence
condition C6 are evaluated on every protected release and at startup, whether the database was produced by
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
   instance resolves the intent against the current image. A revocation
   whose grant is present and unrevoked is re-driven through Phase 1–3 —
   the image is current, so this is ordinary protocol operation, not
   recovery. A revocation whose target is absent or already revoked is
   resolved by a `cancel` record carrying that reason (moot — nothing is
   left open). An `approve` intent is never auto-driven after a rollback:
   it stays closed until operator recovery resolves it as
   `not_carried_forward`. Every branch appends an auditable chain record;
   none reopens by silence or by timeout.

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
| 0 | AC | Under the same tenant fence, **before any PostgreSQL commit**: append the `intent` record (§5.5) carrying the full transition payload; fsync + read-back | Every protected release for the tenant refuses from this instant (C6). **The acceptance is durable outside T1** |
| 1 | PostgreSQL | Apply the transition; `authority_position := authority_position + 1`; insert a `pending` row (`position, kind, bindings, governing_digest, actor, db_binding, intent_id`); append the transition's own audit row; **COMMIT** | Refused to readers since Phase 0 (C6) and by the pending row (C1). The rows are not yet durable against rollback, but the accepted intent is (since Phase 0); not yet acknowledgeable |
| 2 | AC | Any serving instance forwards the pending record; the appended authority record binds the pending row's `intent_id`, resolving the fence (§5.5). The AC validates chain legality, fsyncs, reads back, returns the `digest`. Replay-safe: if the AC already holds `position`, it returns the existing record; the instance compares digests — equal, continue; different, **fork** → `CLOSED_CONFLICT` (incident, §7.4) | **Durable against the tolerated rollback** (since Phase 2) |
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

### 7.1.1 Ordering points, acknowledgments, and completion or cancellation of pending work

**Exact ordering points** for a revocation of grant `G` on tenant `T` (the
same shape holds for every authority transition):

| Point | Store | Meaning | Caller-visible effect |
| --- | --- | --- | --- |
| O0 | — | The revoke API is invoked under the tenant fence | nothing yet |
| O1 | AC | `intent` record appended, fsynced, read back | revocation **accepted**; from here no protected release for `T` can commit an allow |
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

**Completion.** An intent completes when its authority record is appended
(O3) and acknowledged (O4). Completion is idempotent: re-sending returns the
existing record, digests compare equal, Phase 3 re-runs (§7.4).

**Cancellation.** An intent is cancelled only by an explicit `cancel` chain
record naming it, with a reason from a closed set: `governance_refused`
(Phase 1's fenced governance refused after the fence was written — the
refusing instance appends the cancel before returning the refusal),
`subject_absent` or `already_effect` (resolution found nothing left to apply
— moot), `not_carried_forward` (operator recovery resolving a widening
intent in a gap, §9), `superseded`. Cancellation is auditable chain history,
not deletion: acceptance remains on the chain permanently, so a cancelled
revocation intent never re-opens anything by silence — the target was
provably moot or the refusal is recorded.

**Auto-resolution scope (D-11).** When a fence closure is found on an image
that is otherwise current (§6.1), serving instances auto-re-drive only
**narrowing** intents — `revoke` and `epoch_advance` — re-running Phase 1
governance against the live rows first. `approve` intents are never
auto-driven on any image that did not itself commit their Phase 1; they
resolve only by completion on the original lineage or `not_carried_forward`
under recovery. A narrowing re-drive whose governance refuses for any reason
other than a moot target leaves the tenant closed for operator recovery.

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

Either instance may forward either pending record: digests are deterministic in
`(content, prev_digest)`, so the forwarding instance is irrelevant. Phase 3 may
be applied by any instance and sets the acknowledged position to the highest
*contiguous* acknowledged position. A release on any instance observes the
PostgreSQL tuple under the fence and the AC head inside the same call, so a
transition's Phase 1 committed by instance A makes instance B's next release
refuse (C1) until A's or B's Phase 2–3 complete.

### 7.3 Protected release — all four paths

Inside the shared tenant-fence transaction, in this order:
`syntheticActive` → **gate (C1–C4, C6)** → the path's existing live checks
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
| Phase 1 commit and Phase 2 | position `N+1`, acked `N`, pending present | authority head `N`; intent unresolved (C6) | `CLOSED_TRANSITION` | Automatic: on restart any instance replays the pending row → Phase 2 → Phase 3 → `OPEN_CURRENT` |
| Phase 0 and Phase 1 (crash between) | unchanged, no pending row | unresolved intent | `CLOSED_TRANSITION` (C6) | Automatic: re-drive Phase 1 (governance re-checked on live rows) → Phase 2 → Phase 3; refusal → `cancel`(`governance_refused`) |
| Phase 2 read-back and Phase 3 (lost acknowledgment) | position `N+1`, acked `N`, pending present | head `N+1` | `CLOSED_TRANSITION` | Automatic: re-send returns the existing record; digests equal → Phase 3 → `OPEN_CURRENT` |
| Phase 2 with a conflicting record already at `N+1` | pending digest ≠ AC record | head `N+1`, different digest | `CLOSED_CONFLICT` | **No automatic resolution.** Incident; operator recovery (§9) |
| Inside Phase 3 | transaction atomicity: acked or not | head `N+1` | as above | As above |
| Inside a release after the audit insert, before commit | rollback | unchanged | unchanged | No output, no `allow` (unchanged from #71) |
| AC unreachable at any point | unchanged | unknown | `CLOSED_UNVERIFIED` | Protected reads refuse until reachable and C1–C4 and C6 hold; no timeout-based reopening |
| PostgreSQL rolled back at any point after Phase 2 (any method) | acked `≤ N` | head `≥ N+1` | `CLOSED_CONFLICT` | Operator recovery (§9) |
| PostgreSQL rolled back between Phase 0 and Phase 2 (§6.1) | position `N`, acked `N`, no pending row | authority head `N`; unresolved intent | `CLOSED_TRANSITION` (C6) | Automatic for narrowing intents (re-drive, §7.1.1); `approve` intents stay closed until operator recovery resolves them `not_carried_forward` |
| Governance refused after the fence (Phase 1 rolled back) | unchanged, no pending row | unresolved intent | `CLOSED_TRANSITION` (C6) | Automatic: the refusing instance appends `cancel`(`governance_refused`) → `OPEN_CURRENT` |

No step assumes that two stores commit together; every intermediate state is
either refused or resolved by an idempotent replay with digest comparison.

### 7.5 Evidence states and behavior

| Independent evidence | Gate | Protected output | Durable audit | Signal |
| --- | --- | --- | --- | --- |
| Missing (AC unreachable, no head for tenant, startup before first read) | `CLOSED_UNVERIFIED` | Refused: sanitized `503` | `unknown/authority_unproven` where writable; never `allow` | Yes |
| Stale (PostgreSQL acked position < AC authority head, and the chain suffix above it is not explained by this image's in-flight work) | `CLOSED_CONFLICT` | Refused | as above | Yes, with head digest |
| Fenced (an unresolved `intent` is on the chain; §5.5) | `CLOSED_TRANSITION` | Refused | as above | Yes, with the intent id |
| Conflicting (digest mismatch at position, fork, foreign genesis, chain break, AC behind PostgreSQL) | `CLOSED_CONFLICT` | Refused | as above | Yes |
| Audit custody unproven on a would-be allow (insert failure, commit failure, suppressed insert) | any `OPEN` | Refused; no bytes | No `allow` committed (unchanged from #71) | Yes |
| Audit custody unproven on a refusal | any | Refusal stands; no bytes | None possible; recorded only in the signal ("where auditable") | Yes |
| Current (C1–C4 hold) | `OPEN_CURRENT` | Path decides per grant | `allow` before commit, as today | No |

None of these weaken preservation: a refusal touches no hold, hold epoch,
claim, protection fence or item, and the gate performs no preservation write.

### 7.6 Authority-transition APIs while the gate is closed

While any `CLOSED_*` state holds for the tenant, the transition APIs
(`request`, `approve`, `revoke` on all three grant families) refuse with the
sanitized `503` and change no authority state. **Fence-resolution carve-out
(D-7 refined):** resolving an outstanding intent — completing it by re-drive
(§7.1.1, narrowing kinds on an otherwise-current image) or cancelling it
(`governance_refused`, moot) — is the *exit path* from a fence closure and is
permitted while the closure is fence-caused: these actions append chain
records and, for a completing re-drive, run the transition's own fenced
Phase 1–3. They are never permitted under `CLOSED_UNVERIFIED` or
`CLOSED_CONFLICT`. Access is already refused by the gate, so
refusing `revoke` leaves nothing open, and no local-only transition can
accumulate on a stale image and later be mistaken for acknowledged history.
Acknowledged revocation becomes possible again only through recovery (§9). See
decision D-7 for the alternative.

### 7.7 Serving lineage and fencing

**The shared order is outside the database lineages.** Ordering between a
revocation and a protected release never relies on either PostgreSQL copy's
internal history: the AC chain is the one strict order every lineage must
acknowledge. A revocation at chain position `p` is *before* every release
whose gate observed an authority head ≥ `p`, and every release observing a
head < `p` refuses — by C6 while the intent is outstanding, by C2 once the
authority record has landed. This holds for all coexisting copies at once,
because every copy's gate consults the same chain inside its own fence.

**What coexistence looks like.** Let an old primary `L1` and a restored or
promoted copy `L2` both run the serving code against the one AC.

- If `L2`'s image is an ancestor of the acknowledged history (the restore
  case), its acknowledged position is below the authority head: C2 fails and
  `L2` refuses everything until an operator recovery attestation (§9). The
  attestation **is** the fence token: appending it advances the authority
  head, which simultaneously closes `L1` and every other copy whose
  acknowledged position is now behind. At most one *recovered* lineage can be
  current at any head, and it is always the most recent attestation — any
  later append, another attestation or any ordinary transition driven by
  whichever lineage is open, closes all the rest.
- If `L2`'s image is *exactly* the acknowledged state (an agreement-mirror,
  e.g. the §6.1 rollback-to-current image), `L1` and `L2` may both evaluate
  `OPEN_CURRENT`. They are not divergent authorities: both must keep
  acknowledged == authority head, so any transition one of them drives closes
  the other until it processes the same record; both driving the same record
  produce the same digest (deterministic) and the same rows; and a copy that
  copies markers without copying rows is exactly the case C5 exists for
  (§5.3 qualification, T8).
- A copy without the AC peer credential or the pinned configuration cannot
  evaluate the gate at all: it fails closed at startup
  (`composition-startup-refusal` semantics), exactly like any non-privileged
  restored database in #71.

**Authority-changing paths, enumerated.** Every path that can change what a
protected release decides, and its chain record:

| Path | Chain record | Effect on protected releases |
| --- | --- | --- |
| Grant approval (all three families) | `approve` (positioned) | Opens the grant's reads once acknowledged (O4) |
| Grant revocation (all three families) | `revoke` (positioned) | Closes the grant's reads from O1 (fence) on every lineage |
| User disable | `epoch_advance` (positioned, `users.protected_membership_epoch`) | Grants bound to the disabled user fail their live epoch check |
| User re-enable | `epoch_advance` (positioned) | **Not a restoration**: the epoch only advances, so pre-disable grants stay failed; serving again requires a fresh request and approval |
| Project remap | `epoch_advance` (positioned, `projects.protected_membership_epoch`, matter binding) | Grants bound to the old mapping fail; a fresh approval binds the new mapping |
| Recovery attestation | `recovery_attestation` (positioned) | Fence token: closes every other lineage; reopens only the attested one (§9) |
| PostgreSQL restore / promote / failover (lineage change) | none of its own — reopening *requires* an attestation | Closes the changed lineage (C2) until attested |

**How a protected release binds to the live governing state.** Nothing is
cached across calls: each release, inside the fence, reads the live
grant/epoch/`revoked_at` rows through the path's existing live checks and
requires chain agreement (C1–C4, C6) against the one AC; the resulting
`allow` row binds the governing (position, digest) it decided under (D-13);
and the rows-to-markers binding is verified by C5 at gate transitions and R3
at recovery — never claimed from markers alone (§5.3 qualification, T8).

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
may only narrow, never widen (revocations and epoch advances are always
re-applied; approvals never); and the chain itself. No other input can drive
recovery; an unauthorized actor or an image whose claim fails verification
refuses with no state change (Q-12).

**Evidence the attestation checks (under writer fencing).**

| # | Check | Failure |
| --- | --- | --- |
| R1 | AC chain verifies from the pinned genesis to head; `deployment_id` matches | Refuse recovery; AC custody incident |
| R2 | For each tenant: PostgreSQL `checkpoint_acked_digest` == digest of the AC record at `checkpoint_acked_position` — the restored image is a genuine **ancestor** of the acknowledged history | Refuse: foreign or tampered image |
| R3 | Recompute the governing digest of the restored rows at the acknowledged position; it equals that record's `governing_digest` | Refuse: rows are not the rows that produced the position |
| R4 | Enumerate the gap `(acked_position, head]` from the AC | — |

**What the attestation does.**

| # | Action |
| --- | --- |
| R5 | Enumerate the gap `(acked_position, head]` including any unresolved intents; resolve intents first (§7.1.1). Re-apply every gap transition to the restored database **in order**, using each record's `applied` values (§5.1): revocations set `revoked_at` to the recorded value; epoch advances set the recorded epoch values. Approvals inside the gap are **not** applied; they are recorded as `not_carried_forward`, because the source's post-snapshot approval is not restored authority |
| R6 | Invalidate every restored grant whose bound actors or mapping (subject, proposer, approver, sponsor, reader, project mapping) are named by any gap transition: it refuses `stale` until a fresh request and approval create a **new grant identity**. Untouched grants remain but release only after the gate reopens (D-3) |
| R7 | **In this order:** first append the **recovery attestation** record to the AC (fsync + read-back, D-9) binding the operator, the gap range and counts, the **post-recovery governing digest** computed from the recovered rows after R5–R6 (§9.2), digests of the retained and invalidated grant sets, and the **audit gap** — decision rows written on the source after the snapshot are absent and **not imported**; the gap is recorded, not filled (D-4). Then, in one fenced PostgreSQL transaction: set `authority_position = checkpoint_acked_position =` the attestation's position and the acknowledged digest, and insert the attestation audit row; **COMMIT** |
| R8 | Evaluate the reopen condition (§9.1); when it holds, gate → `OPEN_CURRENT`. Protected reads reopen under R6 |

### 9.1 Recovery as a crash-safe transition

Recovery is a sequence of durable steps whose every interruption leaves
protected output closed. The steps (R1–R8 restated as an order):

| Step | Action | Durable effect | If interrupted here |
| --- | --- | --- | --- |
| S1 | Authenticate inputs (operator, image claim) | none | closed (unchanged) |
| S2 | Verify R1–R4 (chain, ancestor, rows, gap enumeration) | none | closed; re-runnable from scratch |
| S3 | Writer-fence the tenant; replay the gap per R5, resolving intents first | PostgreSQL rows only | closed: acknowledged < authority head; replay is idempotent (recorded `applied` values) and re-converges |
| S4 | Apply R6 invalidations (`stale` markers) | PostgreSQL rows only | closed; as S3 |
| S5 | Append the recovery attestation (R7, first half) | AC: authority head advances | closed: every lineage's acknowledged position is now behind |
| S6 | One fenced PostgreSQL transaction: acknowledge the new head and insert the attestation audit row; **COMMIT** (R7, second half) | PG: acknowledged = attestation position; audit | transaction atomicity — acknowledged and audited, or neither |
| S7 | Reopen = the next release's evaluation of the reopen condition | no state flip | open if and only if the condition holds |

**The final reopen condition** — all of, and only: (1) S5's attestation is on
the chain and read back; (2) S6's transaction is committed (acknowledged
position and digest equal the attestation's, audit row present); (3) no
unresolved intent remains (C6); (4) C1–C4 hold; (5) the governing digest
recomputed from the recovered rows equals the attestation's **post-recovery**
governing digest. Reopen is a pure evaluation — there is no reopen write to
lose. Interruption strictly before S6's commit leaves the tenant closed; at or
after that commit the open state is itself the durable, verified state.
Acknowledging the new head and committing the audit row in one transaction
preserves the audit-before-authority discipline on the recovery path.

**Idempotence.** Every step is restartable: S2–S4 converge by replaying
recorded values; S5's re-send returns the existing attestation and the digests
compare equal; S6 re-runs as a no-op or a fresh identical transaction. All
writers stay fenced from S3 until S7, so nothing widens mid-flight.

**Audit custody.** The attestation record, the acknowledgment transaction and
the audit row are durable before any reopen; raw operator inputs (image
dumps, logs) stay in owner-only private custody (T6), with only content-free
digests published.

### 9.2 The post-recovery governing digest and the retained-grant independence proof

Round 1 set the acknowledged position to the head without re-binding the
recovered rows. After R5's deliberate divergences — approvals not carried,
gap grants invalidated — the source head record's `governing_digest` no
longer describes the recovered image, so the marker⇒rows binding would be
silently false at the reopened head. This revision closes that:

- After R5–R6, recovery computes the **post-recovery governing digest** — the
  same canonical serialization as §5.1's `governing_digest`, over the
  recovered rows **including** the `stale` invalidation markers — and binds
  it into the attestation record. C5-equivalent checks after recovery compare
  against the **attestation's** digest, never the source head's.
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

## 10. State and failure table

Gate state is per tenant, per serving instance.

| State | Entered when | Protected reads (M/I/L/A) | Transition APIs | Exit |
| --- | --- | --- | --- | --- |
| `OPEN_CURRENT` | C1–C4 and C6 hold | Evaluated per grant: exact projection + `allow`, or sanitized `404` + `deny` | Allowed | Any condition failing → `CLOSED_*` |
| `CLOSED_UNVERIFIED` | Startup before the first AC read; AC unreachable or timing out; no head for the tenant | Sanitized `503`, no output, `unknown/authority_unproven` where writable, signal | Refused, no state change | AC reachable and C1–C4 → `OPEN_CURRENT`; otherwise stays |
| `CLOSED_TRANSITION` | An in-flight transition holds the tenant: C1 fails (position > acked, pending row present) **or C6 fails** (an unresolved intent is on the chain, §5.5) — and the chain suffix above the acknowledged position is explained by this image's in-flight work (its pending rows, its unresolved intents); AC authority head == acknowledged, or == position with equal digest | As above | Refused, except fence-resolution actions (§7.6, D-7 refined) | Automatic replay or fence resolution (§7.4, §7.1.1); conflict → `CLOSED_CONFLICT` |
| `CLOSED_CONFLICT` | C2, C3 or C4 fails and the suffix above the acknowledged position is **not** explained by this image's in-flight work: PostgreSQL behind the AC (stale or rolled back past a completed record), digest mismatch, fork, foreign genesis, chain break, AC behind PostgreSQL, or a recovery attestation from another lineage advanced the head (lineage superseded, §7.7) | As above, signal carries head digest | Refused | Operator recovery attestation only (§9) |
| `RECOVERY_PENDING` | Attestation in progress; all writers fenced | As above | Refused | R1–R8 in the §9.1 order → reopen condition (§9.1); any R failure → `CLOSED_CONFLICT` |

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
| Governing digest | Verified at gate transitions, not per release (D-5) |
| Same-host AC for qualification | Administrative separation only; it demonstrates file-access denial as in #50, not failure independence (D-1) |
| In-serving out-of-fence PostgreSQL writes (direct SQL, administrative edits) | Detected only at the next gate transition (C5) or at recovery (R3); per-release detection is D-5 option (b), deferred (§12.6, T8) |
| Fence auto-resolution re-drives narrowing transitions after a rollback-to-current without an operator | Bounded: every resolution is a chain record with a reason; widening kinds never auto-drive (D-11) |
| Continuation cursors invalidated by every chain append (D-12a) | Availability cost in the fail-closed direction; D-12 option (b) trades that for survival across ordinary transitions |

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
   (#50 C); periodic governing re-verification during serving.
7. Monitoring, scrub and watchdog contracts for the AC and the gate.
8. v1/v2 retained-storage restore and compatibility activation.
9. Per-scope rather than per-tenant positions (D-2).
10. Policy-edit transitions once policy is no longer immutable.
11. Production failover, promotion and multi-lineage serving policy — which
    copies may serve concurrently, and runbook ordering of attestations. The
    §7.7 invariants are design-level; topology is not specified here.

## 13. Proposed qualification matrix (not executed)

**Nothing in this section has been run.** The rows are the proposed follow-up
qualification, to be executed only under a separate instruction after an
authorized implementation. #71's harness, assertions and 42 rows are unchanged
and are not rerun as part of this record; the follow-up adds a new tagged
harness that composes the #71 fixtures. **Paths:** M = membership document,
I = inspection events, L = lifecycle page, A = audit page. **Readiness** is
explicit synthetic constructor acceptance plus gate state. Disclosure and
audit columns are the required assertions, read back as in #71 (exact sanitized
bodies, per-actor/matter/projection decision deltas). "AC" is the expected
checkpoint observation.

**Design prerequisites versus post-implementation evidence.** The new rows
Q-18–Q-23 and the guarantees they assert are **design-specified in this
record** — mechanisms, ordering points, states and expected outcomes are
reviewable here. The evidence itself (runs, readbacks, digests) can only be
collected after a separately authorized implementation, exactly as for
Q-01–Q-17; nothing below has been run.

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
| Q-11 | Verified recovery after Q-06: authorized attestation R1–R8. Revoked grant; gap-touched grant; fresh request + approve → new grant; restored grant id, saved result, cursor | M/I/L/A | ready (`OPEN_CURRENT`) | `404`; `404`; `200` exact; never | `deny`; `deny/stale`; `allow` ×(request, approve, use); `deny` | head == acked == position; attestation record appended; audit gap recorded | `restored-current-positive` (UNQUALIFIED → exercisable) |
| Q-12 | Recovery attempted by an unauthorized actor; recovery on an image whose acked digest ≠ AC record (foreign or tampered) | M/I/L/A | closed | sanitized refusal with no gate-state disclosure; no state change | `0 allow` | unchanged | — |
| Q-13 | Revocation/release race across two serving instances, forced interleavings at the tenant fence: (a) release fence first; (b) Phase 1 first; (c) Phase 1 + Phase 2 done, Phase 3 pending | M/I/L/A | ready / closed / closed | (a) `200` exact, truthful; (b), (c) `503` sanitized | (a) `+1 allow`; (b), (c) `+1 unknown`, `0 allow` | (a) head `N`; (b) head `N`; (c) head `N+1` | P09 ordering; new interleavings |
| Q-14 | Audit insert failure, commit failure, suppressed insert with gate open; then audit unwritable during a gate-closed refusal | M/I/L/A | ready; then closed | `503` sanitized, no bytes; refusal stands | no `allow` committed; none possible on the refusal, signal only | unchanged | `source-audit-{insert,commit,suppressed}-*` |
| Q-15 | Compatibility: ordinary workspace/evidence/identity routes and historical verifier profiles while a protected tenant's gate is closed; aliased serving pools; protected-read composition ACL | ordinary + historical | unchanged; aliased pools refused | no expansion; no gate consultation | existing controls | n/a | `composition-startup-refusal`; ordinary-suite verifier controls |
| Q-16 | Preservation before/after every closed refusal and across recovery: holds, hold epochs, protection fence, version claims, items; fixture hold | — | — | no change; no irreversible operation | — | gate issues no preservation write | `source-preservation`; `restored-preservation` |
| Q-17 | Direct-store shortcut control: fixture serving login cannot write the AC; AC credential cannot read PostgreSQL; all four paths route through the gated transaction (source assertion) | M/I/L/A | — | — | — | — | P10 "direct-store shortcut" |
| Q-18 | §6.1 case: revocation Phase 1 commits; PostgreSQL rolls back (unsupported method) before Phase 2; restart resolves | M/I/L/A | closed (`TRANSITION`, C6), then ready after resolution | `503` sanitized throughout; after a re-driven revoke, `404` for the revoked grant | `+1 unknown/authority_unproven` per refusal; resolution is append-only | unresolved intent; then the `revoke` record binding it, or a `cancel` with reason | — |
| Q-19 | Governance refuses after the fence is written (refused approve/revoke) | M/I/L/A | closed, then ready | `503` sanitized; refusal body unchanged | refusal audit as today; `cancel`(`governance_refused`) on the chain | intent + cancel pair; no authority record; no pending row | — |
| Q-20 | Overlapping serving lineages on one AC: (a) restore-ancestor copy starts; (b) agreement-mirror copy at the current head; (c) attestation on the copy; (d) revocation driven on the primary while the copy serves | M/I/L/A | (a) closed; (b) both open as mirrors; (c) primary closes; (d) copy closes until it processes the record | sanitized `503` on every closed side; `200` only on the open, agreeing side | `0 allow` on every closed side; allows bind the governing (position, digest) | one chain; every append closes the non-acknowledging lineages | — |
| Q-21 | Recovery interrupted: (a) before the attestation append, mid-replay; (b) after the append, before the acknowledgment transaction; (c) after it | M/I/L/A | (a), (b) closed; (c) open by evaluation | `503` sanitized in (a) and (b) | replay idempotent; one attestation (digest-equal re-send); audit row committed with the acknowledgment | authority head advances only at the append; acknowledged only in the transaction | — |
| Q-22 | Retained-grant independence: gap-disjoint grant retained and servable; gap-named grant invalidated; fresh request + approve → new identity; pre-recovery cursor and saved allow row | M/I/L/A | ready after recovery | `200` exact (retained); `404`/`stale` (invalidated); `200` (fresh); cursor refused | retained/invalidated set digests in the attestation; audit gap recorded, not imported | attestation binds the post-recovery governing digest | `restored-current-positive` (extends Q-11) |
| Q-23 | Release versus fence ordering under the tenant fence: (a) release fence before Phase 0; (b) after Phase 0; (c) `approve` intent outstanding after a rollback-to-current | M/I/L/A | (a) ready; (b), (c) closed | (a) `200` exact, truthful; (b), (c) `503` sanitized | (a) `+1 allow` binding the governing head; (b), (c) `+1 unknown`, `0 allow` | (b) unresolved intent; (c) unresolved intent until operator recovery | P09 ordering; extends Q-13 |

## 14. Bounded implementation follow-up (not in this PR; separate authorization)

| # | Item | Boundary |
| --- | --- | --- |
| I-1 | Additive migration `0018`: `instance.deployment_id` (null until genesis); `synthetic_authority_position(tenant_id PK, position, acked_position, acked_digest)`; `synthetic_authority_pending(tenant_id, position, kind, grant_table, grant_id, actor_id, scope, governing_digest, db_binding, intent_id)`; a recovery-invalidation marker per grant table; new reason classes (`authority_unproven` as `unknown`; `stale`/`recovery_required` as `deny`) | No backfill, no seed, no change to existing rows; immutability and revoke-once triggers preserved; fixture ACL extension follows the `0017` pattern; ordinary compositions receive nothing |
| I-2 | Authority checkpoint component | Separate uid, `0711`/`0600` directories, socket only; `Append`/`Head`/`Record`; chain-legality validation per §5.4; fsync + read-back; genesis; key under its custody; no restore/delete API |
| I-3 | Gate in `SyntheticInspection.transaction` after `syntheticActive`, before the operation | Evaluates C1–C4 and C6 under the existing 5 s context; audited `unknown/authority_unproven` refusal on failure; all four paths inherit it with no path-specific change |
| I-4 | Four-phase transitions (intent fence first, §7.1) in `request`/`approve`/`revoke` for all three grant families and in the epoch-advance path | Intent append under the fence, pending row binding `intent_id`, forward, ack, restart replay or fence resolution by any instance, digest comparison |
| I-5 | Startup and readiness | Genesis binding on first boot; per-tenant gate evaluation; readiness reports gate state per protected tenant; constructor refuses on unreachable AC or genesis mismatch |
| I-6 | Recovery attestation operation | Guarded, operator-scoped, R1–R8 in the §9.1 order under writer fencing; attestation record binding the post-recovery governing digest and grant-set digests; acknowledgment and audit row in one transaction |
| I-7 | Qualification harness and CI | New tagged harness composing the #71 fixtures **without editing #71's files**; `PP10_EXPECT_HEAD` binding; projection for Q-01–Q-17; ordinary CI adds vet and compile-only for the new tag, mirroring #72; no execution in ordinary CI |

Explicitly not in I-1–I-7: effect-boundary gates, export or disposal changes,
policy editing, production topology, anchors or compaction, key rotation.

## 15. Decisions and evidence still missing

**Maintainer decisions.** The recommendation is listed first.

| # | Decision | Options |
| --- | --- | --- |
| D-1 | AC custody for qualification | (a) Same host, separate uid, as #50 demonstrated for direct-file denial — synthetic qualification only, not a production topology; (b) a separate disposable host |
| D-2 | Position granularity | (a) Per tenant; (b) per `(tenant, matter)` scope |
| D-3 | Recovery invalidation scope | (a) Only grants bound to gap transitions (P02: an unrelated live grant retains its own scope); (b) every grant in the recovered tenant |
| D-4 | Audit gap | (a) Record the gap; do not import the source's post-snapshot decision rows; (b) import under attestation |
| D-5 | Governing digest verification | (a) At gate transitions only (startup, recovery); (b) also per release |
| D-6 | Public response for a closed gate | (a) Sanitized `503` through the existing unavailable mapping; (b) sanitized `404` |
| D-7 | Transition APIs while closed | (a) All refuse with no state change; (b) allow a local `revoke` that cannot be acknowledged |
| D-8 | Recovery actor | Which synthetic identity may attest, and whether it must differ from the fixture restore credential |
| D-9 | Attestation in the chain | (a) Append the attestation record to the AC chain; (b) record it only in PostgreSQL |
| D-10 | Fence placement | (a) Intent/cancel as unpositioned records on the AC chain (§5.5 — one store, one tamper-evident sequence); (b) a separate AC-side journal; (c) a serving-local fence file (weakest: not shared across instances) |
| D-11 | Auto-resolution scope after a fence closure on an otherwise-current image | (a) Narrowing kinds only (`revoke`, `epoch_advance`), §7.1.1; (b) operator-only resolution |
| D-12 | Continuation cursor binding | (a) Current chain head (slot, position, digest) — any append invalidates; (b) attestation lineage only — cursors survive ordinary transitions |
| D-13 | Allow-row governing binding | (a) Bind (position, digest) into every `allow` (§7.3); (b) bind on refusals only, as today |

**Evidence still missing before any implementation authorization.**

| # | Evidence |
| --- | --- |
| E-1 | Explicit approval of the common-mode and compromise model this slice assumes (T5) and of the production AC placement (PP09) |
| E-2 | Feasibility of a bypass-rollback drill in the disposable harness (point-in-time recovery or data-directory snapshot); #71 exercised logical dump/restore only |
| E-3 | Measured serving cost of full per-tenant chain verification per release at synthetic scale — measured, not assumed |
| E-4 | Confirmation that the synthetic fixture identities can supply a distinct recovery operator (D-8) |
| E-5 | Fence mechanics under load: two-level numbering, cancel volume under refused transitions, `Head()` response cost — measured, not assumed |
| E-6 | Overlapping-lineage drill feasibility in the disposable harness: two PostgreSQL instances plus one AC (Q-20) |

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
- This revision (round 2) changes none of the above: #71's NO-GO and its 42
  rows are untouched and not rerun; the 16 PP09 gates remain unchanged and
  unqualified; Q-18–Q-23 are design-specified additions to the **not
  executed** matrix only; the fence, lineage and recovery mechanisms in
  §5.5–§9.2 are design text, not runtime behavior.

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
