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

**Revision 3 — second design review round.** This head resolves the three
findings from the maintainer re-review of the round-2 record (`a9e57aa0`):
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
and handoff); §9 verified recovery (§9.1 crash-safe transition; §9.2
post-recovery binding; §9.3 the recovery fence and resumable replay); §10
state and failure table; §11–§12 residual risk and PP09 deferrals; §13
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
| T8 | **Serving processes and in-serving writes.** The gate is evaluated by the serving process, which is trusted; a compromised instance holding the AC peer credential can append chain-legal records or simply skip the gate. PostgreSQL row writes made outside the fenced transition paths (direct SQL, administrative edits) are not detected per release: marker equality (C1–C4) proves chain agreement, while the rows-to-markers binding is verified only at gate transitions (C5) and at recovery (R3). This is T1's "untrusted as evidence of currency" made explicit; per-release or periodic in-serving re-verification stays deferred (D-5, §12.6). |
| T9 | **One active serving lineage.** Protected serving for a tenant is performed by at most one serving lineage — the lineage named by the highest `lineage_grant` on the AC (§7.7). The lineage identity is a key held in serving-process custody outside both stores; a database restore cannot copy it, and the AC authenticates every gated read to the granted lineage (C7). Simultaneous protected serving by independent PostgreSQL copies is outside this slice's envelope: not a permitted state, not a qualified state, and not a failure mode this design orders (§7.7). |
| T10 | **The recovery and lineage fences are checkpoint custody.** Like the intent fence (T7): `recovery_fence`, `lineage_fence`, `lineage_grant` and `replay_progress` records live on the AC chain (§5.5), survive every tolerated PostgreSQL rollback, and are lost — undetectably — exactly when the AC store itself is lost or jointly rolled back: the same envelope limit as the chain (§6, §11), never a PostgreSQL event. |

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
records** (`intent`, `cancel`, `lineage_fence`, `recovery_fence`,
`replay_progress`), which reserve, resolve and witness transitions without
occupying a position (§5.5). Every record occupies one chain sequence slot;
authority records additionally carry the position:

| Field | Meaning | Why it is bound |
| --- | --- | --- |
| `deployment_id` | Created once at AC genesis; copied into `instance` for diagnostics; **pinned in the serving configuration** | A record from another deployment refuses even if a key were shared |
| `tenant_id` | Governed tenant | Scope of the chain and of the position |
| `position` | (Authority records only.) Strictly authority-head `+ 1` per `(deployment, tenant)`; the AC refuses any other value. Fence records carry no position (§5.5) | Monotonic position with no gap; the AC is the only component that can assign it |
| `prev_digest` | Digest of the previous record in the tenant chain — the previous slot, which may be an authority record or a fence record (§5.5); the tenant chain starts from the pinned genesis digest | Lineage: exact ancestry, no fork |
| `transition` | `{kind ∈ approve, revoke, epoch_advance (sub-kind disable / re-enable / remap, carrying the exact old and new epoch and binding values), recovery_attestation, lineage_grant; grant_table; grant_id or actor_id/project_id; actor; (project, matter)}`, plus `applied` — the kind's exact replayable values (the `revoked_at` value written, the old and new epoch values) — and, for a record resolving an intent, its `intent_id` (§5.5); `lineage_grant` additionally carries the new lineage identity digest, the fenced lineage and the drain evidence (§7.7); attestation-shaped records carry the fence ids they resolve (§9.3) | The governed scope and what changed, exactly replayable on recovery (R5) and on fence re-drive (§7.1.1), and the exact before/after states the narrowing classification of §7.1.1 requires |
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
| The active `lineage_grant` naming lineage key digest `K` (§7.7) | The lineage holding `K` is the one active serving lineage, and every gated read proves possession (C7) | That no other process also holds `K` — key custody is an operator boundary (§11, D-14); that the image's rows agree (C5, R3) |
| An unresolved `recovery_fence` (§9.3) | A recovery was authorized and started; its verified image claim, baseline governing digest and gap enumeration are bound outside T1 | That the recovery will complete; that the current rows are unmodified — only the `replay_progress` records say (§9.3) |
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
| C7 | The AC's active lineage binding for the tenant (returned by `Head`) names this serving instance's lineage identity, proven by the lineage-key challenge on this gated read (§7.7) | This instance's lineage was never granted (every restored or promoted copy that did not go through handoff), has been fenced by a `lineage_fence`, or was superseded by a later `lineage_grant` |
| C8 | The tenant's unresolved-recovery-fence set is empty: any `recovery_fence` (§9.3) has a later attestation record binding it **and** this image's acknowledged position equals that attestation's position — i.e. the acknowledgment-and-audit transaction has committed | Recovery is in progress or was interrupted before its acknowledgment and audit committed (§9.3) — every lineage and every copy refuses, including the image being recovered, including after the fence's intents are resolved |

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
authority head (position, digest), the chain slot head, the
unresolved-intent set (C6), the active lineage binding (C7, §7.7) and the
unresolved recovery-fence set (C8, §9.3) — and `Record(tenant, position)`.
A gated `Head` read is challenge–response authenticated with the caller's
lineage key (§7.7): the AC rejects a read whose proof does not verify or
whose lineage is not the active binding. The AC authenticates two peer
classes: serving instances (lineage-key holders) and the **guarded operator
channel** — the only class through which `recovery_attestation`,
`recovery_fence`, `lineage_fence`, `lineage_grant` and recovery-driven
intent resolutions are accepted (D-8).

`Append` validates **chain legality only**: the peer is an authenticated serving
instance; every record's sequence slot is slot-head `+ 1` and `prev_digest`
links; an authority record's `position` is authority-head `+ 1`; `kind` is in
the allowed set; the required bindings are present (`applied` values for
authority records); an authority record may bind an `intent_id` only if that
intent is unresolved, and a `cancel` must name an unresolved intent — one
resolution per intent; while a recovery fence is unresolved for the tenant,
intent-resolution records are accepted only through the guarded operator
channel (§9.3); `deployment_id` matches the AC's genesis. It then fsyncs, reads the record back, and only then
acknowledges. It never rewinds, never overwrites, and exposes no restore or
delete operation. It does **not** evaluate governance (who may revoke, whether
the prior state permitted the transition): that stays in the fenced PostgreSQL
transaction, and the release-time agreement C1–C3 proves that the PostgreSQL
transition and the AC record are the same event. The full semantic transition
authority that #50 finding A requires is a PP09 obligation (§12).

### 5.5 Intent records: the pending fence

Two record classes share the chain. **Authority records** (approve, revoke,
epoch_advance, recovery_attestation, lineage_grant) carry a `position`
exactly as §5.1 specifies and are the only records that advance the
acknowledged position. **Fence records** — `intent`, `cancel`,
`lineage_fence`, `recovery_fence` and `replay_progress` — carry no position;
they occupy
the next chain **sequence slot** (strict slot-head `+ 1`, linked by
`prev_digest` like every record) and never change the authority head.

| Fence record | Fields | Written when | Resolved when |
| --- | --- | --- | --- |
| `intent` | `intent_id`; the full transition payload (kind, `grant_table`, `grant_id`/`actor_id`/`project_id`, actor, scope, requested_by); `deployment_id`, `tenant_id`, `prev_digest`, `digest`, `signature` | Phase 0 (§7.1), under the tenant fence, **before any PostgreSQL commit** | A later authority record binds its `intent_id` (completion, Phase 2), or a later `cancel` names it |
| `cancel` | `intent_id`; `reason ∈ governance_refused, subject_absent, already_effect, not_carried_forward, superseded`; actor; the chain links and signature as above | The cancellation paths of §7.1.1 | — (a `cancel` *is* the resolution) |
| `lineage_fence` | the lineage identity being fenced; reason; actor; chain links and signature as above | Handoff step 1 (§7.7) — before the drain, before the grant | a later `lineage_grant` naming a new lineage (handoff completes) |
| `recovery_fence` | `fence_id`; the operator; the verified image claim (acknowledged position and digest, R2's result); the **baseline governing digest** (R3's result over the rows as first observed); the gap enumeration and unresolved intents; the gap-rule parameters | S2.5 (§9.3) — before any intent resolution or recovered-row change | the attestation record binding `fence_id` **and** the image's acknowledged position equal to that attestation's position (S6, §9.3) |
| `replay_progress` | `fence_id`; step index; the applied record's position; the governing digest of the recovered rows **after** the step | after each R5/R6 step (§9.3) | the attestation binding `fence_id` — the whole ladder collapses into the completed recovery |

A fence record's `digest` covers its own field set — `deployment_id`,
`tenant_id`, slot, `prev_digest`, the intent payload, the cancellation
reason, the lineage-fence, recovery-fence or replay-progress fields, and the
actor — and its `signature` is the AC key over that digest,
exactly as for authority records. The AC validates fence legality on every
append as §5.4 specifies. The
gate's C6 fails while any intent is unresolved — **that is the pending
fence**; C7 fails while the caller's lineage is not the active grant (§7.7)
and C8 fails while a recovery fence is unresolved (§9.3): from the instant a
transition is accepted, every protected release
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
   before/after state rules of §7.1.1, and suspended entirely while a
   recovery fence is unresolved (§9.3). A revocation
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

**Attestation-shaped records.** `recovery_attestation` and `lineage_grant`
are appended through the guarded operator channel (§5.4), not the transition
APIs. They take a position like any authority record and are acknowledged by
Phase 3 on the lineage they open; their fence companions — `recovery_fence`
and `lineage_fence` — are unpositioned and are appended **before any
PostgreSQL change they govern** (§9.3, §7.7), exactly as Phase 0 precedes
Phase 1 for ordinary transitions.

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

**Auto-resolution scope (D-11, revised round 3).** Automatic completion is
restricted to transitions **proven to narrow authority by their exact
recorded before/after state** — never by kind name alone. An
`epoch_advance` is not one class: its three sub-kinds are classified
separately, and not every epoch advance is narrowing.

| Sub-kind | Auto-replayed? | Exact required live before-state | Recorded after-state | Why it narrows |
| --- | --- | --- | --- | --- |
| `revoke` | yes | the named grant row exists, `revoked_at IS NULL`, and the row's bound epochs equal the recorded pre-values | `revoked_at :=` the recorded value; no other governing row changes | the grant's reads fail on every lineage once complete |
| user **disable** | yes | the user exists and `users.protected_membership_epoch` equals the recorded old epoch | the epoch := the recorded new value; no other governing row changes | every grant bound to the user fails its live epoch check |
| user **re-enable** | **never** | — | — | widening, not a restoration: it returns grantability; it resolves only by completion on the original lineage or operator `not_carried_forward`, exactly like `approve` |
| project **remap** | yes, only under exact match | the project's epoch and matter binding equal the recorded old values | epoch/binding := the recorded new values; every grant bound to the old mapping fails | no existing grant gains authority — the new binding serves only fresh approvals, each its own accepted transition |

`approve` intents are never
auto-driven on any image that did not itself commit their Phase 1; they
resolve only by completion on the original lineage or `not_carried_forward`
under recovery. A live before-state that matches **neither** the recorded
before-state nor the recorded after-state — a drifted epoch, a partially
applied set, a grant row that differs from both — is **ambiguous**:
automatic completion refuses and the tenant stays closed for operator
recovery; the intent is never silently completed on authority the design
cannot pin down. Moot targets (`subject_absent`, `already_effect`) remain
the only other automatic cancellations. A re-drive whose governance refuses
for any reason other than a moot target leaves the tenant closed for
operator recovery. While a recovery fence is unresolved, none of these paths
run: resolution is exclusive to the fenced recovery (§9.3).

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
| Handoff interrupted: `lineage_fence` appended, `lineage_grant` not | unchanged | fence record on the chain | `CLOSED_LINEAGE` (C7) on the fenced lineage; every other copy as before | Guarded handoff re-runs — steps are idempotent; no copy serves until the grant lands |
| Handoff: `lineage_grant` appended, its Phase 3 acknowledgment lost | new lineage: position advanced by the grant, acked behind | head advanced by the grant | `CLOSED_CONFLICT` (C2) on the new lineage; old lineage stays fenced (C7) | Automatic: acknowledgment replay, as the lost-ack row above; the grant's digest compares equal |
| Auto-re-drive finds an ambiguous before-state (drifted rows) | unchanged | intent unresolved | `CLOSED_TRANSITION` (C6) | **No automatic resolution** (§7.1.1); operator recovery (§9) |
| Recovery interrupted at any point (§9.3) | markers unchanged until S6 | recovery fence + progress records | `RECOVERY_PENDING`/`CLOSED_*` everywhere (C8) | §9.3's resume: progress-state match, or refusal on unrecorded states; never re-trust modified rows |

No step assumes that two stores commit together; every intermediate state is
either refused or resolved by an idempotent replay with digest comparison.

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
while a recovery fence is unresolved (§9.3 — resolution is then exclusive to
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
lineage** — exactly the lineage named by the highest `lineage_grant` record
on the tenant chain:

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

1. **Fence.** The guarded handoff operation appends a `lineage_fence` fence
   record (unpositioned, §5.5) naming the currently granted lineage. From
   that append, C7 fails for the fenced lineage on its next gated read and
   the AC rejects its challenges: no new protected release can pass a gate on
   any copy.
2. **Drain.** The handoff waits — bounded by the gate context (the 5 s of
   I-3) — for the fenced lineage's **already-started** releases to
   terminate: an in-flight release holds its PostgreSQL fence and commits or
   aborts within that bound, and an `allow` it commits binds the governing
   state it observed, which is strictly earlier than the fence append. The
   drain completes with evidence bound into the grant record: a cooperative
   lineage quiesces — stops admitting gated releases, lets in-flight fences
   finish — and the guarded service records quiescence; an unreachable or
   crashed lineage is attested unreachable by the operator (D-15).
3. **Grant.** The `lineage_grant` record is appended through the guarded
   operator channel, naming the new lineage and the drain evidence. Only
   after this append can the new lineage's gated reads pass C7.
4. **Acknowledgment.** The grant takes a position and is acknowledged by
   Phase 3 on the new lineage's PostgreSQL, exactly as §7.1 specifies for
   attestation-shaped records; until then the new lineage is
   `CLOSED_CONFLICT` (C2) and the old one is fenced (C7).

A handoff interrupted anywhere leaves every copy closed (fence without grant,
or grant without acknowledgment — the §7.4 rows); re-running is idempotent,
and no step reopens by timeout or by silence.

**Why the ordering holds.** A revocation intent is accepted (O1) only by (a)
the granted lineage's own transition API, under the PostgreSQL tenant fence
that serializes it with that lineage's releases exactly as §7.1.1 specifies;
or (b) a fenced recovery, which is preceded by the lineage fence and drain,
so every release on the previously granted lineage has already terminated
before the recovery's first authority append. There is no remaining path by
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
| Recovery attestation | `recovery_attestation` (positioned) | Resolves the recovery fence (§9.3); when it reopens a recovered copy it also binds that copy's new lineage — it is that copy's grant |
| Serving-lineage handoff | `lineage_fence` (unpositioned), then `lineage_grant` (positioned) | Fences and drains the old lineage, then grants the new one (this section) |
| PostgreSQL restore / promote / failover (lineage change) | none of its own — reopening *requires* fence, drain, grant and attestation | The changed copy stays closed (C7 and C2) until granted and attested |

**How a protected release binds to the live governing state.** Nothing is
cached across calls: each release, inside the fence, reads the live
grant/epoch/`revoked_at` rows through the path's existing live checks and
requires chain agreement (C1–C4, C6–C8) against the one AC; the resulting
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
| R5 | Enumerate the gap `(acked_position, head]` including any unresolved intents; resolve intents first — during a fenced recovery, resolution records bind the recovery fence and are appended through the guarded operator channel (§9.3), never by the standalone four-phase acknowledgment. Re-apply every gap transition to the restored database **in order**, using each record's `applied` values (§5.1): revocations set `revoked_at` to the recorded value; epoch advances set the recorded old→new values, which must match the recorded before-state exactly (§7.1.1). Approvals inside the gap are **not** applied; they are recorded as `not_carried_forward`, because the source's post-snapshot approval is not restored authority. Each application step appends a `replay_progress` record (§9.3) |
| R6 | Invalidate every restored grant whose bound actors or mapping (subject, proposer, approver, sponsor, reader, project mapping) are named by any gap transition: it refuses `stale` until a fresh request and approval create a **new grant identity**. Untouched grants remain but release only after the gate reopens (D-3) |
| R7 | **In this order:** first append the **recovery attestation** record to the AC (fsync + read-back, D-9) binding the recovery fence id it resolves (§9.3), the operator, the gap range and counts, the **post-recovery governing digest** computed from the recovered rows after R5–R6 (§9.2), digests of the retained and invalidated grant sets, and the **audit gap** — decision rows written on the source after the snapshot are absent and **not imported**; the gap is recorded, not filled (D-4). Then, in one fenced PostgreSQL transaction: set `authority_position = checkpoint_acked_position =` the attestation's position and the acknowledged digest, and insert the attestation audit row; **COMMIT** |
| R8 | Evaluate the reopen condition (§9.1); when it holds, gate → `OPEN_CURRENT`. Protected reads reopen under R6 |

### 9.1 Recovery as a crash-safe transition

Recovery is a sequence of durable steps whose every interruption leaves
protected output closed. The steps (R1–R8 restated as an order):

| Step | Action | Durable effect | If interrupted here |
| --- | --- | --- | --- |
| S1 | Authenticate inputs (operator, image claim) | none | closed (unchanged) |
| S2 | Verify R1–R4 (chain, ancestor, rows, gap enumeration) | none | closed; re-runnable from scratch |
| S2.5 | Append the **recovery fence** (§9.3): binds the operator, the verified image claim, the baseline governing digest (R3's result), the gap enumeration and the gap rules | AC: the fence is durable and unresolved (C8) | closed — for every lineage and every copy (C8); the fence precedes every intent resolution and every row change |
| S3 | Writer-fence the tenant; replay the gap per R5 (each step progress-recorded, §9.3), resolving intents first | PostgreSQL rows + AC progress records | closed: acknowledged < authority head; replay is idempotent (recorded `applied` values) and re-converges |
| S4 | Apply R6 invalidations (`stale` markers) | PostgreSQL rows only | closed; as S3 |
| S5 | Append the recovery attestation (R7, first half) | AC: authority head advances | closed: every lineage's acknowledged position is now behind |
| S6 | One fenced PostgreSQL transaction: acknowledge the new head and insert the attestation audit row; **COMMIT** (R7, second half) | PG: acknowledged = attestation position; audit | transaction atomicity — acknowledged and audited, or neither |
| S7 | Reopen = the next release's evaluation of the reopen condition | no state flip | open if and only if the condition holds |

**The final reopen condition** — all of, and only: (0) the recovery fence
(§9.3, S2.5), if any, is resolved — an attestation binds it and this image's
acknowledged position equals that attestation's position, i.e. exactly when
S6's acknowledgment-and-audit transaction has committed (C8); (1) S5's
attestation is on the chain and read back; (2) S6's transaction is committed (acknowledged
position and digest equal the attestation's, audit row present); (3) no
unresolved intent remains (C6); (4) C1–C4 hold; (5) the governing digest
recomputed from the recovered rows equals the attestation's **post-recovery**
governing digest; (6) this instance is the lineage the attestation granted
(C7, §7.7). Reopen is a pure evaluation — there is no reopen write to
lose. Interruption strictly before S6's commit leaves the tenant closed; at or
after that commit the open state is itself the durable, verified state.
Acknowledging the new head and committing the audit row in one transaction
preserves the audit-before-authority discipline on the recovery path.

**Idempotence.** Every step is restartable: S2–S4 converge by replaying
recorded values, and the resume never mistakes modified rows for the original
verified image — it matches the current rows against the recorded replay
states (§9.3); S5's re-send returns the existing attestation and the digests
compare equal; S6 re-runs as a no-op or a fresh identical transaction. From
S2.5 the durable recovery fence (C8) closes every lineage and every copy; the
PostgreSQL writer fence additionally serializes row changes from S3 until
S7, so nothing widens mid-flight.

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

### 9.3 The recovery fence and resumable replay

**The fence.** Before resolving any intent or changing any recovered row, the
guarded recovery operation appends a `recovery_fence` fence record
(unpositioned, §5.5) to the tenant chain — the first effect of recovery:
after the read-only checks R1–R4 pass, before S3's first row change and
before R5's first intent resolution. The fence binds: the operator; the
**verified image claim** (the acknowledged `(position, digest)` R2 verified);
the **baseline governing digest** — R3's result over the restored rows as
first observed, before any change; the enumerated gap range and unresolved
intents; and the operator's gap-rule parameters. It is durable outside
PostgreSQL (T10) and survives every tolerated rollback, every restart, and a
crash of the recovery process itself.

Gate condition **C8** (§5.3): the tenant's unresolved-recovery-fence set is
empty. A fence is resolved by exactly one attestation record binding its id —
and, on the image being recovered, only when that image's acknowledged
position equals the attestation's position: not before S6's single
acknowledgment-and-audit transaction commits. Until then **every lineage and
every copy refuses** (C8) — including the image being recovered, including
after R5 has resolved the fence's intents: during a fenced recovery, R5's
resolution records bind the recovery fence and never run the standalone
four-phase acknowledgment, so no intermediate state can open the gate. The
fence is therefore closed until the attestation is acknowledged *and* the
recovery audit commits, by construction.

**Exclusive resolution authority.** While a recovery fence is unresolved,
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

**Resumable replay.** R5's replay is deterministic and idempotent (recorded
`applied` values), and every application step is witnessed on the chain:
after each gap record is applied — and after R6's invalidations — the
recovery appends a `replay_progress` fence record (unpositioned, §5.5)
carrying the step index, the applied record's position, and the **governing
digest of the recovered rows as they now stand**. The set of legal
mid-recovery row states is therefore exactly the recorded set: the baseline
(bound in the fence record) plus each progress digest.

On restart after a partial replay, recovery does **not** re-run R3 against
the current rows — they have legitimately changed, and re-verifying them
against the original record's `governing_digest` would either wedge the
recovery or, worse, trust modified rows as the original verified image. It
re-establishes instead:

1. R1–R2 as usual: the chain verifies, and the image claim (markers) is
   unchanged until S6, so it must still equal the fence's bound, verified
   claim.
2. The recovery fence is read from the chain; the baseline digest and the
   progress digests enumerate the legal row states.
3. The current rows' governing digest is computed and must equal **exactly
   one** recorded state. Equal to a progress digest: resume from the next
   step. Equal to the baseline: restart the replay (idempotent). Equal to
   none: **refuse** — the rows were modified outside the fenced replay;
   recovery never mistakes modified rows for the original verified image, and
   the operator must re-verify from a fresh image.
4. S5's digest-equal re-send and S6's idempotent re-run close the round as
   §9.1 specifies.

**Interruption table — both position shapes.**

| Interrupted at | Behind the head (gap recovery) | At the same position, unresolved intent only |
| --- | --- | --- |
| Before the fence append | Nothing changed; closed as before (C2); restart at S1 | Nothing changed; closed as before (C6); restart at S1 |
| After the fence, mid-replay | C8 and C2 close everything; resume by progress-state match (Q-25) | C8 and C6 close everything — even after the intent's resolution record, the fence stays unresolved until S6; resume by progress-state match |
| After the attestation, before S6 | C8 unresolved on the image (C2 elsewhere); S6 re-runs idempotently | same |
| After S6 | Open by evaluation (§9.1) | same |

Matrix row Q-25 asserts both shapes with the tampered-rows refusal: rows
modified outside the fenced replay match no recorded state, so recovery
refuses — no attestation, no allow — and the untampered resume converges to a
digest-equal attestation.

## 10. State and failure table

Gate state is per tenant, per serving instance.

| State | Entered when | Protected reads (M/I/L/A) | Transition APIs | Exit |
| --- | --- | --- | --- | --- |
| `OPEN_CURRENT` | C1–C4, C6–C8 hold | Evaluated per grant: exact projection + `allow`, or sanitized `404` + `deny` | Allowed | Any condition failing → `CLOSED_*` |
| `CLOSED_UNVERIFIED` | Startup before the first AC read; AC unreachable or timing out; no head for the tenant | Sanitized `503`, no output, `unknown/authority_unproven` where writable, signal | Refused, no state change | AC reachable and C1–C4 → `OPEN_CURRENT`; otherwise stays |
| `CLOSED_TRANSITION` | An in-flight transition holds the tenant: C1 fails (position > acked, pending row present) **or C6 fails** (an unresolved intent is on the chain, §5.5) — and the chain suffix above the acknowledged position is explained by this image's in-flight work (its pending rows, its unresolved intents); AC authority head == acknowledged, or == position with equal digest. While a recovery fence is unresolved the state is `RECOVERY_PENDING` (C8) instead | As above | Refused, except fence-resolution actions (§7.6, D-7 refined — suspended under a recovery fence, §9.3) | Automatic replay or fence resolution (§7.4, §7.1.1); conflict → `CLOSED_CONFLICT` |
| `CLOSED_CONFLICT` | C2, C3 or C4 fails and the suffix above the acknowledged position is **not** explained by this image's in-flight work: PostgreSQL behind the AC (stale or rolled back past a completed record), digest mismatch, fork, foreign genesis, chain break, AC behind PostgreSQL, or a recovery attestation from another lineage advanced the head (lineage superseded, §7.7) | As above, signal carries head digest | Refused | Operator recovery attestation only (§9) |
| `RECOVERY_PENDING` | A recovery fence is unresolved (§9.3, C8 — appended at S2.5, before any intent resolution or row change) or an attestation is in progress; every lineage and copy closed | As above | Refused | R1–R8 in the §9.1 order → reopen condition (§9.1, including the fence-resolved clause); any R failure, or a replay state that matches no recorded state, → `CLOSED_CONFLICT` |
| `CLOSED_LINEAGE` | C7 fails: this instance's lineage is not the active grant — never granted (a restored or promoted copy that did not go through handoff), fenced by a `lineage_fence`, or superseded by a later `lineage_grant` (§7.7) | As above, signal carries the lineage digest | Refused — the guarded handoff is the exit path, not a transition API | `lineage_grant` via the guarded handoff (fence → drain → grant), or via a recovery attestation that binds the new lineage (§7.7, §9.3) |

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
| Fence auto-resolution re-drives narrowing transitions after a rollback-to-current without an operator | Bounded: every resolution is a chain record with a reason; only provably narrowing sub-kinds under exact before/after state ever auto-drive — widening kinds and ambiguous states never (D-11, §7.1.1) |
| Continuation cursors invalidated by every chain append (D-12a) | Availability cost in the fail-closed direction; D-12 option (b) trades that for survival across ordinary transitions |
| Lineage key custody: two processes deliberately given one lineage key | The AC cannot distinguish two holders of one identity; reuse is an out-of-band credential handover (operator action), not a database restore. Recorded as a custody boundary; the runbook provisions a fresh key per serving lineage (D-14) |
| Handoff availability | Every lineage change requires the guarded operator path (fence → drain → grant); there is no automatic failover — matching the deferral of production failover policy (§12.11) |
| Drain bound | The drain relies on in-flight release fences terminating within the gate context (the 5 s of I-3); a fence that exceeds it escalates to the operator and never reopens by timeout (E-7) |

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
11. Production failover, promotion and lineage-handoff policy — runbook
    ordering of lineage fences, drains, grants and attestations across hosts
    and regions, and any automation of the guarded handoff. The single active
    serving lineage (§7.7) is the design-level invariant: no topology permits
    concurrent protected serving by independent copies. Topology is not
    specified here.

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

**Design prerequisites versus post-implementation evidence.** The rows
Q-18–Q-26 (round 2 added Q-18–Q-23; round 3 added Q-24–Q-26 and amended
Q-20) and the guarantees they assert are **design-specified in this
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
| Q-20 | Overlapping serving lineages on one AC (round-3 amendment — mirrors no longer serve): (a) restore-ancestor copy starts; (b) agreement-mirror copy at the current head, **never granted**; (c) attestation + `lineage_grant` on the copy (fence → drain → grant); (d) revocation driven on the granted lineage while the copy serves | M/I/L/A | (a) closed; (b) closed (`CLOSED_LINEAGE`, C7); (c) only the granted copy opens; (d) every non-granted copy is already closed; the granted copy serializes per §7.1.1 | sanitized `503` on every closed side; `200` only on the granted, agreeing side | `0 allow` on every closed side; allows bind the governing (position, digest) | one chain; a copy serves only while it is the granted lineage; the drain evidence is bound into the grant | — |
| Q-21 | Recovery interrupted: (a) before the attestation append, mid-replay; (b) after the append, before the acknowledgment transaction; (c) after it | M/I/L/A | (a), (b) closed; (c) open by evaluation | `503` sanitized in (a) and (b) | replay idempotent; one attestation (digest-equal re-send); audit row committed with the acknowledgment | authority head advances only at the append; acknowledged only in the transaction | — |
| Q-22 | Retained-grant independence: gap-disjoint grant retained and servable; gap-named grant invalidated; fresh request + approve → new identity; pre-recovery cursor and saved allow row | M/I/L/A | ready after recovery | `200` exact (retained); `404`/`stale` (invalidated); `200` (fresh); cursor refused | retained/invalidated set digests in the attestation; audit gap recorded, not imported | attestation binds the post-recovery governing digest | `restored-current-positive` (extends Q-11) |
| Q-23 | Release versus fence ordering under the tenant fence: (a) release fence before Phase 0; (b) after Phase 0; (c) `approve` intent outstanding after a rollback-to-current | M/I/L/A | (a) ready; (b), (c) closed | (a) `200` exact, truthful; (b), (c) `503` sanitized | (a) `+1 allow` binding the governing head; (b), (c) `+1 unknown`, `0 allow` | (b) unresolved intent; (c) unresolved intent until operator recovery | P09 ordering; extends Q-13 |
| Q-24 | **Revocation intent crossed with an already-started release on another copy** (round 3): (a) intent accepted by the granted lineage while a release has started on a non-granted copy; (b) intent accepted during a fenced recovery while a release started earlier on the previously granted lineage; (c) intent accepted by the granted lineage while a release is in flight on that same lineage | M/I/L/A | (a) the non-granted copy's release fails C7 at its gate — no allow is reachable, started or not; (b) the lineage fence and drain precede the recovery's first authority append, so the in-flight release committed or aborted before O1; (c) §7.1.1's ordering | (a), (b) `503` sanitized; (c) `200` only when the release's fence strictly precedes O1 (truthful) | zero `allow` committed on any copy whose gate read is not strictly before the intent's O1; every committed allow binds the (position, digest) observed before the intent | the intent's O1 is the linearization point; the drain bound and evidence are recorded in the grant | — |
| Q-25 | **Interrupted recovery, both position shapes** (round 3): (a) behind the head, interrupted mid-replay; (b) at the same authority position with an unresolved intent as the only existing fence, interrupted after the intent's resolution record and before the attestation; (c) restart after a partial replay — untampered rows, and rows modified outside the fenced replay | M/I/L/A | (a), (b) closed everywhere (C8, plus C2/C6); (c) untampered → converges to a digest-equal attestation; tampered → refuses | `503` sanitized throughout; no bytes | no `allow`; on resume the attestation is digest-equal, or absent on refusal | the recovery fence and `replay_progress` records are the resume evidence; R3 is never re-run against modified rows | — |
| Q-26 | **Narrowing classification and ambiguity refusal** (round 3): (a) `revoke` intent auto-re-driven under the exact before-state; (b) `disable` sub-kind under exact match; (c) `re-enable` intent outstanding after a rollback-to-current; (d) drifted before-state (live epoch ≠ recorded old epoch) | M/I/L/A | (a), (b) re-drive → ready; (c) stays closed — re-enable never auto-completes; (d) refuses — ambiguous | (a) `404` for the revoked grant post-completion; (b) epoch-bound grants fail live checks; (c), (d) `503` sanitized | completion records bind `intent_id` and the exact before/after values; (c) resolves only by operator `not_carried_forward`; (d) leaves no automatic record | the resolution record binds the exact before/after state; ambiguity keeps the intent unresolved | — |

## 14. Bounded implementation follow-up (not in this PR; separate authorization)

| # | Item | Boundary |
| --- | --- | --- |
| I-1 | Additive migration `0018`: `instance.deployment_id` (null until genesis); `synthetic_authority_position(tenant_id PK, position, acked_position, acked_digest)`; `synthetic_authority_pending(tenant_id, position, kind, grant_table, grant_id, actor_id, scope, governing_digest, db_binding, intent_id)`; a recovery-invalidation marker per grant table; new reason classes (`authority_unproven` as `unknown`; `stale`/`recovery_required` as `deny`) | No backfill, no seed, no change to existing rows; immutability and revoke-once triggers preserved; fixture ACL extension follows the `0017` pattern; ordinary compositions receive nothing |
| I-2 | Authority checkpoint component | Separate uid, `0711`/`0600` directories, socket only; `Append`/`Head`/`Record`; chain-legality validation per §5.4 including the guarded operator channel; `Head` returns the active lineage binding and the recovery-fence set; challenge–response gate reads; fsync + read-back; genesis; key under its custody; no restore/delete API |
| I-3 | Gate in `SyntheticInspection.transaction` after `syntheticActive`, before the operation | Evaluates C1–C4 and C6–C8 under the existing 5 s context (the same bound the §7.7 drain waits on); audited `unknown/authority_unproven` refusal on failure; all four paths inherit it with no path-specific change |
| I-4 | Four-phase transitions (intent fence first, §7.1) in `request`/`approve`/`revoke` for all three grant families and in the epoch-advance path | Intent append under the fence, pending row binding `intent_id`, forward, ack, restart replay or fence resolution by any instance, digest comparison |
| I-5 | Startup and readiness | Genesis binding on first boot; per-tenant gate evaluation; readiness reports gate state per protected tenant; constructor refuses on unreachable AC or genesis mismatch |
| I-6 | Recovery attestation operation | Guarded, operator-scoped, R1–R8 in the §9.1 order; recovery fence appended at S2.5 before any row change or intent resolution, `replay_progress` records per §9.3, resume by recorded-state match; attestation record binding the fence id, the post-recovery governing digest and grant-set digests; acknowledgment and audit row in one transaction |
| I-7 | Qualification harness and CI | New tagged harness composing the #71 fixtures **without editing #71's files**; `PP10_EXPECT_HEAD` binding; projection for Q-01–Q-17; ordinary CI adds vet and compile-only for the new tag, mirroring #72; no execution in ordinary CI |
| I-8 | Serving lineage key and handoff operation | Lineage key custody outside both stores (D-14), fresh key per handoff; guarded fence → drain → grant operation (§7.7); C7 challenge in every gated read; **no PostgreSQL rows** — the lineage binding lives only on the AC chain |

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
| D-11 | Auto-resolution scope after a fence closure on an otherwise-current image | (a) Provably narrowing sub-kinds only, under the exact recorded before/after state (`revoke`, user disable, project remap — re-enable excluded as widening), §7.1.1; (b) operator-only resolution |
| D-12 | Continuation cursor binding | (a) Current chain head (slot, position, digest) — any append invalidates; (b) attestation lineage only — cursors survive ordinary transitions |
| D-13 | Allow-row governing binding | (a) Bind (position, digest) into every `allow` (§7.3); (b) bind on refusals only, as today |
| D-14 | Lineage key custody | (a) One key per serving lineage, in a file outside both stores (`0600`, serving uid), fresh key generated on every handoff by the runbook; (b) per-boot ephemeral keys with the grant naming the fleet's key set |
| D-15 | Drain evidence standard | (a) Cooperative quiescence observed by the guarded service (in-flight fences drained, no new gated admissions); (b) operator attestation of unreachability only |

**Evidence still missing before any implementation authorization.**

| # | Evidence |
| --- | --- |
| E-1 | Explicit approval of the common-mode and compromise model this slice assumes (T5) and of the production AC placement (PP09) |
| E-2 | Feasibility of a bypass-rollback drill in the disposable harness (point-in-time recovery or data-directory snapshot); #71 exercised logical dump/restore only |
| E-3 | Measured serving cost of full per-tenant chain verification per release at synthetic scale — measured, not assumed |
| E-4 | Confirmation that the synthetic fixture identities can supply a distinct recovery operator (D-8) |
| E-5 | Fence mechanics under load: two-level numbering, cancel volume under refused transitions, `Head()` response cost — measured, not assumed |
| E-6 | Overlapping-lineage drill feasibility in the disposable harness: two PostgreSQL instances plus one AC (Q-20, Q-24) — asserting single-lineage refusal and the fence/drain/grant handoff, not mirror serving |
| E-7 | Measured drain bound and gate-read challenge cost: in-flight fence drain within the 5 s gate context under load, and the challenge–response overhead per gated read — measured, not assumed |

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
- This revision (round 3) changes none of the above either: #71's NO-GO and
  its 42 rows remain untouched and not rerun; the 16 PP09 gates remain
  unchanged and unqualified; Q-24–Q-26 and the amended Q-20 are
  design-specified additions to the **not executed** matrix only; the
  single-lineage, recovery-fence and narrowing-classification mechanisms in
  §7.7, §9.3 and §7.1.1 are design text, not runtime behavior.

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
