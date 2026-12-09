// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

// authorityGrantTables is the closed set of grant-bearing tables the
// authority protocol may address (I-1's migration CHECK).
var authorityGrantTables = map[string]bool{
	"synthetic_inspection_requests": true,
	"synthetic_membership_grants":   true,
	"synthetic_read_grants":         true,
	"users":                         true,
	"projects":                      true,
}

// authorityPlan is one authority transition executed under the four-phase
// protocol of §7.1 by a gated composition. op is the family's existing
// fenced operation (governance checks, mutation and audit): the intent is
// appended before it runs (Phase 0), so a governance refusal after the
// fence resolves by an explicit cancel (Q-19). beforeRow resolves the
// authority row whose state is recorded on the intent (inside the fenced
// transaction); afterRow resolves it for the authority record's applied
// values after Phase 1.
type authorityPlan struct {
	kind, subKind, grantTable, grantID, actorID, projectID, matterID, scope string
	op                                                                      func(ctx context.Context, tx pgx.Tx, p store.Principal) error
	bindGrantID                                                             func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, error)
	beforeRow                                                               func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, string)
	afterRow                                                                func(ctx context.Context, p store.Principal) (string, string)
}

func newIntentID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func marshalPayload(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func (pl authorityPlan) transitionPayload(intentID string, applied json.RawMessage) authority.TransitionPayload {
	return authority.TransitionPayload{
		Kind: pl.kind, SubKind: pl.subKind, GrantTable: pl.grantTable, GrantID: pl.grantID,
		ActorID: pl.actorID, ProjectID: pl.projectID, MatterID: pl.matterID,
		RequestedBy: pl.actorID, Applied: applied, IntentID: intentID,
	}
}

// rowStateQueries maps each grant-bearing table to its exact
// authority-bearing projection (the before/after values bound on the
// intent and the authority record; §5.1 `applied`).
var rowStateQueries = map[string]string{
	"synthetic_inspection_requests": `SELECT jsonb_build_object('grant_id',grant_id::text,'approver_id',approver_id::text,'revoked_at',extract(epoch from revoked_at),'expires_at',extract(epoch from expires_at),'approval_revision',approval_revision)::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND id=$2`,
	"synthetic_membership_grants":   `SELECT jsonb_build_object('approver_id',approver_id::text,'approved_at',extract(epoch from approved_at),'expires_at',extract(epoch from expires_at),'revoked_at',extract(epoch from revoked_at))::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`,
	"synthetic_read_grants":         `SELECT jsonb_build_object('owner_id',owner_id::text,'owner_epoch',owner_epoch,'approved_at',extract(epoch from approved_at),'expires_at',extract(epoch from expires_at),'revoked_at',extract(epoch from revoked_at))::text FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`,
	"users":                         `SELECT jsonb_build_object('disabled_at',extract(epoch from disabled_at),'protected_membership_epoch',protected_membership_epoch)::text FROM users WHERE tenant_id=$1 AND id=$2`,
	"projects":                      `SELECT jsonb_build_object('matter_id',matter_id::text,'protected_membership_epoch',protected_membership_epoch)::text FROM projects WHERE tenant_id=$1 AND id=$2`,
}

// captureRowState records the exact authority-bearing state of the target
// row, read through q (transaction or pool).
func captureRowState(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, tenant, table, id string) json.RawMessage {
	if !authorityGrantTables[table] || id == "" {
		return nil
	}
	query, ok := rowStateQueries[table]
	if !ok {
		return nil
	}
	var raw string
	if err := q.QueryRow(ctx, query, tenant, id).Scan(&raw); err != nil {
		return nil
	}
	return json.RawMessage(raw)
}

// transition executes the four phases (§7.1): Phase 0 intent fence before
// any PostgreSQL commit, Phase 1 fenced apply + pending row, Phase 2
// authority record resolving the intent, Phase 3 acknowledgment. The caller
// sees success only after Phase 3 (O4).
// ResolveDebug is a test-only diagnostic hook for the auto-resolution pass.
// Production never sets it.
var ResolveDebug func(format string, args ...any)

// TransitionFault is a test-only crash-injection seam: when non-nil it is
// consulted after each numbered phase; a true return simulates the process
// dying at that boundary, so the transition aborts before the later phases
// exactly as a crash would. It is never set outside tests.
var TransitionFault func(afterPhase int) bool

func faultAfter(phase int) bool {
	return TransitionFault != nil && TransitionFault(phase)
}

func (s *SyntheticInspection) transition(ctx context.Context, actor store.Principal, plan authorityPlan) error {
	p, ok := canonP(actor)
	if !ok {
		return ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tenant := p.TenantID

	// §6.1 step 5: on the next refused request, resolve an outstanding
	// fence first (best-effort; failures surface in the gate below).
	s.resolveOutstanding(ctx, tenant)

	tx, err := s.service.Store.DB.Begin(ctx)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return ErrSyntheticUnavailable
	}
	// The recheck advisory lock: taken INSIDE the tenant-locked transaction
	// before the authority recheck, exactly as the resolver and the
	// protected releases do. A control-owner fence that proceeded through
	// the prepared-holder path (records.AcquireTenantBoundary) holds this
	// advisory across its authority append, so this transition either waits
	// for that append to land (and then refuses on the active fence at the
	// gate evaluation below) or the fence waits for this transaction's
	// whole recheck-to-Phase-1 window. The Phase 0 append's CAS already
	// refuses a fence that lands inside the window; the advisory makes the
	// refusal a clean gate refusal instead of an aborted append, and keeps
	// every authority-sensitive window uniform with the resolver's
	// two-order construction.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))`, tenant); err != nil {
		return ErrSyntheticUnavailable
	}
	// The durable pending-fence marker (F03): while a control-owner fence
	// append is in flight or unresolved, no fresh transition may pass its
	// authority recheck — the marker is durable, so the refusal holds even
	// if the controller cancelled, crashed, or lost its PostgreSQL
	// lock-owning session while the signed append may still linearize.
	if err := refuseUnderPendingFence(ctx, tx, tenant); err != nil {
		return err
	}
	active, err := syntheticActive(ctx, tx, tenant, p.UserID)
	if err != nil || !active {
		if err == nil {
			return ErrNotFound
		}
		return ErrSyntheticUnavailable
	}
	snap, gerr := s.gate.evaluate(ctx, tx, tenant)
	if gerr != nil {
		// Transition APIs refuse while closed (§7.6, D-7); the refusal is
		// audited on the continuity ledger and sanitized.
		gateRefusalAudit(ctx, tx, tenant, snap.state, snap.head)
		if tx.Commit(ctx) != nil {
			return ErrSyntheticUnavailable
		}
		return ErrGateClosed
	}

	// Phase 0: the intent is durable on the AC before any commit, carrying
	// the exact before-state of the target row.
	if plan.bindGrantID != nil {
		plan.grantID, err = plan.bindGrantID(ctx, tx, p)
		if err != nil {
			var audited syntheticAuditedRefusal
			if errors.As(err, &audited) || errors.Is(err, ErrNotFound) {
				if tx.Commit(ctx) != nil {
					return ErrSyntheticUnavailable
				}
				if errors.As(err, &audited) {
					return audited.response
				}
				return err
			}
			return ErrSyntheticUnavailable
		}
		if plan.grantID == "" {
			return ErrSyntheticUnavailable
		}
	}
	beforeTable, beforeID := plan.grantTable, plan.grantID
	if plan.beforeRow != nil {
		beforeTable, beforeID = plan.beforeRow(ctx, tx, p)
	}
	before := captureRowState(ctx, tx, tenant, beforeTable, beforeID)
	intentID := newIntentID()
	intent, ierr := s.appendIntent(ctx, tenant, plan, intentID, before, snap)
	if ierr != nil {
		return ErrSyntheticUnavailable
	}

	operr := plan.op(ctx, tx, p)
	var audited syntheticAuditedRefusal
	if operr != nil && (errors.As(operr, &audited) || errors.Is(operr, ErrNotFound)) {
		// Governance refused after the fence was written: keep today's
		// refusal behavior exactly (the audited row commits; a definitive
		// not-found keeps its sanitized 404) and resolve the intent by an
		// explicit cancel (§7.1.1, Q-19) — never a silently open fence.
		if tx.Commit(ctx) != nil {
			return ErrSyntheticUnavailable
		}
		s.appendCancel(ctx, tenant, intentID, "governance_refused", p.UserID)
		if errors.As(operr, &audited) {
			return audited.response
		}
		return operr
	}
	if operr != nil {
		// The intent stays unresolved: the tenant closes until resolution
		// (C6). Never an inferred non-occurrence.
		return ErrSyntheticUnavailable
	}

	// Phase 1: the position advances, the pending row binds the intent and
	// the governing digest of the applied rows.
	position := snap.position + 1
	gov, derr := GoverningDigest(ctx, tx, tenant)
	if derr != nil {
		return ErrSyntheticUnavailable
	}
	dbBinding, err := dbBindingOf(ctx, tx)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	if _, err := tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`,
		tenant, position, snap.position); err != nil {
		return ErrSyntheticUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO synthetic_authority_pending
		(tenant_id,position,kind,sub_kind,grant_table,grant_id,actor_id,project_id,matter_id,scope,governing_digest,db_binding,intent_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		tenant, position, plan.kind, pendingValue(plan.subKind), plan.grantTable, pendingValue(plan.grantID), pendingValue(plan.actorID),
		pendingValue(plan.projectID), pendingValue(plan.matterID), pendingValue(plan.scope), gov[:], dbBinding, intentID); err != nil {
		return ErrSyntheticUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrSyntheticUnavailable
	}
	if faultAfter(1) {
		return ErrSyntheticUnavailable
	}

	// Phase 2: the authority record resolves the fence, binding the exact
	// applied state read back from the committed rows. An exact retry
	// after a lost response continues.
	afterTable, afterID := plan.grantTable, plan.grantID
	if plan.afterRow != nil {
		afterTable, afterID = plan.afterRow(ctx, p)
	}
	after := captureRowState(ctx, s.service.Store.DB, tenant, afterTable, afterID)
	rec, p2err := s.appendAuthorityRecord(ctx, tenant, plan, intentID, position, gov, after, intent.Slot, snap)
	if p2err != nil {
		return ErrSyntheticUnavailable
	}
	if faultAfter(2) {
		return ErrSyntheticUnavailable
	}

	// Phase 3: acknowledge (O4). A retry after a lost response is a no-op.
	return s.acknowledge(ctx, tenant, position, rec.Digest)
}

func (s *SyntheticInspection) appendIntent(ctx context.Context, tenant string, plan authorityPlan, intentID string, before json.RawMessage, snap *gateSnapshot) (*authority.Record, error) {
	payload := marshalPayload(authority.IntentPayload{IntentID: intentID, Transition: plan.transitionPayload(intentID, before)})
	rec, _, err := s.gate.client.Append(ctx, &authority.AppendRequest{
		Kind: authority.KindIntent, TenantID: tenant, Payload: payload,
		ExpectedSlot: snap.head.SlotHead + 1, ExpectedAuthorityHead: snap.head.AuthorityHead,
	})
	return rec, err
}

func authorityKindOf(kind string) authority.Kind {
	switch kind {
	case "approve":
		return authority.KindApprove
	case "revoke":
		return authority.KindRevoke
	case "epoch_advance":
		return authority.KindEpochAdvance
	}
	return ""
}

func (s *SyntheticInspection) appendAuthorityRecord(ctx context.Context, tenant string, plan authorityPlan, intentID string, position uint64, gov authority.Digest, after json.RawMessage, intentSlot uint64, snap *gateSnapshot) (*authority.Record, error) {
	payload := marshalPayload(plan.transitionPayload(intentID, after))
	rec, _, err := s.gate.client.Append(ctx, &authority.AppendRequest{
		Kind: authorityKindOf(plan.kind), TenantID: tenant, Payload: payload, Position: position,
		GoverningDigest: gov,
		ExpectedSlot:    intentSlot + 1, ExpectedAuthorityHead: snap.head.AuthorityHead,
	})
	if err != nil {
		// Exact-retry classification: the position may already be held —
		// a re-drive after a completed Phase 2 surfaces as "position is
		// not head+1" (the AC's forward-only position rule), not only as
		// cas_stale. An exact match binds record kind, the transition
		// identity (intent, targets, actor — the recorded after-image
		// Applied is excluded: the re-drive reconstructs it, and the
		// governing digest already binds the applied rows) and the
		// governing digest; any other record at the position is a fork.
		chain, cerr := s.gate.client.Chain(ctx, tenant, 0)
		if cerr == nil {
			for i := range chain {
				r := &chain[i]
				if r.Position == position {
					if r.Kind == authorityKindOf(plan.kind) && transitionIdentity(r.Payload) == transitionIdentity(payload) && r.GoverningDigest == gov {
						return r, nil
					}
					return nil, errors.New("synthetic authority: fork at pending position")
				}
			}
		}
		return nil, err
	}
	return rec, nil
}

// headSnapshotForResolution reports whether a Head error deliberately
// carries the head snapshot: the AC refuses a fenced or fenced-pending
// lineage with its snapshot so the gate can classify (§5.4, §10), and the
// resolver follows the same contract — an ordinary resolution attempt
// under an active control owner still classifies against the snapshot and
// produces its append, which the AC then refuses under the fence's CAS
// ownership. Client.Head already returned that snapshot as its value, so
// callers proceed with the head they hold. Errors without a snapshot
// (transport, authentication, genesis mismatch) remain fatal.
func headSnapshotForResolution(err error) bool {
	var api *authority.APIError
	return errors.As(err, &api) && api.Head != nil && (api.Code == "forbidden" || api.Code == "cas_stale")
}

func (s *SyntheticInspection) appendCancel(ctx context.Context, tenant, intentID, reason, actor string) error {
	head, err := s.gate.client.Head(ctx, tenant)
	if err != nil && !headSnapshotForResolution(err) {
		return err
	}
	payload := marshalPayload(authority.CancelPayload{IntentID: intentID, Reason: reason, ActorID: actor})
	_, _, err = s.gate.client.Append(ctx, &authority.AppendRequest{
		Kind: authority.KindCancel, TenantID: tenant, Payload: payload,
		ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead,
	})
	return err
}

// acknowledge is Phase 3: set the acknowledged position/digest and delete
// the pending row in one fenced transaction. Idempotent.
func (s *SyntheticInspection) acknowledge(ctx context.Context, tenant string, position uint64, digest authority.Digest) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.service.Store.DB.Begin(ctx)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return ErrSyntheticUnavailable
	}
	tag, err := tx.Exec(ctx, `UPDATE synthetic_authority_position SET acked_position=$2, acked_digest=$3
		WHERE tenant_id=$1 AND acked_position <= $2`, tenant, position, digest[:])
	if err != nil || tag.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	if _, err := tx.Exec(ctx, `DELETE FROM synthetic_authority_pending WHERE tenant_id=$1 AND position=$2`, tenant, position); err != nil {
		return ErrSyntheticUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrSyntheticUnavailable
	}
	return nil
}

// pendingValue maps an empty protocol field to SQL NULL for the nullable
// pending-row columns.
func pendingValue(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func dbBindingOf(ctx context.Context, tx pgx.Tx) (string, error) {
	var lsn, txid string
	if err := tx.QueryRow(ctx, `SELECT pg_current_wal_lsn()::text, txid_current()::text`).Scan(&lsn, &txid); err != nil {
		return "", err
	}
	return lsn + "|" + txid, nil
}

// resolveOutstanding is the §7.1.1 auto-resolution pass, run on restart or
// the next refused request: forward exact pending records (Phase 2 lost),
// then classify each remaining unresolved intent against the live rows.
// Only provably narrowing sub-kinds re-drive; approvals and re-enable never
// auto-apply; ambiguous states stay closed for operator recovery.
// ResolveOutstanding drives the §7.1.1 auto-resolution pass directly. The
// ordinary read path invokes it after its gate evaluation; the exported
// name is the deterministic test seam that stages a resolver without the
// HTTP surface.
func (s *SyntheticInspection) ResolveOutstanding(ctx context.Context, tenant string) {
	s.resolveOutstanding(ctx, tenant)
}

func (s *SyntheticInspection) resolveOutstanding(ctx context.Context, tenant string) {
	head, err := s.gate.client.Head(ctx, tenant)
	// fencedLineage reports that this image's lineage is not the active
	// binding (fenced, superseded or unauthenticated under an active
	// control owner, or a CAS refusal): classification still runs so the
	// exact ordinary cancel request is produced and refused by the AC's
	// ownership checks, but a Phase 1 re-drive must never commit under
	// another owner — the guarded recovery resolution owns the intent
	// there (§7.1.1, C8).
	fencedLineage := false
	if err != nil {
		if !headSnapshotForResolution(err) {
			return
		}
		fencedLineage = true
	}
	// Forward Phase 2 for pending rows (crash between Phase 1 and 2).
	rows, err := s.service.Store.DB.Query(ctx, `SELECT position, kind, coalesce(sub_kind,''), grant_table, coalesce(grant_id::text,''), coalesce(actor_id::text,''),
		coalesce(project_id::text,''), coalesce(matter_id::text,''), governing_digest, intent_id
		FROM synthetic_authority_pending WHERE tenant_id=$1 ORDER BY position`, tenant)
	if err != nil {
		return
	}
	type pendingRow struct {
		position                                                              uint64
		kind, subKind, table, grantID, actorID, projectID, matterID, intentID string
		gov                                                                   authority.Digest
	}
	var pending []pendingRow
	for rows.Next() {
		var pr pendingRow
		var gov []byte
		if err := rows.Scan(&pr.position, &pr.kind, &pr.subKind, &pr.table, &pr.grantID, &pr.actorID, &pr.projectID, &pr.matterID, &gov, &pr.intentID); err != nil {
			rows.Close()
			return
		}
		copy(pr.gov[:], gov)
		pending = append(pending, pr)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return
	}
	for _, pr := range pending {
		plan := authorityPlan{kind: pr.kind, subKind: pr.subKind, grantTable: pr.table, grantID: pr.grantID, actorID: pr.actorID}
		rec, err := s.appendAuthorityRecord(ctx, tenant, plan, pr.intentID, pr.position, pr.gov, nil, head.SlotHead, &gateSnapshot{head: head})
		if err != nil {
			if ResolveDebug != nil {
				ResolveDebug("forward append failed at position %d: %v", pr.position, err)
			}
			continue // stays pending: CLOSED_TRANSITION (C1)
		}
		if err := s.acknowledge(ctx, tenant, pr.position, rec.Digest); err != nil {
			if ResolveDebug != nil {
				ResolveDebug("acknowledge failed at position %d: %v", pr.position, err)
			}
			continue
		}
		head, _ = s.gate.client.Head(ctx, tenant)
	}
	// Classify remaining unresolved intents (§7.1.1).
	for _, intentID := range head.UnresolvedIntents {
		chain, err := s.gate.client.Chain(ctx, tenant, 0)
		if err != nil {
			return
		}
		var ip authority.IntentPayload
		found := false
		for i := range chain {
			if chain[i].Kind != authority.KindIntent {
				continue
			}
			var cand authority.IntentPayload
			if json.Unmarshal(chain[i].Payload, &cand) == nil && cand.IntentID == intentID {
				ip, found = cand, true
				break
			}
		}
		if !found {
			continue
		}
		s.resolveIntent(ctx, tenant, ip, fencedLineage)
		head, _ = s.gate.client.Head(ctx, tenant)
	}
}

func (s *SyntheticInspection) resolveIntent(ctx context.Context, tenant string, ip authority.IntentPayload, fencedLineage bool) {
	tr := ip.Transition
	// Approvals and re-enable never auto-apply (widening, §7.1.1).
	if tr.Kind == "approve" || (tr.Kind == "epoch_advance" && tr.SubKind == "re-enable") {
		return
	}
	tx, err := s.service.Store.DB.Begin(ctx)
	if err != nil {
		return
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return
	}
	// The recheck advisory lock: taken INSIDE the tenant-locked
	// transaction before the authority recheck. A control-owner fence
	// that bypassed the row boundary (in-doubt prepared state) holds
	// this advisory across its authority append, so the recheck either
	// waits for that append to land (and then aborts on the active
	// fence) or the fence waits for this transaction's whole
	// recheck-to-Phase-1 window (and linearizes after the commit). The
	// 64-bit hashtextextended key makes distinct tenants sharing the
	// recheck advisory lock unlikely rather than impossible (any finite
	// hash collides; the 32-bit hashtext space admitted practical
	// collisions).
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 7264))`, tenant); err != nil {
		return
	}
	// The durable pending-fence marker (F03): while a control-owner fence
	// append is in flight or unresolved, the intent stays unresolved and the
	// guarded recovery disposition owns it (D-7) — no Phase-1 re-drive can
	// commit across an ambiguous append outcome.
	if skipUnderPendingFence(ctx, tx, tenant) {
		return
	}
	m, err := readAuthorityMarkers(ctx, tx, tenant)
	if err != nil || m.position != m.acked {
		return // pending work exists: handled by the forwarding pass
	}
	action, reason, apply := s.classifyIntent(ctx, tx, tenant, tr)
	switch action {
	case "cancel":
		// The cancel append is AC-only (no DB writes): run it OUTSIDE the
		// tenant-locked transaction so the boundary is never held across
		// an AC round trip (a concurrent control-owner admission holding
		// the boundary during its own fence append must not deadlock
		// against the resolver), and so the AC's CAS and ownership checks
		// remain the sole arbiter of the append. The classification above
		// ran under the lock and is a consistent decision.
		if err := tx.Rollback(ctx); err != nil {
			return
		}
		s.appendCancel(ctx, tenant, ip.IntentID, reason, tr.ActorID)
		return
	case "stay_closed":
		return
	}
	// Re-drive the narrowing transition through its own Phase 1–3. Under a
	// fenced lineage (active recovery admission or lineage fence) the AC
	// would refuse the Phase 2 authority append AFTER Phase 1 had already
	// committed here — an unauthorized ordinary transition — so the
	// re-drive stays closed and the guarded recovery resolution owns the
	// intent; only the classification and the cancel attempt above run.
	if fencedLineage {
		return
	}
	// Re-validate the lineage INSIDE the tenant-locked transaction: the
	// recovery admission takes the same row lock across its fence append,
	// so the state observed here cannot change before this transaction
	// commits — a fence that wants to land must wait for this lock. Any
	// refusal (fence, supersession, unauthenticated or transient) aborts
	// the re-drive fail-closed; the pending row left by a legitimate
	// earlier commit is dispositioned by the guarded recovery resolution.
	if head, err := s.gate.client.Head(ctx, tenant); err != nil || head.ControlSlot.Kind != "" {
		return
	}
	position := m.position + 1
	if _, err := apply(tenant, tx); err != nil {
		return
	}
	gov, derr := GoverningDigest(ctx, tx, tenant)
	if derr != nil {
		return
	}
	dbBinding, err := dbBindingOf(ctx, tx)
	if err != nil {
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`,
		tenant, position, m.position); err != nil {
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO synthetic_authority_pending
		(tenant_id,position,kind,sub_kind,grant_table,grant_id,actor_id,project_id,matter_id,scope,governing_digest,db_binding,intent_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		tenant, position, tr.Kind, pendingValue(tr.SubKind), tr.GrantTable, pendingValue(tr.GrantID), pendingValue(tr.ActorID),
		pendingValue(tr.ProjectID), pendingValue(tr.MatterID), nil, gov[:], dbBinding, ip.IntentID); err != nil {
		return
	}
	if tx.Commit(ctx) != nil {
		return
	}
	head, _ := s.gate.client.Head(ctx, tenant)
	after := captureRowState(ctx, s.service.Store.DB, tenant, tr.GrantTable, tr.GrantID)
	rec, err := s.appendAuthorityRecord(ctx, tenant, authorityPlan{kind: tr.Kind, subKind: tr.SubKind, grantTable: tr.GrantTable, grantID: tr.GrantID, actorID: tr.ActorID},
		ip.IntentID, position, gov, after, head.SlotHead, &gateSnapshot{head: head})
	if err != nil {
		return
	}
	_ = s.acknowledge(ctx, tenant, position, rec.Digest)
}

// inspectionProjection parses the exact five-field authority projection. Duplicate,
// missing, extra or malformed fields cannot constitute an authenticated proof.
var inspectionUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// 512 bytes comfortably accommodates PostgreSQL's five fixed keys, two
// canonical UUIDs, three numeric tokens of up to 40 bytes, and JSON spacing.
// Bound the entire input before the decoder or projection map can allocate.
const inspectionProjectionMaxBytes = 512

func inspectionProjection(raw []byte) (map[string]json.RawMessage, bool) {
	if len(raw) > inspectionProjectionMaxBytes {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, false
	}
	m := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, false
		}
		k, ok := token.(string)
		if !ok || len(m) >= 5 {
			return nil, false
		}
		switch k {
		case "grant_id", "approver_id", "revoked_at", "expires_at", "approval_revision":
		default:
			return nil, false
		}
		if _, exists := m[k]; exists {
			return nil, false
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, false
		}
		m[k] = v
	}
	if _, err = d.Token(); err != nil {
		return nil, false
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, false
	}
	keys := []string{"grant_id", "approver_id", "revoked_at", "expires_at", "approval_revision"}
	if len(m) != len(keys) {
		return nil, false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return nil, false
		}
	}
	for _, k := range []string{"grant_id", "approver_id"} {
		if string(m[k]) == "null" {
			continue
		}
		var s string
		if json.Unmarshal(m[k], &s) != nil || !inspectionUUID.MatchString(s) {
			return nil, false
		}
	}
	for _, k := range []string{"revoked_at", "expires_at", "approval_revision"} {
		v := m[k]
		if string(v) == "null" {
			continue
		}
		if len(v) > 40 || bytes.ContainsAny(v, "eE\"") {
			return nil, false
		}
		r, ok := new(big.Rat).SetString(string(v))
		if !ok {
			return nil, false
		}
		if k == "approval_revision" && !r.IsInt() {
			return nil, false
		}
	}
	// Database constraints bind approval fields as a group.
	absent := string(m["grant_id"]) == "null"
	for _, k := range []string{"approver_id", "expires_at", "approval_revision"} {
		if (string(m[k]) == "null") != absent {
			return nil, false
		}
	}
	return m, true
}

func inspectionBeforeEqual(before, live []byte) bool {
	a, ok := inspectionProjection(before)
	if !ok || string(a["revoked_at"]) != "null" {
		return false
	}
	b, ok := inspectionProjection(live)
	if !ok {
		return false
	}
	for _, k := range []string{"grant_id", "approver_id", "revoked_at", "expires_at", "approval_revision"} {
		x, y := string(a[k]), string(b[k])
		if x == y {
			continue
		}
		if x == "null" || y == "null" || k == "grant_id" || k == "approver_id" {
			return false
		}
		xr, xok := new(big.Rat).SetString(x)
		yr, yok := new(big.Rat).SetString(y)
		if !xok || !yok || xr.Cmp(yr) != 0 {
			return false
		}
	}
	return true
}

// classifyIntent inspects the live rows against the recorded transition:
// narrowing sub-kinds with an exact before-state re-drive ("drive"), moot
// outcomes cancel, everything else stays closed (§7.1.1 table).
func (s *SyntheticInspection) classifyIntent(ctx context.Context, tx pgx.Tx, tenant string, tr authority.TransitionPayload) (string, string, func(string, pgx.Tx) (json.RawMessage, error)) {
	switch {
	case tr.Kind == "revoke" && tr.GrantTable == "synthetic_inspection_requests":
		proof, valid := inspectionProjection(tr.Applied)
		if !valid || string(proof["revoked_at"]) != "null" || !inspectionUUID.MatchString(tr.GrantID) {
			return "stay_closed", "", nil
		}
		var live string
		err := tx.QueryRow(ctx, rowStateQueries[tr.GrantTable], tenant, tr.GrantID).Scan(&live)
		if errors.Is(err, pgx.ErrNoRows) {
			return "cancel", "subject_absent", nil
		}
		if err != nil || !inspectionBeforeEqual(tr.Applied, []byte(live)) {
			return "stay_closed", "inspection_before_state_drifted", nil
		}
		return "drive", "", reDriveRevoke(tr)
	case tr.Kind == "revoke" && authorityGrantTables[tr.GrantTable]:
		var revoked *float64
		err := tx.QueryRow(ctx, `SELECT extract(epoch from revoked_at) FROM `+pgx.Identifier{tr.GrantTable}.Sanitize()+
			` WHERE tenant_id=$1 AND id=$2`, tenant, tr.GrantID).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return "cancel", "subject_absent", nil
		}
		if err != nil {
			return "stay_closed", "", nil
		}
		if revoked != nil {
			return "cancel", "already_effect", nil
		}
		return "drive", "", reDriveRevoke(tr)
	case tr.Kind == "epoch_advance" && tr.SubKind == "disable":
		var disabled *float64
		err := tx.QueryRow(ctx, `SELECT extract(epoch from disabled_at) FROM users WHERE tenant_id=$1 AND id=$2`, tenant, tr.GrantID).Scan(&disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return "cancel", "subject_absent", nil
		}
		if err != nil {
			return "stay_closed", "", nil
		}
		if disabled != nil {
			return "cancel", "already_effect", nil
		}
		return "drive", "", reDriveDisable(tr.GrantID)
	case tr.Kind == "epoch_advance" && tr.SubKind == "remap":
		// The intent's Applied is the BEFORE image (matter and epoch at
		// issue time); the recorded target is tr.MatterID. A re-drive is
		// legal only when the live project still matches the before image
		// exactly: a drifted project is never blindly re-mapped (that
		// could carry it onto a matter holding grants issued for it), and
		// an already-applied remap stays closed.
		var matter string
		err := tx.QueryRow(ctx, `SELECT matter_id::text, coalesce(protected_membership_epoch::float8,-1) FROM projects WHERE tenant_id=$1 AND id=$2`, tenant, tr.GrantID).Scan(&matter, new(float64))
		if errors.Is(err, pgx.ErrNoRows) {
			return "cancel", "subject_absent", nil
		}
		if err != nil {
			return "stay_closed", "", nil
		}
		if tr.MatterID == "" || matter == tr.MatterID {
			return "stay_closed", "", nil
		}
		var before struct {
			MatterID string  `json:"matter_id"`
			Epoch    float64 `json:"protected_membership_epoch"`
		}
		if json.Unmarshal(tr.Applied, &before) != nil {
			return "stay_closed", "", nil
		}
		var epoch float64
		if qerr := tx.QueryRow(ctx, `SELECT coalesce(protected_membership_epoch::float8,-1) FROM projects WHERE tenant_id=$1 AND id=$2`, tenant, tr.GrantID).Scan(&epoch); qerr == nil && epoch != before.Epoch {
			return "stay_closed", "remap_before_state_drifted", nil
		}
		if before.MatterID == "" || matter != before.MatterID {
			return "stay_closed", "remap_before_state_drifted", nil
		}
		return "drive", "", reDriveRemap(tr.GrantID, tr.MatterID)
	}
	return "stay_closed", "", nil
}

// reDriveRevoke re-applies a revoked intent with the exact recorded value.
func reDriveRevoke(tr authority.TransitionPayload) func(string, pgx.Tx) (json.RawMessage, error) {
	var applied struct {
		RevokedAt float64 `json:"revoked_at"`
	}
	hasRecorded := json.Unmarshal(tr.Applied, &applied) == nil && applied.RevokedAt != 0
	// Without a recorded applied value (PostgreSQL rolled back between
	// Phase 1 and Phase 2), §6.1 step 5 re-drives the revocation as
	// ordinary protocol operation — a fresh first-revocation timestamp,
	// never an inferred non-occurrence.
	at := time.UnixMicro(int64(applied.RevokedAt * 1e6)).UTC()
	return func(tenant string, tx pgx.Tx) (json.RawMessage, error) {
		value := at
		if !hasRecorded {
			value = time.Now().UTC()
		}
		tag, err := tx.Exec(context.Background(), `UPDATE `+pgx.Identifier{tr.GrantTable}.Sanitize()+
			` SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, tenant, tr.GrantID, value)
		if err != nil || tag.RowsAffected() != 1 {
			return nil, errors.New("synthetic authority: revocation re-drive did not apply")
		}
		if hasRecorded {
			return tr.Applied, nil
		}
		out, _ := json.Marshal(struct {
			RevokedAt float64 `json:"revoked_at"`
		}{float64(value.UnixMicro()) / 1e6})
		return out, nil
	}
}

func reDriveDisable(userID string) func(string, pgx.Tx) (json.RawMessage, error) {
	return func(tenant string, tx pgx.Tx) (json.RawMessage, error) {
		tag, err := tx.Exec(context.Background(), `UPDATE users SET disabled_at=clock_timestamp(), protected_membership_epoch=protected_membership_epoch+1
			WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, tenant, userID)
		if err != nil || tag.RowsAffected() != 1 {
			return nil, errors.New("synthetic authority: disable re-drive did not apply")
		}
		return nil, nil
	}
}

func reDriveRemap(projectID, matter string) func(string, pgx.Tx) (json.RawMessage, error) {
	return func(tenant string, tx pgx.Tx) (json.RawMessage, error) {
		tag, err := tx.Exec(context.Background(), `UPDATE projects SET matter_id=$3 WHERE tenant_id=$1 AND id=$2`, tenant, projectID, matter)
		if err != nil || tag.RowsAffected() != 1 {
			return nil, errors.New("synthetic authority: remap re-drive did not apply")
		}
		return nil, nil
	}
}

// transitionIdentity digests a transition payload's binding identity —
// everything except the after-image (Applied), which a re-drive
// reconstructs while the governing digest binds the applied rows.
func transitionIdentity(payload json.RawMessage) string {
	var tp authority.TransitionPayload
	if json.Unmarshal(payload, &tp) != nil {
		return "malformed:" + string(payload)
	}
	tp.Applied = nil
	b, _ := json.Marshal(tp)
	return string(b)
}
