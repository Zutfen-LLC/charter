// SPDX-License-Identifier: Apache-2.0
package records

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// FencePendingMarker is the durable per-tenant record of one control-owner
// fence append (recovery admission or handoff lineage fence) whose outcome is
// not yet positively resolved. It is committed while the tenant boundary is
// held, before the append is issued, and is removed only after terminal
// resolution: the exact record observed on the authenticated chain, or
// irrevocable nonexecution established. Unlike the PostgreSQL boundary
// (row lock or advisory), the marker survives controller cancellation,
// controller crashes and loss of the lock-owning session, so an ordinary
// authority-sensitive window can never pass its recheck while a genuine
// signed fence append may still linearize.
type FencePendingMarker struct {
	TenantID              string          `json:"tenant_id"`
	Kind                  string          `json:"kind"` // recovery|handoff
	OpID                  string          `json:"op_id"`
	Generation            uint64          `json:"generation"`
	ExpectedSlot          uint64          `json:"expected_slot"`
	ExpectedAuthorityHead uint64          `json:"expected_authority_head"`
	Request               json.RawMessage `json:"request"`
}

// ErrFenceAppendUnresolved is returned when a fence append's fate could not
// be resolved to a terminal disposition; the marker is retained and the
// tenant stays closed for ordinary windows until a re-drive resolves it.
var ErrFenceAppendUnresolved = errors.New("fence append outcome unresolved; tenant held closed")

// ErrFenceAppendForeign is returned when the tenant's unresolved fence
// append belongs to the other control class; only its owning class may
// resolve it (exact retry and recovery ownership).
var ErrFenceAppendForeign = errors.New("unresolved fence append owned by another control class")

// ErrControlSlotOwned is returned before a marker is inserted when the AC
// control slot is owned by a different operation. It is a definitive refusal:
// the caller must not hold the tenant closed behind a marker that can never
// resolve.
var ErrControlSlotOwned = errors.New("authority control slot owned by another operation")

// ErrFenceAppendStale is returned before a marker is inserted when the AC
// head's next slot is not the caller's P0 slot.
var ErrFenceAppendStale = errors.New("fence append expected slot is stale")

// ErrFenceAppendActive is returned when the AC control slot already owns the
// exact operation; the caller must adopt/classify the recorded request rather
// than insert a second marker.
var ErrFenceAppendActive = errors.New("control slot already owns this operation")

// ErrFenceAppendDisplaced is returned when the fully verified chain proves
// the P0 slot is occupied by a non-exact record, so the P0 can never land.
var ErrFenceAppendDisplaced = errors.New("pending fence record slot displaced")

// ErrFenceAppendContentMismatch is returned when the AC already owns the
// exact operation identity but the caller's request content differs from the
// recorded pending request. The caller must adopt the recorded content, not
// substitute its own.
var ErrFenceAppendContentMismatch = errors.New("fence append content differs from the recorded pending request")

// ErrFenceAppendAbandoned is the definitive non-execution result of the
// explicit clear exit. It is never a success: the exact P1 record is absent
// and the clear occupies its slot.
var ErrFenceAppendAbandoned = errors.New("fence append abandoned by explicit clear; not executed")

// Fence resolution outcomes.
const (
	FenceResolvedExecuted    = "executed"
	FenceResolvedNotExecuted = "not_executed"
	FenceResolvedUnresolved  = "unresolved"
)

// FenceAC is the authority-chain surface the resolution driver needs; it is
// satisfied by *authority.Client.
type FenceAC interface {
	Append(ctx context.Context, req *authority.AppendRequest) (*authority.Record, authority.HeadInfo, error)
	Head(ctx context.Context, tenant string) (authority.HeadInfo, error)
	Chain(ctx context.Context, tenant string, sinceSlot uint64) ([]authority.Record, error)
	VerifyChain(records []authority.Record, head authority.HeadInfo) error
}

// Resolution retry parameters. These bound the resolution LOOP only — the
// durable marker is the invariant, so the values are liveness knobs, never
// correctness assumptions. Tests may shrink them.
var (
	FenceResolveAttempts = 6
	FenceResolveDelay    = 250 * time.Millisecond
)

// FenceMarkerInsertTimeout bounds every marker-table pool operation (insert
// and clear). The insert runs on a SECOND pool connection while the caller's
// boundary transaction retains the first, so an exhausted pool must time out
// fail-closed (no marker, no append, boundary released, retryable) instead
// of waiting indefinitely for a connection the caller itself is holding.
var FenceMarkerInsertTimeout = 5 * time.Second

// InsertFencePending commits the marker for one control-owner fence append.
// The append request is recorded verbatim (peer proofs excluded — they are
// re-signed per attempt; identity is the request's content: kind, tenant,
// position, payload, governing digest, DB binding, admission binding and the
// CAS view). A unique violation means the tenant already has an unresolved
// fence append: the caller must refuse (shared control-slot exclusivity).
func InsertFencePending(ctx context.Context, db *pgxpool.Pool, m *FencePendingMarker) error {
	_, err := db.Exec(ctx, `INSERT INTO synthetic_fence_pending
		(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		m.TenantID, m.Kind, m.OpID, m.Generation, m.ExpectedSlot, m.ExpectedAuthorityHead, []byte(m.Request))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("tenant %s already has an unresolved fence append: %w", m.TenantID, ErrFenceAppendForeign)
		}
		return err
	}
	return nil
}

// PendingFence reads the tenant's unresolved marker, or nil when none. The
// query interface accepts a pool or an in-transaction tx. An unreadable
// marker is an error: callers must fail closed (an unknown pending state
// fences, it never permits).
func PendingFence(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, tenant string) (*FencePendingMarker, error) {
	var m FencePendingMarker
	var request []byte
	err := q.QueryRow(ctx, `SELECT tenant_id::text,kind,op_id,generation,expected_slot,expected_authority_head,request
		FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(
		&m.TenantID, &m.Kind, &m.OpID, &m.Generation, &m.ExpectedSlot, &m.ExpectedAuthorityHead, &request)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.Request = json.RawMessage(request)
	return &m, nil
}

// HasPendingTail is only an admission-work hint; the chain verifier is still
// required under the boundary before an identified pending request is adopted.
// A stale absence cannot authorize an append: the authority CAS and slot checks
// remain the arbiter of every new pending record.
func HasPendingTail(ctx context.Context, ac FenceAC, tenant string) (bool, error) {
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		return false, err
	}
	return len(chain) != 0 && chain[len(chain)-1].Kind == authority.KindFencePending, nil
}

// ChainPendingFence reconstructs an outstanding chain marker from a verified full chain.
func ChainPendingFence(ctx context.Context, ac FenceAC, tenant string) (*FencePendingMarker, error) {
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		return nil, err
	}
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if err := ac.VerifyChain(chain, head); err != nil {
		return nil, err
	}
	if uint64(len(chain)) != head.SlotHead {
		return nil, errors.New("pending chain is incomplete")
	}
	for i := range chain {
		if chain[i].Slot != uint64(i+1) || chain[i].TenantID != tenant {
			return nil, errors.New("pending chain identity mismatch")
		}
	}
	if head.ControlSlot.Stage != "pending" {
		return nil, nil
	}
	if len(chain) == 0 || chain[len(chain)-1].Kind != authority.KindFencePending {
		return nil, errors.New("pending chain record missing")
	}
	var p authority.FencePendingPayload
	if err := json.Unmarshal(chain[len(chain)-1].Payload, &p); err != nil {
		return nil, err
	}
	if p.ControlClass != head.ControlSlot.Kind || p.OpID != head.ControlSlot.ID || p.Generation != head.ControlSlot.Generation || p.Request.TenantID != tenant || p.Request.ExpectedSlot != head.SlotHead+1 {
		return nil, errors.New("pending chain binding mismatch")
	}
	body, err := json.Marshal(p.Request)
	if err != nil {
		return nil, err
	}
	return &FencePendingMarker{TenantID: tenant, Kind: p.ControlClass, OpID: p.OpID, Generation: p.Generation, ExpectedSlot: p.Request.ExpectedSlot, ExpectedAuthorityHead: p.Request.ExpectedAuthorityHead, Request: body}, nil
}

// ClearFencePending removes the marker for one exact operation identity. It
// is idempotent: clearing an already-cleared marker succeeds (the desired
// end state — no marker — already holds), which keeps concurrent
// resolutions and re-drives from spuriously failing.
func ClearFencePending(ctx context.Context, db *pgxpool.Pool, tenant, opID string) error {
	_, err := db.Exec(ctx, `DELETE FROM synthetic_fence_pending WHERE tenant_id=$1 AND op_id=$2`, tenant, opID)
	return err
}

// ClearFencePendingExact removes only the exact owner marker: tenant, kind,
// operation id, generation, expected slot and expected authority head must
// all match. A foreign class or generation reusing the same operation id is
// preserved.
func ClearFencePendingExact(ctx context.Context, db *pgxpool.Pool, m *FencePendingMarker) error {
	_, err := db.Exec(ctx, `DELETE FROM synthetic_fence_pending
		WHERE tenant_id=$1 AND kind=$2 AND op_id=$3 AND generation=$4 AND expected_slot=$5 AND expected_authority_head=$6`,
		m.TenantID, m.Kind, m.OpID, m.Generation, m.ExpectedSlot, m.ExpectedAuthorityHead)
	return err
}

// markerAppend rebuilds the exact append request from the marker's recorded
// content. The peer field is zeroed: the AC client re-signs each attempt,
// and the server-side identity is the request content, not the nonce.
func markerAppend(m *FencePendingMarker) *authority.AppendRequest {
	var req authority.AppendRequest
	if err := json.Unmarshal(m.Request, &req); err != nil {
		return nil
	}
	req.Peer = authority.PeerAuth{}
	if req.TenantID == "" {
		req.TenantID = m.TenantID
	}
	return &req
}

func pendingRequest(m *FencePendingMarker) (*authority.AppendRequest, error) {
	p1 := markerAppend(m)
	if p1 == nil || p1.ExpectedSlot < 2 || p1.Admission == nil {
		return nil, errors.New("pending marker malformed")
	}
	payload, err := json.Marshal(authority.FencePendingPayload{ControlClass: m.Kind, OpID: m.OpID, Generation: m.Generation, Request: *p1})
	if err != nil {
		return nil, err
	}
	return &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: m.TenantID, Payload: payload, ExpectedSlot: p1.ExpectedSlot - 1, ExpectedAuthorityHead: p1.ExpectedAuthorityHead}, nil
}

// ensurePending confirms P0 by its exact verified chain identity before P1.
func ensurePending(ctx context.Context, ac FenceAC, m *FencePendingMarker) error {
	p0, err := pendingRequest(m)
	if err != nil {
		return err
	}
	body, err := json.Marshal(p0)
	if err != nil {
		return err
	}
	pm := *m
	pm.ExpectedSlot, pm.Request = p0.ExpectedSlot, body
	r, _, err := ac.Append(ctx, p0)
	if err == nil && r != nil && r.Slot == p0.ExpectedSlot && exactRecord(&pm, r) {
		return nil
	}
	if err == nil {
		err = errors.New("pending read-back mismatch")
	}
	found, _, headSlot, verifyErr := classifyChain(context.WithoutCancel(ctx), ac, &pm)
	if verifyErr == nil && found {
		return nil
	}
	if verifyErr == nil && headSlot >= p0.ExpectedSlot {
		// The exact CAS on P0's expected slot is permanently stale because a
		// non-exact record occupies it. Preserve the original AC refusal (a
		// cas_stale APIError) so callers that retry the exact-CAS loser keep
		// their contract, and mark the terminal displacement for F04 callers.
		return fmt.Errorf("pending record slot displaced (cas_stale: expected slot %d, chain head %d): %w: %w", p0.ExpectedSlot, headSlot, err, ErrFenceAppendDisplaced)
	}
	return fmt.Errorf("pending record not confirmed: %w: %w", err, ErrFenceAppendUnresolved)
}

// recordedPendingRequest reconstructs the exact P0-recorded P1 request from a
// fully verified complete chain, bound to the exact P1 slot: the P0 must be
// the record immediately before P1 and must embed a request whose expected
// slot is P1. A historical same-owner P0 at an earlier slot is never selected.
func recordedPendingRequest(ctx context.Context, ac FenceAC, tenant, kind, opID string, generation uint64, p1Slot uint64) (*FencePendingMarker, error) {
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		return nil, err
	}
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if err := ac.VerifyChain(chain, head); err != nil {
		return nil, err
	}
	if len(chain) == 0 || chain[0].Slot != 1 || chain[len(chain)-1].Slot != head.SlotHead {
		return nil, errors.New("authority: pending chain is incomplete")
	}
	for i := 1; i < len(chain); i++ {
		if chain[i].Slot != chain[i-1].Slot+1 {
			return nil, errors.New("authority: pending chain has a slot gap")
		}
	}
	if p1Slot < 2 {
		return nil, nil
	}
	for i := range chain {
		r := &chain[i]
		if r.Slot != p1Slot-1 || r.TenantID != tenant || r.Kind != authority.KindFencePending {
			continue
		}
		var p authority.FencePendingPayload
		if json.Unmarshal(r.Payload, &p) != nil {
			return nil, errors.New("pending record payload malformed")
		}
		if p.ControlClass != kind || p.OpID != opID || p.Generation != generation || p.Request.ExpectedSlot != p1Slot {
			return nil, nil
		}
		body, err := json.Marshal(p.Request)
		if err != nil {
			return nil, err
		}
		return &FencePendingMarker{TenantID: tenant, Kind: kind, OpID: opID, Generation: generation, ExpectedSlot: p.Request.ExpectedSlot, ExpectedAuthorityHead: p.Request.ExpectedAuthorityHead, Request: body}, nil
	}
	return nil, nil
}

// sameRecordedRequest compares two recorded request JSON encodings by their
// normalized protocol fields. Peer proofs are excluded (each attempt
// re-signs); the encodings may differ only in that omitted field.
func sameRecordedRequest(a, b json.RawMessage) bool {
	var ra, rb authority.AppendRequest
	if json.Unmarshal(a, &ra) != nil || json.Unmarshal(b, &rb) != nil {
		return false
	}
	ra.Peer, rb.Peer = authority.PeerAuth{}, authority.PeerAuth{}
	if ra.Kind != rb.Kind || ra.TenantID != rb.TenantID || ra.Position != rb.Position ||
		ra.GoverningDigest != rb.GoverningDigest || ra.DBBinding != rb.DBBinding ||
		ra.ExpectedSlot != rb.ExpectedSlot || ra.ExpectedAuthorityHead != rb.ExpectedAuthorityHead ||
		!bytes.Equal(ra.Payload, rb.Payload) {
		return false
	}
	if (ra.Admission == nil) != (rb.Admission == nil) {
		return false
	}
	if ra.Admission != nil && *ra.Admission != *rb.Admission {
		return false
	}
	return true
}

// exactRecord reports whether r is the exact record the marker's append
// produces: same kind, tenant, position, payload bytes, governing digest and
// DB binding (the admission binding is request-side validation only; the
// record class and payload — which carry the unique operation id — pin the
// identity). The marker's request bytes round-trip PostgreSQL's json type
// byte-preservingly, so the comparison is exact on every path, including
// after a controller crash and re-drive.
func exactRecord(m *FencePendingMarker, r *authority.Record) bool {
	req := markerAppend(m)
	if req == nil {
		return false
	}
	return r.Slot == req.ExpectedSlot && r.Kind == req.Kind && r.TenantID == m.TenantID && r.Position == req.Position &&
		bytes.Equal(r.Payload, req.Payload) && r.GoverningDigest == req.GoverningDigest &&
		r.DBBinding == req.DBBinding
}

// classifyChain reads and fully verifies the tenant's authenticated chain
// and classifies the marker's terminal state on it: EXECUTED with the exact
// record, or the verified head slot for the irrevocable-conflict rule (a
// conflicting record at or above the expected slot while the exact record is
// absent — the AC is append-only, never rewound, tamper-refusing at boot and
// exposes no restore or delete API, so a CAS on the expected slot can never
// succeed afterwards). The chain is verified as a WHOLE — signature,
// deployment binding, genesis-anchored linkage, slot and position continuity
// through the client's C4 check — plus tenant identity, never as loose
// signed records: a truncated, split or foreign-tenant response cannot
// masquerade as the full chain and cannot prove nonexecution.
func classifyChain(ctx context.Context, ac FenceAC, m *FencePendingMarker) (executed bool, record *authority.Record, headSlot uint64, err error) {
	chain, cerr := ac.Chain(ctx, m.TenantID, 0)
	if cerr != nil {
		return false, nil, 0, cerr
	}
	head, herr := ac.Head(ctx, m.TenantID)
	if herr != nil {
		return false, nil, 0, herr
	}
	if verr := ac.VerifyChain(chain, head); verr != nil {
		return false, nil, 0, verr
	}
	// Completeness: the full chain since slot 0 must be exactly that — a
	// response starting at slot 1 (anchored: the client's C4 check then
	// verifies the genesis link), spanning unbroken to the head's current
	// slot. A prefix (truncated tail), a suffix (truncated head) or a
	// gapped response can never be mistaken for the chain, so absence of
	// the exact record on it is never mistaken for nonexecution.
	if len(chain) == 0 && head.SlotHead != 0 {
		return false, nil, 0, fmt.Errorf("authority: chain is empty but head reports slot %d", head.SlotHead)
	}
	if len(chain) > 0 {
		if chain[0].Slot != 1 {
			return false, nil, 0, fmt.Errorf("authority: chain starts at slot %d, not 1 (truncated response)", chain[0].Slot)
		}
		if chain[len(chain)-1].Slot != head.SlotHead {
			return false, nil, 0, fmt.Errorf("authority: chain ends at slot %d but head reports slot %d", chain[len(chain)-1].Slot, head.SlotHead)
		}
		for i := 1; i < len(chain); i++ {
			if chain[i].Slot != chain[i-1].Slot+1 {
				return false, nil, 0, fmt.Errorf("authority: chain slot gap before slot %d", chain[i].Slot)
			}
		}
	}
	for i := range chain {
		if chain[i].TenantID != m.TenantID {
			return false, nil, 0, fmt.Errorf("authority: chain record at slot %d bound to a foreign tenant", chain[i].Slot)
		}
		if exactRecord(m, &chain[i]) {
			r := chain[i]
			return true, &r, head.SlotHead, nil
		}
	}
	return false, nil, head.SlotHead, nil
}

// GateFenceAppendPending is the closed gate state while a control-owner
// fence append is unresolved: its outcome is not yet positively terminal,
// so every authority-sensitive ordinary window fails closed (D-7).
var GateFenceAppendPending = GateState("FENCE_APPEND_PENDING")

// refuseUnderPendingFence closes one authority-sensitive ordinary window
// (protected release, fresh transition) while a control-owner fence append
// is unresolved. The refusal is audited on the continuity ledger exactly
// like a closed gate state and surfaces as the sanitized ErrGateClosed. A
// nil return means no marker exists and the window proceeds. An unreadable
// marker state fails closed (an unknown pending state never permits); retry
// converges.
func refuseUnderPendingFence(ctx context.Context, tx pgx.Tx, tenant string) error {
	var kind string
	err := tx.QueryRow(ctx, `SELECT kind FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrSyntheticUnavailable
	}
	gateStateDebug(GateFenceAppendPending, tenant, "kind="+kind)
	gateRefusalAudit(ctx, tx, tenant, GateFenceAppendPending, authority.HeadInfo{})
	if tx.Commit(ctx) != nil {
		return ErrSyntheticUnavailable
	}
	return ErrGateClosed
}

// skipUnderPendingFence is the resolver's marker gate: resolveIntent has no
// error surface, so while a control-owner fence append is in flight or
// unresolved the intent is left unresolved and the guarded recovery
// disposition owns it (D-7) — no Phase-1 re-drive, no pending row, no
// authority record. This is an internal skip, not a user-facing refusal, so
// it writes no ledger row; the transaction rolls back with nothing written.
// An unreadable pending state fences (fail closed): an unknown pending
// state never permits the re-drive.
func skipUnderPendingFence(ctx context.Context, tx pgx.Tx, tenant string) bool {
	var kind string
	err := tx.QueryRow(ctx, `SELECT kind FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&kind)
	// Any row present — readable or unreadable — fences: an unknown pending
	// state never permits the re-drive (fail closed, D-7).
	return !errors.Is(err, pgx.ErrNoRows)
}

// FenceResolution is the terminal disposition of a pending fence marker.
type FenceResolution struct {
	Outcome string
	Record  *authority.Record
	Err     error
	// Refusal preserves the actual typed refusal observed at the P1 attempt.
	// It is diagnostic context, never proof of nonexecution.
	Refusal error
}

// ResolveFencePending drives an unresolved fence marker to a terminal
// disposition:
//
//   - EXECUTED: the exact record is durably observed on the authenticated
//     chain (the retry's own success, or a read-back of the original that
//     landed late — a lost acknowledgment, or a concurrent same-identity
//     re-drive).
//   - NOT_EXECUTED: irrevocable nonexecution — a fully verified chain shows
//     a conflicting record at or above the append's expected slot while the
//     exact record is absent.
//   - UNRESOLVED: the marker is retained and the tenant stays closed.
//
// Resolution never treats a Head lookup, an HTTP timeout, connection loss,
// caller cancellation, or an unverified chain snapshot as proof of
// nonexecution; the retry loop is bounded liveness, not the invariant.
// Resolution deliberately does not inherit the caller's cancellation: a
// cancelled controller must still resolve the append it issued.
func ResolveFencePending(ctx context.Context, ac FenceAC, m *FencePendingMarker, probe func() error) FenceResolution {
	resolveCtx := context.WithoutCancel(ctx)
	executed, exact, slot, classifyErr := classifyChain(resolveCtx, ac, m)
	if classifyErr == nil && executed {
		return FenceResolution{Outcome: FenceResolvedExecuted, Record: exact}
	}
	if classifyErr == nil && slot >= m.ExpectedSlot {
		return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: fmt.Errorf("pending slot displaced")}
	}
	p0, p0Err := pendingRequest(m)
	if p0Err != nil {
		return FenceResolution{Outcome: FenceResolvedUnresolved, Err: p0Err}
	}
	p0Body, p0Err := json.Marshal(p0)
	if p0Err != nil {
		return FenceResolution{Outcome: FenceResolvedUnresolved, Err: p0Err}
	}
	pm := *m
	pm.ExpectedSlot, pm.Request = p0.ExpectedSlot, p0Body
	p0Executed, _, p0Head, p0VerifyErr := classifyChain(resolveCtx, ac, &pm)
	if p0VerifyErr == nil && !p0Executed && p0Head >= p0.ExpectedSlot {
		return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: fmt.Errorf("pending record slot displaced")}
	}
	if err := ensurePending(resolveCtx, ac, m); err != nil {
		return FenceResolution{Outcome: FenceResolvedUnresolved, Err: err}
	}
	var lastRefusal error
	for attempt := 0; attempt < FenceResolveAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(FenceResolveDelay):
			case <-resolveCtx.Done():
			}
		}
		req := markerAppend(m)
		if req == nil {
			return FenceResolution{Outcome: FenceResolvedUnresolved, Err: fmt.Errorf("fence pending marker request malformed: %w", ErrFenceAppendUnresolved)}
		}
		if probe == nil || probe() != nil {
			return FenceResolution{Outcome: FenceResolvedUnresolved, Err: ErrFenceAppendUnresolved, Refusal: lastRefusal}
		}
		rec, _, err := ac.Append(resolveCtx, req)
		if err == nil {
			return FenceResolution{Outcome: FenceResolvedExecuted, Record: rec}
		}
		lastRefusal = err
		// Classify against the fully verified chain: the original (or a
		// concurrent same-identity re-drive) may have landed — the retry's
		// CAS is stale against OUR record — or a conflicting record may
		// permanently block the CAS.
		executed, exact, headSlot, cerr := classifyChain(resolveCtx, ac, m)
		if cerr == nil {
			if executed {
				return FenceResolution{Outcome: FenceResolvedExecuted, Record: exact}
			}
			if headSlot >= m.ExpectedSlot {
				return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: err, Refusal: err}
			}
			if authority.IsDeterministicAdmissionRefusal(err) {
				// The request bytes are content-deterministically refused and
				// the verified chain shows no execution/conflict. Abandon the
				// operation by occupying its exact slot with the explicit
				// clear; the producer's own classification is propagated.
				res := AbandonFencePending(resolveCtx, ac, m, "admission_refused")
				res.Refusal = err
				if res.Err == nil {
					res.Err = err
				}
				return res
			}
		}
		// Ambiguous, or a typed refusal without chain movement: retry. A
		// typed refusal with an unmoved chain is content-deterministic, but
		// claiming irrevocable nonexecution without the chain-conflict
		// proof would weaken the invariant, so the marker is retained.
	}
	return FenceResolution{Outcome: FenceResolvedUnresolved, Err: ErrFenceAppendUnresolved, Refusal: lastRefusal}
}

// AbandonFencePending drives a pending operation to a terminal NOT_EXECUTED
// disposition by occupying its exact expected P1 slot with an explicit
// fence_pending_clear record. The clear and the delayed P1 are two CAS
// candidates for the same slot: exactly one can win.
//
//   - the clear wins: P1 can never linearize (append-only, exact slot CAS),
//     so the result is NOT_EXECUTED;
//   - the exact P1 wins: the verified chain proves EXECUTED;
//   - another record wins: the verified chain proves displacement, also
//     NOT_EXECUTED;
//   - the chain cannot be verified or the clear cannot be attempted: the
//     marker is retained and the result is UNRESOLVED (fail closed).
//
// The reason is an operator assertion recorded for audit; the proof is the
// clear's occupation of the slot, not the reason text.
func AbandonFencePending(ctx context.Context, ac FenceAC, m *FencePendingMarker, reason string) FenceResolution {
	resolveCtx := context.WithoutCancel(ctx)
	executed, exact, slot, err := classifyChain(resolveCtx, ac, m)
	if err == nil && executed {
		return FenceResolution{Outcome: FenceResolvedExecuted, Record: exact}
	}
	if err == nil && slot >= m.ExpectedSlot {
		return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: ErrFenceAppendAbandoned}
	}
	if err != nil {
		return FenceResolution{Outcome: FenceResolvedUnresolved, Err: err}
	}
	if reason == "" {
		reason = "admission_refused"
	}
	payload, perr := json.Marshal(authority.FencePendingClearPayload{ControlClass: m.Kind, OpID: m.OpID, Generation: m.Generation, Reason: reason})
	if perr != nil {
		return FenceResolution{Outcome: FenceResolvedUnresolved, Err: perr}
	}
	for attempt := 0; attempt < FenceResolveAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(FenceResolveDelay):
			case <-resolveCtx.Done():
			}
		}
		h, herr := ac.Head(resolveCtx, m.TenantID)
		if herr != nil {
			return FenceResolution{Outcome: FenceResolvedUnresolved, Err: herr}
		}
		if h.SlotHead+1 != m.ExpectedSlot {
			executed, exact, slot, cerr := classifyChain(resolveCtx, ac, m)
			if cerr == nil && executed {
				return FenceResolution{Outcome: FenceResolvedExecuted, Record: exact}
			}
			if cerr == nil && slot >= m.ExpectedSlot {
				return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: ErrFenceAppendAbandoned}
			}
			return FenceResolution{Outcome: FenceResolvedUnresolved, Err: ErrFenceAppendUnresolved}
		}
		clearReq := &authority.AppendRequest{
			Kind: authority.KindFencePendingClear, TenantID: m.TenantID, Payload: payload,
			ExpectedSlot: m.ExpectedSlot, ExpectedAuthorityHead: h.AuthorityHead,
			Admission: &authority.AdmissionBinding{Kind: m.Kind, ID: m.OpID, Generation: m.Generation},
		}
		if _, _, aerr := ac.Append(resolveCtx, clearReq); aerr == nil {
			return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: ErrFenceAppendAbandoned}
		} else {
			executed, exact, slot, cerr := classifyChain(resolveCtx, ac, m)
			if cerr == nil && executed {
				return FenceResolution{Outcome: FenceResolvedExecuted, Record: exact}
			}
			if cerr == nil && slot >= m.ExpectedSlot {
				return FenceResolution{Outcome: FenceResolvedNotExecuted, Err: ErrFenceAppendAbandoned}
			}
			if authority.IsAmbiguousAppendError(aerr) {
				continue
			}
			return FenceResolution{Outcome: FenceResolvedUnresolved, Err: aerr}
		}
	}
	return FenceResolution{Outcome: FenceResolvedUnresolved, Err: ErrFenceAppendUnresolved}
}

// RunFenceAppend executes one control-owner fence append under the full
// pending-fence protocol. The caller must already hold the tenant boundary
// (AcquireTenantBoundary — whose liveness probe is passed in) and must not
// release it before this returns. The protocol:
//
//  1. The marker is committed while the boundary is held — at that moment no
//     ordinary window can be mid-flight (it would hold the row lock, or be
//     queued behind the in-doubt prepared holder on the bypass path), so the
//     marker's visibility is exactly the admission barrier. The insert runs
//     on a bounded second connection so an exhausted pool fails closed
//     instead of deadlocking against the caller's own boundary connection.
//  2. The boundary is probed: if its lock-owning session was lost before the
//     marker committed, the append is NOT issued — an ordinary window may
//     already have passed a marker-free recheck and must not be straddled by
//     a suddenly-landing fence. The marker is retained (fail-closed) and the
//     outcome is unresolved; a re-drive resolves it under a fresh boundary.
//  3. The append is issued, and ANY error — ambiguous or typed — is first
//     classified against the fully verified chain: a concurrent
//     same-identity re-drive or a lost acknowledgment may have landed the
//     exact record, which is returned as SUCCESS (never a refusal, never a
//     denial audit).
//  4. Ambiguous errors without a chain verdict enter the bounded resolution
//     loop while the boundary is still held.
//  5. The marker is cleared ONLY on positive terminal resolution: the exact
//     record observed (EXECUTED), or a verified chain showing a conflicting
//     record at or above the expected slot with the exact record absent
//     (irrevocable nonexecution). A typed refusal with NEITHER proof
//     retains the marker and fails closed — a refusal of one attempt does
//     not establish nonexecution of the operation.
//
// On success the exact record is landed and the marker is cleared. On a
// definitive refusal the marker is cleared and the refusal is returned. On
// an unresolved outcome the marker is RETAINED, the boundary is released
// (the marker alone fences the tenant), and the returned error wraps
// ErrFenceAppendUnresolved — a re-drive resolves the marker by exact identity.
func RunFenceAppend(ctx context.Context, ac FenceAC, db *pgxpool.Pool, kind, opID string, generation uint64, req *authority.AppendRequest, probe func() error) (*authority.Record, error) {
	if req == nil {
		return nil, errors.New("fence append requires the exact request")
	}
	if req.Admission != nil && (req.Admission.Kind != kind || req.Admission.ID != opID || req.Admission.Generation != generation) {
		return nil, fmt.Errorf("%w: caller admission binding conflicts with the owner identity", ErrFenceAppendContentMismatch)
	}
	// The caller supplied the P0 slot; P1 occupies the following slot.
	copyReq := *req
	copyReq.ExpectedSlot++
	copyReq.Admission = &authority.AdmissionBinding{Kind: kind, ID: opID, Generation: generation}
	copyReq.Peer = authority.PeerAuth{}
	req = &copyReq
	// Record the exact request content with the peer proofs excluded (each
	// attempt re-signs; the server-side identity is the content). The field
	// tags mirror AppendRequest's so the reconstruction is exact, and the
	// json column type preserves the bytes verbatim.
	body, err := json.Marshal(struct {
		Kind                  authority.Kind              `json:"kind"`
		TenantID              string                      `json:"tenant_id"`
		Payload               json.RawMessage             `json:"payload,omitempty"`
		Position              uint64                      `json:"position,omitempty"`
		GoverningDigest       authority.Digest            `json:"governing_digest,omitempty"`
		DBBinding             string                      `json:"db_binding,omitempty"`
		ExpectedSlot          uint64                      `json:"expected_slot"`
		ExpectedAuthorityHead uint64                      `json:"expected_authority_head"`
		Admission             *authority.AdmissionBinding `json:"admission,omitempty"`
	}{
		Kind: req.Kind, TenantID: req.TenantID, Payload: req.Payload, Position: req.Position,
		GoverningDigest: req.GoverningDigest, DBBinding: req.DBBinding,
		ExpectedSlot: req.ExpectedSlot, ExpectedAuthorityHead: req.ExpectedAuthorityHead,
		Admission: req.Admission,
	})
	if err != nil {
		return nil, err
	}
	m := &FencePendingMarker{
		TenantID: req.TenantID, Kind: kind, OpID: opID, Generation: generation,
		ExpectedSlot: req.ExpectedSlot, ExpectedAuthorityHead: req.ExpectedAuthorityHead,
		Request: body,
	}
	clear := func() error {
		clearCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FenceMarkerInsertTimeout)
		defer cancel()
		return ClearFencePendingExact(clearCtx, db, m)
	}
	// Pre-admission exclusion (F3): the AC head is authoritative for control
	// slot ownership. Refuse before inserting a marker that could never
	// resolve. req.ExpectedSlot is now P1's slot; P0 is one below.
	p0Slot := req.ExpectedSlot - 1
	head, herr := ac.Head(ctx, req.TenantID)
	if herr != nil {
		return nil, herr
	}
	adopted := false
	if head.ControlSlot.Kind != "" {
		if head.ControlSlot.Kind == kind && head.ControlSlot.ID == opID && head.ControlSlot.Generation == generation {
			if head.ControlSlot.Stage == "pending" {
				// Same-owner pending adoption (V6-4): verify the recorded P0
				// and require field-by-field equality with the caller's
				// request. A mismatch never substitutes the caller's content.
				recorded, cerr := ChainPendingFence(ctx, ac, req.TenantID)
				if cerr != nil {
					return nil, cerr
				}
				if recorded == nil {
					return nil, fmt.Errorf("%w: pending slot without a verified P0", ErrFenceAppendActive)
				}
				if recorded.Kind != kind || recorded.OpID != opID || recorded.Generation != generation ||
					recorded.ExpectedSlot != m.ExpectedSlot || recorded.ExpectedAuthorityHead != m.ExpectedAuthorityHead ||
					!sameRecordedRequest(recorded.Request, m.Request) {
					return nil, fmt.Errorf("%w: recorded pending content differs", ErrFenceAppendContentMismatch)
				}
				m = recorded
				adopted = true
			} else {
				// Later stage: only the exact P1 record with the exact
				// recorded P0 content is idempotent success. A mismatch
				// never substitutes the caller's content, and a retained
				// owner marker is cleared (identity-conditional) before
				// success; a clear failure is not reported as success.
				executed, exact, _, cerr := classifyChain(ctx, ac, m)
				recorded, rerr := recordedPendingRequest(ctx, ac, req.TenantID, kind, opID, generation, m.ExpectedSlot)
				if rerr != nil {
					return nil, rerr
				}
				if recorded == nil {
					return nil, fmt.Errorf("%w: later stage without a verified P0", ErrFenceAppendActive)
				}
				if recorded.ExpectedSlot != m.ExpectedSlot || recorded.ExpectedAuthorityHead != m.ExpectedAuthorityHead ||
					!sameRecordedRequest(recorded.Request, m.Request) {
					return nil, fmt.Errorf("%w: recorded pending content differs", ErrFenceAppendContentMismatch)
				}
				if cerr == nil && executed {
					if clearErr := clear(); clearErr != nil {
						return nil, fmt.Errorf("later-stage exact success but pending marker clear failed (marker retained): %w", ErrFenceAppendUnresolved)
					}
					return exact, nil
				}
				return nil, fmt.Errorf("%w: %w", ErrFenceAppendActive, &authority.APIError{Code: "cas_stale", Detail: fmt.Sprintf("control slot already owns %s %s gen %d stage %s", kind, opID, generation, head.ControlSlot.Stage)})
			}
		} else {
			return nil, fmt.Errorf("%w: %w", ErrControlSlotOwned, &authority.APIError{Code: "cas_stale", Detail: fmt.Sprintf("control slot owned by %s %s gen %d stage %s", head.ControlSlot.Kind, head.ControlSlot.ID, head.ControlSlot.Generation, head.ControlSlot.Stage)})
		}
	}
	if !adopted {
		if head.SlotHead+1 != p0Slot {
			return nil, fmt.Errorf("%w: %w", ErrFenceAppendStale, &authority.APIError{Code: "cas_stale", Detail: fmt.Sprintf("P0 slot %d, AC next slot %d", p0Slot, head.SlotHead+1)})
		}
		insertCtx, cancelInsert := context.WithTimeout(ctx, FenceMarkerInsertTimeout)
		defer cancelInsert()
		if err := InsertFencePending(insertCtx, db, m); err != nil {
			return nil, err
		}
		if err := ensurePending(ctx, ac, m); err != nil {
			if errors.Is(err, ErrFenceAppendDisplaced) {
				if clearErr := clear(); clearErr != nil {
					return nil, fmt.Errorf("pending slot displaced but marker clear failed: %v", clearErr)
				}
			}
			return nil, err
		}
	}
	if probe == nil {
		return nil, fmt.Errorf("tenant boundary probe missing: %w", ErrFenceAppendUnresolved)
	}
	if probe != nil {
		if perr := probe(); perr != nil {
			return nil, fmt.Errorf("tenant boundary lost before the fence append was issued (marker retained): %w", ErrFenceAppendUnresolved)
		}
	}
	rec, _, aerr := ac.Append(ctx, req)
	if aerr != nil {
		// Classify against the fully verified chain BEFORE concluding: the
		// exact record may have landed even when the refusal looks
		// definitive (a concurrent same-identity re-drive, or a lost
		// acknowledgment) — that is execution, reported as success — or the
		// chain may already prove irrevocable nonexecution (a conflicting
		// record at or above the expected slot while the exact record is
		// absent; the AC is append-only and never rewound, so a CAS on the
		// expected slot can never succeed afterwards).
		classifyCtx := context.WithoutCancel(ctx)
		executed, exact, headSlot, cerr := classifyChain(classifyCtx, ac, m)
		if cerr == nil && executed {
			if clearErr := clear(); clearErr != nil {
				return nil, fmt.Errorf("fence append landed but pending marker clear failed (marker retained; re-drive resolves it): %w", ErrFenceAppendUnresolved)
			}
			return exact, nil
		}
		if cerr == nil && headSlot >= m.ExpectedSlot {
			// Chain-proven irrevocable nonexecution, whether the transport
			// outcome was typed or ambiguous: clear the marker (the tenant
			// reopens) and surface the refusal.
			if clearErr := clear(); clearErr != nil {
				return nil, fmt.Errorf("fence append refused but pending marker clear failed: %v (refusal: %v)", clearErr, aerr)
			}
			return nil, aerr
		}
		if authority.IsAmbiguousAppendError(aerr) {
			// Ambiguous, with no execution and no conflict yet: drive the
			// bounded resolution loop (which classifies against the chain
			// on every attempt) while the boundary is still held.
			res := ResolveFencePending(ctx, ac, m, probe)
			switch res.Outcome {
			case FenceResolvedExecuted:
				aerr = nil
				rec = res.Record
			case FenceResolvedNotExecuted:
				if clearErr := clear(); clearErr != nil {
					return nil, fmt.Errorf("fence append refused but pending marker clear failed: %v (refusal: %v)", clearErr, res.Err)
				}
				if res.Err == nil {
					res.Err = ErrFenceAppendAbandoned
				}
				return nil, res.Err
			default:
				return nil, fmt.Errorf("%s fence append could not be resolved to a terminal disposition: %w", kind, ErrFenceAppendUnresolved)
			}
		} else if cerr != nil {
			// A typed refusal with an unverifiable chain: the refusal is
			// terminal for these bytes, but a landed same-identity record
			// cannot be excluded — retain the marker and fail closed.
			// The refusal stays wrapped in the error chain (%w) so callers
			// can still extract the exact authenticated APIError.
			return nil, fmt.Errorf("%s fence append refused (%w) but the chain could not be verified to exclude execution (marker retained): %w", kind, aerr, ErrFenceAppendUnresolved)
		} else if authority.IsDeterministicAdmissionRefusal(aerr) {
			// Content-deterministic refusal with a verified chain showing
			// neither execution nor conflict: occupy P1's exact slot with
			// the explicit clear and propagate the producer's disposition.
			res := AbandonFencePending(classifyCtx, ac, m, "admission_refused")
			res.Refusal = aerr
			switch res.Outcome {
			case FenceResolvedExecuted:
				if clearErr := clear(); clearErr != nil {
					return nil, fmt.Errorf("fence append landed but pending marker clear failed (marker retained; re-drive resolves it): %w", ErrFenceAppendUnresolved)
				}
				return res.Record, nil
			case FenceResolvedNotExecuted:
				if clearErr := clear(); clearErr != nil {
					return nil, fmt.Errorf("fence append refused and abandoned but pending marker clear failed: %v (refusal: %v)", clearErr, aerr)
				}
				return nil, fmt.Errorf("%s fence append refused and abandoned: %w", kind, aerr)
			default:
				return nil, fmt.Errorf("%s fence append refused but abandonment could not be resolved (marker retained): %w: %w", kind, aerr, ErrFenceAppendUnresolved)
			}
		} else {
			// A typed refusal with a verified chain that shows neither
			// execution nor an irrevocable conflict: this ATTEMPT's refusal
			// does not establish nonexecution of the OPERATION — a
			// concurrent same-identity re-drive may still be in flight, and
			// an attempt-specific refusal (for example a nonce displaced by
			// an unrelated request) proves nothing about later attempts.
			// Retain the marker and fail closed; a re-drive resolves it.
			// The exact authenticated refusal remains extractable from the
			// error chain (%w) while the outcome stays unresolved-class.
			return nil, fmt.Errorf("%s fence append refused without a terminal disposition (marker retained; re-drive resolves it): %w: %w", kind, aerr, ErrFenceAppendUnresolved)
		}
	}
	if cerr := clear(); cerr != nil {
		// The append landed but the marker could not be cleared: the marker
		// over-fences (fail-closed) and the re-drive observes the landed
		// record and clears it. The caller must not report a refusal — the
		// record IS on the chain — so this is surfaced as unresolved.
		return nil, fmt.Errorf("fence append landed but pending marker clear failed (marker retained; re-drive resolves it): %w", ErrFenceAppendUnresolved)
	}
	return rec, nil
}
