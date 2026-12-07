// SPDX-License-Identifier: Apache-2.0
// Package recovery implements the guarded operator-side PP10 recovery protocol.
package recovery

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service is the operator-only recovery surface. NewService rejects a serving
// lineage client; PostgreSQL privileges must independently enforce D-8.
type Service struct {
	AC *authority.Client
	PG *pgxpool.Pool
}

func NewService(ac *authority.Client, pg *pgxpool.Pool) (*Service, error) {
	if ac == nil {
		return nil, errors.New("recovery requires operator-class authority client")
	}
	// Client deliberately keeps peer credentials private; this narrow reflective
	// assertion checks credential presence without extracting the key material.
	v := reflect.ValueOf(ac).Elem()
	operator := v.FieldByName("operator")
	lineage := v.FieldByName("lineage")
	if !operator.IsValid() || operator.IsNil() || !lineage.IsValid() || !lineage.IsNil() {
		return nil, errors.New("recovery requires operator-class authority client")
	}
	if pg == nil {
		return nil, errors.New("recovery requires PostgreSQL pool")
	}
	return &Service{AC: ac, PG: pg}, nil
}

func randomID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b[:])
	return x[:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:], nil
}
func digest(b []byte) authority.Digest { return authority.Digest(sha256.Sum256(b)) }
func raw(v any) json.RawMessage        { b, _ := json.Marshal(v); return b }
func (s *Service) append(ctx context.Context, tenant string, kind authority.Kind, pos uint64, gov authority.Digest, payload any, bind *authority.AdmissionBinding) (*authority.Record, authority.HeadInfo, error) {
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return nil, h, err
	}
	r, head, err := s.AC.Append(ctx, &authority.AppendRequest{Kind: kind, TenantID: tenant, Position: pos, GoverningDigest: gov, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead, Admission: bind, Payload: raw(payload)})
	return r, head, err
}
func binding(id string, generation uint64) *authority.AdmissionBinding {
	return &authority.AdmissionBinding{Kind: "recovery", ID: id, Generation: generation}
}
func (s *Service) audit(ctx context.Context, tenant, action, outcome string, d []byte) error {
	dg := digest(d)
	_, e := s.PG.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome,detail_digest) VALUES($1,$2,$3,$4)`, tenant, action, outcome, dg[:])
	return e
}

// Admission allocates the next generation from the durable AC completion
// frontier. The AC control-slot CAS remains the ultimate uniqueness authority.
// The admission is the lineage FENCE transition, so it serializes on the
// tenant row boundary (records.AcquireTenantBoundary): the same boundary
// every authority-sensitive ordinary window — the resolver, fresh
// governing transitions and protected releases — takes (row lock plus
// the tenant's recheck advisory lock) across its in-transaction
// authority recheck and commit, and every guarded recovery write
// already takes. While the row lock is held by a live transaction the
// admission waits behind it and fails closed if it cannot acquire the
// boundary; a live transaction queued behind an in-doubt prepared
// holder is classified the same way. The one exception is the in-doubt
// prepared state itself, which the D-15 contract requires fencing
// over: there the bypass holds the tenant's recheck advisory lock
// across the authority append, so any ordinary window that reaches the
// advisory after the bypass waits for the append to land and its
// recheck then refuses, and an ordinary window that already holds the
// advisory makes the bypass itself wait for that window's commit — one
// of the two orders always holds, by construction and independent of
// transport latency. A prepared holder that resolves during the append
// leaves at worst the crash-equivalent pending row the guarded
// recovery disposition owns.
func (s *Service) Admission(ctx context.Context, tenant string) (string, uint64, error) {
	// F03 re-drive adoption: a previous attempt may have crashed or timed
	// out with its append's fate unresolved, leaving a durable pending-fence
	// marker. Resolve it first, by exact identity: an EXECUTED marker is the
	// landed admission and returns as this call's success; irrevocably
	// NOT-EXECUTED clears it and a fresh admission proceeds; anything else
	// (a foreign control class, or an unresolvable outcome) refuses without
	// touching the marker.
	if id, gen, err := s.adoptPendingFence(ctx, tenant); id != "" || err != nil {
		return id, gen, err
	}
	release, probe, err := records.AcquireTenantBoundary(ctx, s.PG, tenant)
	if err != nil {
		return "", 0, err
	}
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		release()
		return "", 0, err
	}
	id, err := randomID()
	if err != nil {
		release()
		return "", 0, err
	}
	gen := h.CompletionCount + 1
	// The exact append request, including the CAS view: the pending-fence
	// marker records it verbatim, so the resolution retry and any re-drive
	// re-issue the exact same content (identity is the content, not the
	// per-attempt nonce).
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant,
		Payload:      raw(authority.RecoveryAdmissionPayload{RecoveryID: id, Generation: gen, PriorLineage: h.ActiveLineage}),
		ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	// RunFenceAppend commits the durable marker while this boundary is
	// held, probes the boundary's liveness, issues the append, resolves any
	// ambiguous outcome to a terminal disposition while the boundary is
	// still held, and clears the marker only on positive resolution
	// (retaining it — and the tenant closed — when the outcome cannot be
	// resolved).
	_, aerr := records.RunFenceAppend(ctx, s.AC, s.PG, "recovery", id, gen, req, probe)
	release()
	if aerr != nil {
		// The audits deliberately do not inherit the caller's cancellation:
		// a cancelled controller must still record the durable outcome of
		// the admission it issued.
		auditCtx := context.WithoutCancel(ctx)
		if errors.Is(aerr, records.ErrFenceAppendUnresolved) {
			// The outcome is UNKNOWN, not refused: record the unknown
			// refusal family, never a definitive deny, and hold the tenant
			// closed behind the retained marker.
			_ = s.audit(auditCtx, tenant, "refusal", "unknown", []byte("admission"))
			return "", 0, aerr
		}
		_ = s.audit(auditCtx, tenant, "refusal", "deny", []byte("admission"))
		return "", 0, aerr
	}
	if err := s.audit(context.WithoutCancel(ctx), tenant, "admission", "allow", []byte(id)); err != nil {
		return "", 0, err
	}
	return id, gen, nil
}

// adoptPendingFence resolves a pre-existing durable pending-fence marker for
// this tenant before a fresh admission is attempted (F03 re-drive). An empty
// id with a nil error means "no marker or irrevocably not executed — proceed
// with a fresh admission".
// adoptPendingFence resolves a pre-existing durable pending-fence marker for
// this tenant (F03 re-drive). A nil error means "no marker, or the marker's
// fence irrevocably did not execute — proceed with a fresh fence"; an
// executed marker returns the landed admission's identity. The resolution
// runs under a FRESH tenant boundary: the marker may exist precisely because
// the original's boundary session died before the marker committed, and an
// ordinary window may already be mid-flight past a marker-free recheck —
// holding the boundary here linearizes the adoption's append behind that
// window's commit (or its refusal) instead of landing inside it.
func (s *Service) adoptPendingFence(ctx context.Context, tenant string) (string, uint64, error) {
	m, err := records.PendingFence(ctx, s.PG, tenant)
	if err != nil {
		return "", 0, fmt.Errorf("recovery: pending fence state unreadable: %w", err)
	}
	if m == nil {
		pending, err := records.HasPendingTail(ctx, s.AC, tenant)
		if err != nil {
			return "", 0, fmt.Errorf("recovery: chain pending hint unreadable: %w", err)
		}
		if !pending {
			return "", 0, nil
		}
	}
	if m != nil && m.Kind != "recovery" {
		return "", 0, fmt.Errorf("recovery: %w: unresolved %s fence append %s", records.ErrFenceAppendForeign, m.Kind, m.OpID)
	}
	release, probe, berr := records.AcquireTenantBoundary(ctx, s.PG, tenant)
	if berr != nil {
		return "", 0, fmt.Errorf("recovery: adoption boundary unavailable (an ordinary window or fence may hold it; resolve later): %w", berr)
	}
	defer release()
	// Re-read under the boundary: the marker may have resolved meanwhile.
	m2, err := records.PendingFence(ctx, s.PG, tenant)
	if err != nil {
		return "", 0, fmt.Errorf("recovery: pending fence state unreadable: %w", err)
	}
	if m2 == nil {
		m2, err = records.ChainPendingFence(ctx, s.AC, tenant)
		if err != nil {
			return "", 0, fmt.Errorf("recovery: chain pending state unreadable: %w", err)
		}
		if m2 == nil {
			return "", 0, nil
		}
	}
	if m2.Kind != "recovery" {
		return "", 0, fmt.Errorf("recovery: %w: unresolved %s fence append %s", records.ErrFenceAppendForeign, m2.Kind, m2.OpID)
	}
	m = m2
	res := records.ResolveFencePending(ctx, s.AC, m, probe)
	switch res.Outcome {
	case records.FenceResolvedExecuted:
		if err := records.ClearFencePending(context.WithoutCancel(ctx), s.PG, tenant, m.OpID); err != nil {
			return "", 0, fmt.Errorf("recovery: landed admission %s could not clear its pending marker: %w", m.OpID, err)
		}
		var p authority.RecoveryAdmissionPayload
		if err := json.Unmarshal(res.Record.Payload, &p); err != nil {
			return "", 0, fmt.Errorf("recovery: landed admission record malformed: %w", err)
		}
		if err := s.audit(context.WithoutCancel(ctx), tenant, "admission", "allow", []byte(p.RecoveryID)); err != nil {
			return "", 0, err
		}
		return p.RecoveryID, p.Generation, nil
	case records.FenceResolvedNotExecuted:
		if err := records.ClearFencePending(context.WithoutCancel(ctx), s.PG, tenant, m.OpID); err != nil {
			return "", 0, fmt.Errorf("recovery: unexecuted admission %s could not clear its pending marker: %w", m.OpID, err)
		}
		detail := []byte("admission " + m.OpID + " not executed")
		if res.Refusal != nil {
			detail = []byte("admission " + m.OpID + " refused: " + res.Refusal.Error())
		}
		_ = s.audit(context.WithoutCancel(ctx), tenant, "refusal", "deny", detail)
		return "", 0, nil
	}
	return "", 0, fmt.Errorf("recovery: admission %s append outcome unresolved; tenant held closed: %w", m.OpID, records.ErrFenceAppendUnresolved)
}

func (s *Service) recoveryAdmission(ctx context.Context, tenant, recoveryID string, generation uint64) (authority.RecoveryAdmissionPayload, error) {
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return authority.RecoveryAdmissionPayload{}, err
	}
	if !h.RecoveryActive || h.ControlSlot.Kind != "recovery" || h.ControlSlot.ID != recoveryID || h.ControlSlot.Generation != generation {
		return authority.RecoveryAdmissionPayload{}, errors.New("recovery admission is not the active owner")
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return authority.RecoveryAdmissionPayload{}, err
	}
	if err = s.AC.VerifyChain(chain, h); err != nil {
		return authority.RecoveryAdmissionPayload{}, err
	}
	var found *authority.RecoveryAdmissionPayload
	for _, rec := range chain {
		if rec.Kind != authority.KindRecoveryAdmission {
			continue
		}
		var payload authority.RecoveryAdmissionPayload
		if json.Unmarshal(rec.Payload, &payload) == nil && payload.RecoveryID == recoveryID && payload.Generation == generation {
			if found != nil {
				return authority.RecoveryAdmissionPayload{}, errors.New("recovery admission identity is ambiguous")
			}
			x := payload
			found = &x
		}
	}
	if found == nil {
		return authority.RecoveryAdmissionPayload{}, errors.New("authenticated recovery admission not found")
	}
	return *found, nil
}

// DrainOptions carries the operator's signed declaration. This library has no
// operator-identity verification key for this declaration; callers must only
// set TerminationVerified after verifying the custody-signed external proof.
type DrainOptions struct {
	OldLineageDigest         authority.Digest `json:"old_lineage_digest"`
	EngineTerminated         bool             `json:"engine_terminated"`
	TerminationVerified      bool             `json:"termination_verified"`
	AdmissionBarrierVerified bool             `json:"admission_barrier_verified"`
	Evidence                 json.RawMessage  `json:"evidence,omitempty"`
}
type drainEvidence struct {
	Lineage           authority.Digest `json:"lineage"`
	DatabaseID        string           `json:"database_system_identifier"`
	Generation        uint64           `json:"generation"`
	Prepared          int              `json:"prepared_transactions"`
	IdleInTransaction int              `json:"idle_in_transaction"`
	Declaration       DrainOptions     `json:"declaration"`
}

// transactionCensus uses the same cross-role, database-scoped lock census at
// both proof and fence time. The census counts sessions holding an OPEN
// TRANSACTION through pg_locks rather than pg_stat_activity.state: state
// (like other per-backend statistics) is masked to NULL for sessions owned
// by other roles, so a state-based census executed by the recovery writer
// login is structurally blind to the serving pools' backends in the
// production posture; pg_locks is visible to every role. An ExclusiveLock
// virtualxid is held for the whole lifetime of a transaction (read-only
// sessions included), so this counts every idle-in-transaction backend plus
// any backend actively inside a transaction — both are outstanding
// transaction state and both must refuse the drain. The census is scoped to
// THIS database (the drain's evidence binds the drained image, not the rest
// of the cluster) and to login-user sessions: usename is NULL precisely for
// internal machinery — autovacuum and other maintenance workers never own
// drained workload state. Every login-user session whose pg_stat_activity
// row is present with unmasked datname and usename (the supported posture;
// those identity columns are not masked across roles) is counted
// fail-closed; an absent activity row would fall outside this predicate —
// a reachability property of the join itself, unchanged by the strictness
// correction. Production excludes no client-selectable application_name;
// the test-only prefix adds a parameterized name predicate only when set.
func transactionCensus(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (prepared, idle int, err error) {
	if err = q.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&prepared); err != nil {
		return
	}
	query := `SELECT count(*) FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.locktype='virtualxid' AND l.mode='ExclusiveLock' AND l.pid<>pg_backend_pid() AND a.datname=current_database() AND a.usename IS NOT NULL`
	var args []any
	if DrainIdleExcludePrefix != "" {
		query += ` AND coalesce(a.application_name,'') NOT LIKE $1`
		args = append(args, DrainIdleExcludePrefix+"%")
	}
	err = q.QueryRow(ctx, query, args...).Scan(&idle)
	return
}

// Drain refuses absent a verified termination/isolation declaration and fresh
// empty PostgreSQL evidence. It makes no timeout or reachability-based claim.
func (s *Service) Drain(ctx context.Context, tenant, recoveryID string, opts DrainOptions) (json.RawMessage, error) {
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return nil, err
	}
	slot := h.ControlSlot
	deny := func(e error) (json.RawMessage, error) {
		_ = s.audit(ctx, tenant, "drain", "deny", []byte("proof unavailable"))
		return nil, e
	}
	if slot.Kind != "recovery" || slot.ID != recoveryID || !h.RecoveryActive || slot.Generation == 0 {
		return deny(errors.New("recovery admission is not the active owner"))
	}
	admission, err := s.recoveryAdmission(ctx, tenant, recoveryID, slot.Generation)
	if err != nil {
		return deny(err)
	}
	positiveDrain := (opts.EngineTerminated && opts.TerminationVerified) || opts.AdmissionBarrierVerified
	if opts.OldLineageDigest != admission.PriorLineage || opts.OldLineageDigest == authority.ZeroDigest || !positiveDrain || len(opts.Evidence) == 0 || !json.Valid(opts.Evidence) {
		return deny(errors.New("positive drain proof unavailable; recovery remains closed"))
	}
	// Count every login transaction, including other roles, via visible locks.
	// Production excludes no client-selectable name; the test seam alone adds
	// a parameterized application-name predicate. Prepared transactions count too.
	prepared, idle, err := transactionCensus(ctx, s.PG)
	if err != nil {
		return deny(err)
	}
	var sysid string
	if err = s.PG.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&sysid); err != nil {
		return deny(err)
	}
	if prepared != 0 || idle != 0 {
		return deny(errors.New("database reports outstanding transaction state; recovery remains closed"))
	}
	e := drainEvidence{Lineage: opts.OldLineageDigest, DatabaseID: sysid, Generation: slot.Generation, Prepared: prepared, IdleInTransaction: idle, Declaration: opts}
	b, _ := json.Marshal(e)
	d := digest(b)
	if _, err = s.PG.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome,detail_digest,recovery_id,generation,evidence_payload) VALUES($1,'drain','allow',$2,$3,$4,$5)`, tenant, d[:], recoveryID, slot.Generation, b); err != nil {
		return nil, err
	}
	return b, nil
}

type Capture struct {
	RecoveryID        string
	FenceID           string
	Generation        uint64
	ImagePosition     uint64
	ImageDigest       authority.Digest
	BaselineDigest    authority.Digest
	Gap               []authority.Record
	UnresolvedIntents []string
	Chain             []authority.Record
}

func (s *Service) CaptureAndFence(ctx context.Context, tenant, recoveryID string, generation uint64) (*Capture, error) {
	bind := binding(recoveryID, generation)
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return nil, err
	}
	var position, acked uint64
	var ackBytes []byte
	if err = tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1 FOR UPDATE`, tenant).Scan(&position, &acked, &ackBytes); err != nil {
		return nil, err
	}
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return nil, err
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return nil, err
	}
	if err = s.AC.VerifyChain(chain, h); err != nil {
		return nil, err
	}
	if !h.RecoveryActive || h.ControlSlot.Kind != "recovery" || h.ControlSlot.ID != recoveryID || h.ControlSlot.Generation != generation {
		return nil, errors.New("recovery fence refused: admission ownership changed")
	}
	admission, err := s.recoveryAdmission(ctx, tenant, recoveryID, generation)
	if err != nil {
		return nil, err
	}
	var proofBytes, proofDigest []byte
	if err = tx.QueryRow(ctx, `SELECT evidence_payload,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2 AND generation=$3 ORDER BY id DESC LIMIT 1`, tenant, recoveryID, generation).Scan(&proofBytes, &proofDigest); err != nil {
		return nil, errors.New("recovery fence refused: successful drain proof is absent for this admission")
	}
	proofHash := digest(proofBytes)
	if !equalBytes(proofDigest, proofHash[:]) {
		return nil, errors.New("recovery fence refused: persisted drain proof digest mismatch")
	}
	var proof drainEvidence
	if json.Unmarshal(proofBytes, &proof) != nil {
		return nil, errors.New("recovery fence refused: persisted drain proof is malformed")
	}
	positiveDrain := (proof.Declaration.EngineTerminated && proof.Declaration.TerminationVerified) || proof.Declaration.AdmissionBarrierVerified
	if proof.Generation != generation || proof.Lineage != admission.PriorLineage || proof.Prepared != 0 || proof.IdleInTransaction != 0 ||
		proof.Declaration.OldLineageDigest != admission.PriorLineage || !positiveDrain || len(proof.Declaration.Evidence) == 0 || !json.Valid(proof.Declaration.Evidence) {
		return nil, errors.New("recovery fence refused: persisted drain proof does not bind the admitted lineage")
	}
	var liveSysID string
	if err = tx.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&liveSysID); err != nil || liveSysID != proof.DatabaseID {
		return nil, errors.New("recovery fence refused: database identity differs from verified drain")
	}
	// Use the same cross-role census as Drain. Production excludes no
	// client-selectable name; the test seam adds a parameterized predicate.
	livePrepared, liveIdle, err := transactionCensus(ctx, tx)
	if err != nil {
		return nil, err
	}
	if livePrepared != 0 || liveIdle != 0 {
		return nil, errors.New("recovery fence refused: database transaction census changed after drain")
	}
	var ackRec *authority.Record
	gap := make([]authority.Record, 0)
	for i := range chain {
		r := chain[i]
		if r.Position == acked {
			rr := r
			ackRec = &rr
		}
		if r.Position > acked && r.Position <= h.AuthorityHead {
			gap = append(gap, r)
		}
	}
	if ackRec == nil || !equalBytes(ackBytes, ackRec.Digest[:]) {
		return nil, errors.New("R2 refused: PostgreSQL acknowledged digest does not match verified AC record")
	}
	baseline, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil {
		return nil, err
	}
	if ackRec.GoverningDigest != baseline {
		return nil, errors.New("R3 refused: live governing rows differ from acknowledged AC record")
	}
	var fid string
	fid, err = randomID()
	if err != nil {
		return nil, err
	}
	cap := &Capture{RecoveryID: recoveryID, FenceID: fid, Generation: generation, ImagePosition: acked, ImageDigest: ackRec.Digest, BaselineDigest: baseline, Gap: gap, Chain: chain, UnresolvedIntents: h.UnresolvedIntents}
	payload := authority.RecoveryFencePayload{RecoveryID: recoveryID, FenceID: fid, Generation: generation, ImagePosition: acked, ImageDigest: ackRec.Digest, BaselineDigest: baseline, GapFrom: acked + 1, GapTo: h.AuthorityHead, UnresolvedIntents: h.UnresolvedIntents}
	_, _, err = s.append(ctx, tenant, authority.KindRecoveryFence, 0, authority.Digest{}, payload, bind)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(payload)
	if err = s.audit(ctx, tenant, "fence", "allow", b); err != nil {
		return nil, err
	}
	return cap, nil
}
func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type StepPlan struct {
	ID                        string
	Index                     uint64
	Predecessor               string
	Operation                 string
	BeforeDigest, AfterDigest authority.Digest
	Affected                  json.RawMessage
	Rationale                 string
	IntentID, Disposition     string
	Apply                     func(context.Context, pgx.Tx) error
}

const (
	StepBoundaryPrepareAck     = "prepare_ack"
	StepBoundaryPGPrecommit    = "pg_precommit"
	StepBoundaryPGCommitAck    = "pg_commit_ack"
	StepBoundaryProgressAppend = "progress_append"
	StepBoundaryProgressAck    = "progress_ack"
)

// StepFault is a test-only crash seam at durable Step boundaries. In
// production it remains nil; a true result simulates loss of the caller ACK.
var StepFault func(boundary string) bool

func stepFault(boundary string) bool { return StepFault != nil && StepFault(boundary) }

type NoOpSource struct {
	SourcePosition uint64           `json:"source_position"`
	SourceDigest   authority.Digest `json:"source_digest"`
	GrantTable     string           `json:"grant_table"`
	GrantID        string           `json:"grant_id"`
}

func projectedGrantTable(table string) bool {
	return table == "synthetic_membership_grants" || table == "synthetic_read_grants"
}

func verifyProjectedNoOp(ctx context.Context, tx pgx.Tx, chain []authority.Record, recoveryID, fenceID string, step StepPlan) error {
	if step.Operation != "no_op" {
		return nil
	}
	if step.BeforeDigest != step.AfterDigest || step.Apply != nil || len(step.Affected) == 0 || !json.Valid(step.Affected) {
		return errors.New("recovery: projected no-op requires an explicit immutable absence proof")
	}
	var proof NoOpSource
	if json.Unmarshal(step.Affected, &proof) != nil || proof.SourcePosition == 0 || proof.SourceDigest == authority.ZeroDigest || !projectedGrantTable(proof.GrantTable) || proof.GrantID == "" {
		return errors.New("recovery: projected no-op source identity is malformed")
	}
	var fence *authority.RecoveryFencePayload
	var source *authority.Record
	for i := range chain {
		r := chain[i]
		if r.Kind == authority.KindRecoveryFence {
			var p authority.RecoveryFencePayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == recoveryID && p.FenceID == fenceID {
				x := p
				fence = &x
			}
		}
		if r.Position == proof.SourcePosition && r.Digest == proof.SourceDigest {
			x := r
			source = &x
		}
	}
	if fence == nil || proof.SourcePosition < fence.GapFrom || proof.SourcePosition > fence.GapTo || source == nil {
		return errors.New("recovery: projected no-op source is outside the authenticated gap")
	}
	var transition authority.TransitionPayload
	if json.Unmarshal(source.Payload, &transition) != nil || transition.GrantTable != proof.GrantTable || transition.GrantID != proof.GrantID {
		return errors.New("recovery: projected no-op does not identify its source transition")
	}
	switch {
	case source.Kind == authority.KindApprove && transition.Kind == "approve" && step.Rationale == "omitted_approval" && step.Predecessor == "":
	case source.Kind == authority.KindRevoke && transition.Kind == "revoke" && step.Rationale == "revoke_omitted_approval" && step.Predecessor != "":
		var predecessorPrepare *authority.ReplayPreparePayload
		var predecessorProgress *authority.ReplayProgressPayload
		for _, r := range chain {
			if r.Kind == authority.KindReplayPrepare {
				var p authority.ReplayPreparePayload
				if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == recoveryID && p.StepID == step.Predecessor {
					x := p
					predecessorPrepare = &x
				}
			}
			if r.Kind == authority.KindReplayProgress {
				var p authority.ReplayProgressPayload
				if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == recoveryID && p.StepID == step.Predecessor {
					x := p
					predecessorProgress = &x
				}
			}
		}
		if predecessorPrepare == nil || predecessorProgress == nil || predecessorPrepare.Operation != "no_op" || predecessorPrepare.Rationale != "omitted_approval" || predecessorPrepare.AfterDigest != step.BeforeDigest || predecessorProgress.AfterDigest != step.BeforeDigest {
			return errors.New("recovery: revoke no-op lacks completed omitted-approval predecessor")
		}
		var prior NoOpSource
		if json.Unmarshal(predecessorPrepare.Affected, &prior) != nil || prior.GrantTable != proof.GrantTable || prior.GrantID != proof.GrantID {
			return errors.New("recovery: revoke no-op target differs from omitted approval")
		}
	default:
		return errors.New("recovery: no-op is not an approved absent-approval projection")
	}
	var exists bool
	query := "SELECT EXISTS(SELECT 1 FROM " + proof.GrantTable + " WHERE id=$1)"
	if err := tx.QueryRow(ctx, query, proof.GrantID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return errors.New("recovery: projected no-op target is present in the authenticated image")
	}
	return nil
}

func verifyHistoricalBridgeStep(ctx context.Context, tx pgx.Tx, tenant string, chain []authority.Record, recoveryID, fenceID string, step StepPlan) error {
	if step.Operation != "historical_bridge" {
		return nil
	}
	if step.ID == "" || step.BeforeDigest == authority.ZeroDigest || step.BeforeDigest != step.AfterDigest || step.Apply != nil || step.IntentID != "" || step.Rationale != "authenticated_historical_completion_bridge" {
		return errors.New("recovery: historical bridge step shape is invalid")
	}
	var source historicalBridgeSource
	if json.Unmarshal(step.Affected, &source) != nil || source.AttestationPosition == 0 || source.AttestationPosition != source.Bridge.AttestationPosition || source.AttestationDigest != source.Bridge.AttestationDigest {
		return errors.New("recovery: historical bridge source identity is malformed")
	}
	var fence *authority.RecoveryFencePayload
	var sourceRec *authority.Record
	for i := range chain {
		r := chain[i]
		if r.Kind == authority.KindRecoveryFence {
			var p authority.RecoveryFencePayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == recoveryID && p.FenceID == fenceID {
				x := p
				fence = &x
			}
		}
		if r.Position == source.AttestationPosition && r.Digest == source.AttestationDigest && r.Kind == authority.KindRecoveryAttestation {
			x := r
			sourceRec = &x
		}
	}
	if fence == nil || sourceRec == nil || sourceRec.Position < fence.GapFrom || sourceRec.Position > fence.GapTo {
		return errors.New("recovery: historical bridge source is outside the captured gap")
	}
	localReceipts, err := localReceiptPositions(ctx, tx, tenant)
	if err != nil {
		return err
	}
	bridgeJSON, err := buildHistoricalCompletionBridge(chain, step.BeforeDigest, localReceipts)
	if err != nil {
		return err
	}
	var bridge authority.HistoricalCompletionBridge
	if json.Unmarshal(bridgeJSON, &bridge) != nil {
		return errors.New("recovery: historical bridge evidence is malformed")
	}
	for _, item := range bridge.Completions {
		if item == source.Bridge {
			return nil
		}
	}
	return errors.New("recovery: historical bridge does not match authenticated completion and replay history")
}

func (s *Service) Step(ctx context.Context, tenant, recoveryID, fenceID string, step StepPlan) error {
	if step.ID == "" || step.Operation == "" {
		return errors.New("step identity and operation required")
	}
	bind := binding(recoveryID, 0)
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	bind.Generation = h.ControlSlot.Generation
	prepPayload := authority.ReplayPreparePayload{RecoveryID: recoveryID, Generation: bind.Generation, FenceID: fenceID, StepID: step.ID, StepIndex: step.Index, Predecessor: step.Predecessor, Operation: step.Operation, BeforeDigest: step.BeforeDigest, AfterDigest: step.AfterDigest, Affected: step.Affected, Rationale: step.Rationale, SourceIntentID: step.IntentID}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	var prep *authority.Record
	var prepPayloadFound *authority.ReplayPreparePayload
	var progress *authority.ReplayProgressPayload
	for i := range chain {
		r := chain[i]
		if r.Kind == authority.KindReplayPrepare {
			var p authority.ReplayPreparePayload
			_ = json.Unmarshal(r.Payload, &p)
			if p.RecoveryID == recoveryID && p.StepID == step.ID {
				x := r
				prep = &x
				y := p
				prepPayloadFound = &y
			}
		}
		if r.Kind == authority.KindReplayProgress {
			var p authority.ReplayProgressPayload
			_ = json.Unmarshal(r.Payload, &p)
			if p.RecoveryID == recoveryID && p.StepID == step.ID {
				x := p
				progress = &x
			}
		}
	}
	if progress != nil {
		// Progress is an AC fact, not proof that this PostgreSQL image still
		// contains the corresponding receipt. A restored image can be behind
		// the AC cursor, so reconcile the committed receipt and live state below.
		if prepPayloadFound == nil {
			return errors.New("recovery: replay progress without a matching prepare")
		}
		if prepPayloadFound.Generation != bind.Generation || prepPayloadFound.FenceID != fenceID || progress.Generation != bind.Generation || progress.FenceID != fenceID ||
			progress.PrepareDigest != prep.Digest || progress.AfterDigest != step.AfterDigest || progress.IntentID != step.IntentID || progress.Disposition != step.Disposition ||
			prepPayloadFound.StepIndex != step.Index || prepPayloadFound.Predecessor != step.Predecessor || prepPayloadFound.SourceIntentID != step.IntentID ||
			prepPayloadFound.Operation != step.Operation || prepPayloadFound.BeforeDigest != step.BeforeDigest || prepPayloadFound.AfterDigest != step.AfterDigest ||
			prepPayloadFound.Rationale != step.Rationale || !equalJSON(prepPayloadFound.Affected, step.Affected) {
			return errors.New("recovery: replayed step id does not bind the requested step")
		}
	}
	// The tenant fence serializes replay mutation: writer exclusion is held
	// BEFORE the prepare is appended (§9.4 — same ordering as the capture),
	// and the receipt commits atomically with the operation.
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return err
	}
	if err = verifyProjectedNoOp(ctx, tx, chain, recoveryID, fenceID, step); err != nil {
		return err
	}
	if err = verifyHistoricalBridgeStep(ctx, tx, tenant, chain, recoveryID, fenceID, step); err != nil {
		return err
	}
	if step.Operation == "historical_bridge" {
		var lockedFence authority.RecoveryFencePayload
		found := false
		for _, r := range chain {
			if r.Kind == authority.KindRecoveryFence {
				var p authority.RecoveryFencePayload
				if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == recoveryID && p.FenceID == fenceID {
					lockedFence = p
					found = true
				}
			}
		}
		if !found || step.BeforeDigest == authority.ZeroDigest || lockedFence.FenceID != fenceID {
			return errors.New("recovery: historical bridge lacks active fence proof")
		}
	}
	if prep == nil {
		p, _, e := s.append(ctx, tenant, authority.KindReplayPrepare, 0, authority.Digest{}, prepPayload, bind)
		if e != nil {
			return e
		}
		prep = p
		if stepFault(StepBoundaryPrepareAck) {
			return errors.New("recovery: replay prepare ACK fault injected")
		}
	} else {
		var old authority.ReplayPreparePayload
		if json.Unmarshal(prep.Payload, &old) != nil || !equalJSON(old, prepPayload) {
			return errors.New("existing prepare differs from requested step")
		}
	}
	prepDigest := prep.Digest
	var receiptPrepare, receiptAfter []byte
	err = tx.QueryRow(ctx, `SELECT prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, recoveryID, step.ID).Scan(&receiptPrepare, &receiptAfter)
	if err == nil {
		if !equalBytes(receiptPrepare, prepDigest[:]) || !equalBytes(receiptAfter, step.AfterDigest[:]) {
			return errors.New("step receipt binding mismatch")
		}
		live, ge := records.GoverningDigest(ctx, tx, tenant)
		if ge != nil {
			return ge
		}
		if live != step.AfterDigest {
			return errors.New("receipt exists but live rows are not its exact after-state")
		}
	} else if errors.Is(err, pgx.ErrNoRows) {
		before, ge := records.GoverningDigest(ctx, tx, tenant)
		if ge != nil {
			return ge
		}
		if before != step.BeforeDigest {
			return errors.New("prepared step before-state mismatch")
		}
		if step.Predecessor != "" {
			var predecessor string
			if err = tx.QueryRow(ctx, `SELECT step_id FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, recoveryID, step.Predecessor).Scan(&predecessor); err != nil {
				return errors.New("prepared step predecessor receipt missing")
			}
		}
		if step.Operation == "historical_bridge" {
			var source historicalBridgeSource
			if json.Unmarshal(step.Affected, &source) != nil || source.CursorAfter != source.AttestationPosition || source.CursorBefore > source.CursorAfter {
				return errors.New("recovery: historical bridge cursor binding is malformed")
			}
			tag, updateErr := tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$3 WHERE tenant_id=$1 AND position=$2 AND acked_position<=$2`, tenant, source.CursorBefore, source.CursorAfter)
			if updateErr != nil || tag.RowsAffected() != 1 {
				return errors.New("recovery: historical bridge cursor compare-and-set refused")
			}
		} else if step.Apply != nil {
			if err = step.Apply(ctx, tx); err != nil {
				return err
			}
		}
		after, ge := records.GoverningDigest(ctx, tx, tenant)
		if ge != nil {
			return ge
		}
		if after != step.AfterDigest {
			return errors.New("step after digest mismatch")
		}
		_, err = tx.Exec(ctx, `INSERT INTO synthetic_recovery_steps(tenant_id,recovery_id,step_id,step_index,prepare_digest,after_digest) VALUES($1,$2,$3,$4,$5,$6)`, tenant, recoveryID, step.ID, step.Index, prepDigest[:], step.AfterDigest[:])
		if err != nil {
			return err
		}
		if stepFault(StepBoundaryPGPrecommit) {
			return errors.New("recovery: PostgreSQL precommit fault injected")
		}
	} else {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	if stepFault(StepBoundaryPGCommitAck) {
		return errors.New("recovery: PostgreSQL commit ACK fault injected")
	}
	// Fresh transaction readback is required before progress.
	var gotPrepare, gotAfter []byte
	if err = s.PG.QueryRow(ctx, `SELECT prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, recoveryID, step.ID).Scan(&gotPrepare, &gotAfter); err != nil {
		return err
	}
	if !equalBytes(gotPrepare, prepDigest[:]) || !equalBytes(gotAfter, step.AfterDigest[:]) {
		return errors.New("fresh receipt readback mismatch")
	}
	if stepFault(StepBoundaryProgressAppend) {
		return errors.New("recovery: replay progress append fault injected")
	}
	pd := authority.ReplayProgressPayload{RecoveryID: recoveryID, Generation: bind.Generation, FenceID: fenceID, StepID: step.ID, PrepareDigest: prepDigest, ReceiptDigest: digest(append(append([]byte(nil), gotPrepare...), gotAfter...)), AfterDigest: step.AfterDigest, IntentID: step.IntentID, Disposition: step.Disposition}
	if progress != nil {
		if progress.ReceiptDigest != pd.ReceiptDigest {
			return errors.New("recovery: restored receipt does not match authenticated replay progress")
		}
		return nil
	}
	_, _, err = s.append(ctx, tenant, authority.KindReplayProgress, 0, authority.Digest{}, pd, bind)
	if err != nil {
		return err
	}
	if stepFault(StepBoundaryProgressAck) {
		return errors.New("recovery: replay progress ACK fault injected")
	}
	return s.audit(ctx, tenant, "replay", "allow", []byte(step.ID))
}
func equalJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

type Invalidation struct {
	GrantTable string `json:"grant_table"`
	GrantID    string `json:"grant_id"`
	Reason     string `json:"reason,omitempty"`
}

func (s *Service) Invalidate(ctx context.Context, tenant, recoveryID, fenceID string, grants []Invalidation) error {
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].GrantTable != grants[j].GrantTable {
			return grants[i].GrantTable < grants[j].GrantTable
		}
		return grants[i].GrantID < grants[j].GrantID
	})
	for i, g := range grants {
		reason := g.Reason
		if reason != "gap_touched" {
			reason = "uncertain"
		}
		g.Reason = reason
		cursor, err := s.invalidationCursor(ctx, tenant, recoveryID, fenceID)
		if err != nil {
			return err
		}
		id := fmt.Sprintf("invalidate-%06d-%s", i, g.GrantID)
		values := preparedInvalidation{Invalidation: g, CreatedAt: time.Now().UTC().Truncate(time.Microsecond)}
		plan := StepPlan{ID: id, Index: cursor.nextIndex, Predecessor: cursor.predecessor, Operation: "invalidate_stale", Rationale: reason}
		if old, ok := cursor.prepares[id]; ok {
			p := old.payload
			values = preparedInvalidation{}
			if p.Operation != plan.Operation || p.Rationale != reason || json.Unmarshal(p.Affected, &values) != nil || values.Invalidation != g || values.CreatedAt.IsZero() {
				return errors.New("invalidation: immutable prepared values differ or are unavailable")
			}
			plan.Index, plan.Predecessor, plan.BeforeDigest, plan.AfterDigest, plan.Affected = p.StepIndex, p.Predecessor, p.BeforeDigest, p.AfterDigest, p.Affected
			if cursor.completed[id] {
				continue
			}
		} else {
			if len(cursor.completed) != len(cursor.prepares) {
				return errors.New("invalidation: another prepared step remains incomplete")
			}
			plan.Affected = raw(values)
		}
		plan.Apply = func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO synthetic_grant_invalidations(tenant_id,grant_table,grant_id,recovery_id,reason,created_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, tenant, g.GrantTable, g.GrantID, recoveryID, reason, values.CreatedAt)
			return err
		}
		if _, existing := cursor.prepares[id]; !existing {
			dry, err := s.PG.Begin(ctx)
			if err != nil {
				return err
			}
			var locked bool
			if err = dry.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err == nil {
				plan.BeforeDigest, err = records.GoverningDigest(ctx, dry, tenant)
			}
			if err == nil && plan.BeforeDigest != cursor.live {
				err = errors.New("invalidation: projected state changed during preparation")
			}
			if err == nil {
				err = plan.Apply(ctx, dry)
			}
			if err == nil {
				plan.AfterDigest, err = records.GoverningDigest(ctx, dry, tenant)
			}
			_ = dry.Rollback(context.Background())
			if err != nil {
				return err
			}
		}
		if err := s.Step(ctx, tenant, recoveryID, fenceID, plan); err != nil {
			return err
		}
	}
	return nil
}

type AttestOptions struct{ NewLineage authority.Digest }

func (s *Service) Attest(ctx context.Context, tenant, recoveryID string, generation uint64, options ...AttestOptions) error {
	bind := binding(recoveryID, generation)
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	if err = s.AC.VerifyChain(chain, h); err != nil {
		return err
	}
	var fence *authority.RecoveryFencePayload
	dispositions := [][]byte{}
	for _, r := range chain {
		switch r.Kind {
		case authority.KindRecoveryFence:
			var p authority.RecoveryFencePayload
			_ = json.Unmarshal(r.Payload, &p)
			if p.RecoveryID == recoveryID {
				fence = &p
			}
		case authority.KindReplayProgress:
			var p authority.ReplayProgressPayload
			_ = json.Unmarshal(r.Payload, &p)
			if p.RecoveryID == recoveryID {
				dispositions = append(dispositions, []byte(p.Disposition))
			}
		}
	}
	if fence == nil {
		return errors.New("recovery fence not found")
	}
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	post, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil {
		return err
	}
	localReceipts, err := localReceiptPositions(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	var disp bytesJoin
	for _, b := range dispositions {
		disp = append(disp, b...)
		disp = append(disp, 0)
	}
	var gbuf bytesJoin
	for _, r := range fenceGapRecords(chain, fence.GapFrom, fence.GapTo) {
		gbuf = append(gbuf, r.Digest[:]...)
	}
	var newid authority.Digest
	if len(options) > 0 {
		newid = options[0].NewLineage
	}
	completionProvenance, err := buildHistoricalCompletionBridge(chain, post, localReceipts)
	if err != nil {
		return err
	}
	p := authority.RecoveryAttestationPayload{RecoveryID: recoveryID, FenceID: fence.FenceID, Generation: generation, GapFrom: fence.GapFrom, GapTo: fence.GapTo, DispositionDigest: digest(disp), PostRecoveryDigest: post, AuditGapDigest: digest(gbuf), RetainedDigest: digest(nil), InvalidatedDigest: digest(nil), NewLineage: newid, CompletionProvenance: completionProvenance}
	_, _, err = s.append(ctx, tenant, authority.KindRecoveryAttestation, h.AuthorityHead+1, post, p, bind)
	if err != nil {
		return err
	}
	return s.audit(ctx, tenant, "attestation", "allow", p.PostRecoveryDigest[:])
}

type bytesJoin []byte

func fenceGapRecords(chain []authority.Record, from, to uint64) []authority.Record {
	out := []authority.Record{}
	for _, r := range chain {
		if r.Position >= from && r.Position <= to {
			out = append(out, r)
		}
	}
	return out
}

func (s *Service) Complete(ctx context.Context, tenant, recoveryID string, generation uint64) error {
	bind := binding(recoveryID, generation)
	h, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	chain, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	if err = s.AC.VerifyChain(chain, h); err != nil {
		return err
	}
	var att *authority.Record
	for i := range chain {
		if chain[i].Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			_ = json.Unmarshal(chain[i].Payload, &p)
			if p.RecoveryID == recoveryID {
				x := chain[i]
				att = &x
			}
		}
	}
	if att == nil {
		return errors.New("recovery attestation not found")
	}
	for i := range chain {
		if chain[i].Kind != authority.KindRecoveryComplete {
			continue
		}
		var completed authority.RecoveryCompletePayload
		if json.Unmarshal(chain[i].Payload, &completed) == nil && completed.RecoveryID == recoveryID {
			return s.completedRecoveryReadback(ctx, tenant, recoveryID, generation, att, &chain[i], h, chain)
		}
	}
	completionID, err := randomID()
	if err != nil {
		return err
	}
	prior := h.CompletionRoot
	tx, err := s.PG.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var locked bool
	if err = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return err
	}
	var receipt []byte
	var pos, acked uint64
	if err = tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1 FOR UPDATE`, tenant).Scan(&pos, &acked, &receipt); err != nil {
		return err
	}
	// Idempotent resume (Q-21c): the S6 receipt may already be committed
	// while the AC recovery_complete append was lost. The retry must
	// recognize the committed receipt and resume at the append rather than
	// reject the position.
	alreadyCommitted := pos == att.Position && acked == att.Position && pos != 0
	if alreadyCommitted {
		if err = tx.Rollback(ctx); err != nil {
			return err
		}
		var ackCount int
		if err = s.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2 AND kind='recovery_attestation'`, tenant, att.Position).Scan(&ackCount); err != nil {
			return err
		}
		chainNow, cerr := s.AC.Chain(ctx, tenant, 0)
		if cerr != nil {
			return cerr
		}
		for i := range chainNow {
			if chainNow[i].Kind == authority.KindRecoveryComplete {
				var p authority.RecoveryCompletePayload
				if json.Unmarshal(chainNow[i].Payload, &p) == nil && p.RecoveryID == recoveryID {
					freshHead, err := s.AC.Head(ctx, tenant)
					if err != nil {
						return err
					}
					return s.completedRecoveryReadback(ctx, tenant, recoveryID, generation, att, &chainNow[i], freshHead, chainNow)
				}
			}
		}
		if ackCount == 0 {
			return errors.New("authority position does not match pre-attestation image")
		}
		// The receipt is committed without the AC completion record: only
		// the append is missing — resume from the durable receipt.
		return s.resumeCompletionAppend(ctx, tenant, recoveryID, generation, att)
	}
	if att.Position == 0 || pos != att.Position-1 || acked >= att.Position {
		return errors.New("authority position does not match pre-attestation image")
	}
	governing, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil || governing != att.GoverningDigest {
		return errors.New("completion governing image does not match attestation")
	}
	attDigest := att.Digest
	fenceID, imageGeneration, err := s.completionImageBinding(ctx, tx, tenant, recoveryID, generation, att)
	if err != nil {
		return err
	}
	tuple := authority.CompletionTuple{RecoveryID: recoveryID, FenceID: fenceID, ImageGeneration: imageGeneration, AttestationPosition: att.Position, AttestationDigest: attDigest, CompletionID: completionID}
	receiptDigest := authority.CompletionReceiptDigest(tuple)
	var auditID int64
	if err = tx.QueryRow(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome,detail_digest) VALUES($1,'completion','allow',$2) RETURNING id`, tenant, receiptDigest[:]).Scan(&auditID); err != nil {
		return err
	}
	tuple.ReceiptDigest = receiptDigest
	tuple.AuditID = fmt.Sprint(auditID)
	newRoot := authority.FoldRoot(prior, tuple)
	cp := authority.RecoveryCompletePayload{RecoveryID: recoveryID, Generation: generation, FenceID: fenceID, ImageGeneration: imageGeneration, AttestationPosition: att.Position, AttestationDigest: attDigest, CompletionID: completionID, ReceiptDigest: receiptDigest, AuditID: fmt.Sprint(auditID), PriorRoot: prior, NewRoot: newRoot}
	cpJSON, _ := json.Marshal(cp)
	_, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2,acked_position=$2,acked_digest=$3,completion_root=$4 WHERE tenant_id=$1`, tenant, att.Position, attDigest[:], newRoot[:])
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO synthetic_control_acknowledgments(tenant_id,kind,position,record_digest,receipt_digest,audit_id,completion_root,completion_payload) VALUES($1,'recovery_attestation',$2,$3,$4,$5,$6,$7)`, tenant, att.Position, attDigest[:], receiptDigest[:], auditID, newRoot[:], cpJSON)
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	var readPos uint64
	var readDigest, readReceipt, readRoot []byte
	var readAudit int64
	if err = s.PG.QueryRow(ctx, `SELECT position,record_digest,receipt_digest,audit_id,completion_root FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, tenant, att.Position).Scan(&readPos, &readDigest, &readReceipt, &readAudit, &readRoot); err != nil {
		return err
	}
	if readPos != att.Position || !equalBytes(readDigest, attDigest[:]) || !equalBytes(readReceipt, receiptDigest[:]) || readAudit != auditID || !equalBytes(readRoot, newRoot[:]) {
		return errors.New("completion receipt readback mismatch")
	}
	fresh, err := s.readS6Completion(ctx, tenant, recoveryID, generation, att)
	if err != nil {
		return err
	}
	if fresh != cp {
		return errors.New("fresh S6 committed tuple differs from the proposed completion")
	}
	// Test-only crash seam (inert in production): the S6 receipt is
	// committed but the AC recovery_complete append is lost (Q-21c).
	if CompleteFault != nil && CompleteFault() {
		return errors.New("recovery: completion append fault injected")
	}
	_, _, err = s.append(ctx, tenant, authority.KindRecoveryComplete, 0, authority.Digest{}, cp, bind)
	return err
}

// CompleteFault is a test-only seam consulted after the S6 receipt commits,
// before the AC recovery_complete append. Production never sets it.
var CompleteFault func() bool

// resumeCompletionAppend re-appends the EXACT recovery_complete record from
// the durable S6 receipt (Q-21c idempotent resume): the serialized payload
// is read back, verified against the receipt digest, and appended — never
// re-derived.
func (s *Service) resumeCompletionAppend(ctx context.Context, tenant, recoveryID string, generation uint64, att *authority.Record) error {
	cp, err := s.readS6Completion(ctx, tenant, recoveryID, generation, att)
	if err != nil {
		return err
	}
	_, _, err = s.append(ctx, tenant, authority.KindRecoveryComplete, 0, authority.Digest{}, cp, binding(recoveryID, generation))
	return err
}

// DrainIdleExcludePrefix is a test-only seam: harness fixtures whose pools
// carry a charter_test_ application name set it so their housekeeping
// sessions are not counted as outstanding operator work. Only a non-empty
// prefix adds a parameterized predicate; production excludes nothing by
// client-selectable application_name.
var DrainIdleExcludePrefix string
