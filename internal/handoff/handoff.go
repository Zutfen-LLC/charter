// SPDX-License-Identifier: Apache-2.0

// Package handoff implements the guarded PP10 single-lineage service (§7.7).
package handoff

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service is the guarded operator handoff channel and its target PostgreSQL pool.
type Service struct {
	AC *authority.Client
	PG *pgxpool.Pool
}

// DrainEvidence is a positive, caller-attested drain record. Missing fields or
// false booleans never authorize a grant; timeouts and unreachability are not evidence.
type DrainEvidence struct {
	EngineTerminated         bool             `json:"engine_terminated"`
	AdmissionBarrierVerified bool             `json:"admission_barrier_verified,omitempty"`
	Evidence                 json.RawMessage  `json:"evidence,omitempty"`
	SystemIdentifier         string           `json:"system_identifier"`
	NoPreparedXacts          bool             `json:"no_prepared_xacts"`
	OldLineageDigest         authority.Digest `json:"old_lineage_digest"`
}

// AckFault is a test-only crash seam consulted after the lineage grant is
// durable on the AC, before the PG acknowledgment. Production never sets it.
var AckFault func() bool

// NewService rejects missing dependencies and probes the guarded append class.
// The deliberately malformed, non-mutating append succeeds at peer auth only for
// a guarded operator; a serving-lineage client is refused before record ingest.
func NewService(ac *authority.Client, pg *pgxpool.Pool) (*Service, error) {
	if ac == nil || pg == nil {
		return nil, errors.New("handoff: AC and PostgreSQL pool are required")
	}
	probeTenant := "handoff-operator-probe-" + randomID()
	_, _, err := ac.Append(context.Background(), &authority.AppendRequest{
		Kind: authority.KindRecoveryAdmission, TenantID: probeTenant,
		ExpectedSlot: 1, ExpectedAuthorityHead: 0, Payload: json.RawMessage(`{}`),
	})
	var api *authority.APIError
	if !errors.As(err, &api) || api.Code != "binding_required" {
		return nil, errors.New("handoff: AC client is not an authenticated guarded operator")
	}
	return &Service{AC: ac, PG: pg}, nil
}

// Bootstrap initializes the first lineage. Since no prior lineage has ever
// been granted, there is no old engine whose transactions could commit; the
// synthetic positive drain binding records that no-predecessor fact.
func (s *Service) Bootstrap(ctx context.Context, tenant string, newLineage authority.Digest) error {
	if newLineage == authority.ZeroDigest {
		return errors.New("handoff: zero new lineage")
	}
	return s.run(ctx, tenant, authority.ZeroDigest, newLineage, DrainEvidence{
		EngineTerminated: true, SystemIdentifier: "bootstrap-no-prior-lineage",
		NoPreparedXacts: true, OldLineageDigest: authority.ZeroDigest,
	}, true)
}

// Handoff fences and drains prior before granting next. If an earlier attempt
// already owns the slot, this resumes its exact handoff id/generation.
func (s *Service) Handoff(ctx context.Context, tenant string, prior, next authority.Digest, evidence DrainEvidence) error {
	if prior == authority.ZeroDigest || next == authority.ZeroDigest || prior == next {
		return errors.New("handoff: invalid lineage identity")
	}
	return s.run(ctx, tenant, prior, next, evidence, false)
}

// RetryAcknowledgment resumes the same durable operation after grant append.
// It is intentionally just the idempotent operation driver, not new admission.
func (s *Service) RetryAcknowledgment(ctx context.Context, tenant string) error {
	head, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	if head.ControlSlot.Kind != "handoff" {
		if head.ControlSlot.Kind == "" {
			return nil
		}
		return errors.New("handoff: no owned handoff to retry")
	}
	records, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	var fence authority.LineageFencePayload
	var grant *authority.Record
	var next authority.Digest
	for i := range records {
		r := &records[i]
		if r.Kind == authority.KindLineageFence {
			var p authority.LineageFencePayload
			if json.Unmarshal(r.Payload, &p) == nil && p.HandoffID == head.ControlSlot.ID && p.Generation == head.ControlSlot.Generation {
				fence = p
			}
		}
		if r.Kind == authority.KindLineageGrant {
			var p authority.LineageGrantPayload
			if json.Unmarshal(r.Payload, &p) == nil && p.HandoffID == head.ControlSlot.ID && p.Generation == head.ControlSlot.Generation {
				grant = r
				next = p.NewLineage
			}
		}
	}
	if fence.HandoffID == "" {
		return errors.New("handoff: owned fence record missing")
	}
	return s.finish(ctx, tenant, fence, grant, next)
}

// adoptPendingFence resolves a pre-existing durable pending-fence marker for
// this tenant before a handoff runs (F03 re-drive). A nil error means "no
// marker, or the marker's fence irrevocably did not execute — proceed with a
// fresh fence". An EXECUTED marker's landed fence is left on the chain for
// run()'s re-own search; the marker itself is cleared after positive
// resolution.
func (s *Service) adoptPendingFence(ctx context.Context, tenant string) error {
	m, err := records.PendingFence(ctx, s.PG, tenant)
	if err != nil {
		return fmt.Errorf("handoff: pending fence state unreadable: %w", err)
	}
	if m == nil {
		pending, err := records.HasPendingTail(ctx, s.AC, tenant)
		if err != nil {
			return fmt.Errorf("handoff: chain pending hint unreadable: %w", err)
		}
		if !pending {
			return nil
		}
	}
	if m != nil && m.Kind != "handoff" {
		return fmt.Errorf("handoff: %w: unresolved %s fence append %s", records.ErrFenceAppendForeign, m.Kind, m.OpID)
	}
	// Resolve under a FRESH tenant boundary (see recovery's adoption): the
	// marker may exist because the original boundary session died before the
	// marker committed, and an ordinary window may be mid-flight past a
	// marker-free recheck — the boundary linearizes this adoption's append
	// behind that window's commit or refusal instead of landing inside it.
	release, probe, berr := records.AcquireTenantBoundary(ctx, s.PG, tenant)
	if berr != nil {
		return fmt.Errorf("handoff: adoption boundary unavailable (an ordinary window or fence may hold it; resolve later): %w", berr)
	}
	defer release()
	// Re-read under the boundary: the marker may have resolved meanwhile.
	m2, err := records.PendingFence(ctx, s.PG, tenant)
	if err != nil {
		return fmt.Errorf("handoff: pending fence state unreadable: %w", err)
	}
	if m2 == nil {
		m2, err = records.ChainPendingFence(ctx, s.AC, tenant)
		if err != nil {
			return fmt.Errorf("handoff: chain pending state unreadable: %w", err)
		}
		if m2 == nil {
			return nil
		}
	}
	if m2.Kind != "handoff" {
		return fmt.Errorf("handoff: %w: unresolved %s fence append %s", records.ErrFenceAppendForeign, m2.Kind, m2.OpID)
	}
	m = m2
	res := records.ResolveFencePending(ctx, s.AC, m, probe)
	switch res.Outcome {
	case records.FenceResolvedExecuted:
		if err := records.ClearFencePending(context.WithoutCancel(ctx), s.PG, tenant, m.OpID); err != nil {
			return fmt.Errorf("handoff: landed fence %s could not clear its pending marker: %w", m.OpID, err)
		}
	case records.FenceResolvedNotExecuted:
		if err := records.ClearFencePending(context.WithoutCancel(ctx), s.PG, tenant, m.OpID); err != nil {
			return fmt.Errorf("handoff: unexecuted fence %s could not clear its pending marker: %w", m.OpID, err)
		}
	default:
		return fmt.Errorf("handoff: fence %s append outcome unresolved; tenant held closed: %w", m.OpID, records.ErrFenceAppendUnresolved)
	}
	return nil
}

func (s *Service) run(ctx context.Context, tenant string, prior, next authority.Digest, evidence DrainEvidence, bootstrap bool) error {
	// F03 re-drive adoption: a previous attempt may have crashed or timed
	// out with its lineage-fence append's fate unresolved, leaving a durable
	// pending-fence marker. Resolve it by exact identity first: an EXECUTED
	// marker's landed fence is re-owned through the chain search below;
	// irrevocable nonexecution clears it and a fresh fence proceeds; a
	// foreign control class or an unresolvable outcome refuses without
	// touching the marker (the tenant stays closed).
	if err := s.adoptPendingFence(ctx, tenant); err != nil {
		return err
	}
	head, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	if head.ControlSlot.Kind == "" && head.ActiveLineage == next && next != authority.ZeroDigest {
		records, e := s.AC.Chain(ctx, tenant, 0)
		if e != nil {
			return e
		}
		for i := len(records) - 1; i >= 0; i-- {
			if records[i].Kind == authority.KindLineageGrant {
				var p authority.LineageGrantPayload
				if json.Unmarshal(records[i].Payload, &p) == nil && p.NewLineage == next && p.FencedLineage == prior {
					return nil
				}
				break
			}
		}
		return errors.New("handoff: active lineage does not match the requested completed handoff")
	}
	var fence authority.LineageFencePayload
	var grant *authority.Record
	var payload authority.LineageGrantPayload
	if head.ControlSlot.Kind != "" {
		if head.ControlSlot.Kind != "handoff" {
			return fmt.Errorf("handoff: shared control slot owned by %s", head.ControlSlot.Kind)
		}
		records, e := s.AC.Chain(ctx, tenant, 0)
		if e != nil {
			return e
		}
		for i := range records {
			r := &records[i]
			if r.Kind == authority.KindLineageFence {
				var p authority.LineageFencePayload
				if json.Unmarshal(r.Payload, &p) == nil && p.HandoffID == head.ControlSlot.ID && p.Generation == head.ControlSlot.Generation {
					fence = p
				}
			}
			if r.Kind == authority.KindLineageGrant {
				var p authority.LineageGrantPayload
				if json.Unmarshal(r.Payload, &p) == nil && p.HandoffID == head.ControlSlot.ID && p.Generation == head.ControlSlot.Generation {
					grant = r
					payload = p
				}
			}
		}
		if fence.HandoffID == "" {
			return errors.New("handoff: active owner record missing")
		}
		if prior != fence.PriorLineage {
			return errors.New("handoff: retry prior lineage differs from owned handoff")
		}
		if payload.NewLineage != authority.ZeroDigest && payload.NewLineage != next {
			return errors.New("handoff: retry lineage differs from owned handoff")
		}
		prior = fence.PriorLineage
	} else {
		if head.ActiveLineage != prior {
			return fmt.Errorf("handoff: prior lineage mismatch")
		}
		if bootstrap && (head.AuthorityHead != 0 || head.SlotHead != 0 || prior != authority.ZeroDigest) {
			return errors.New("handoff: bootstrap is not first boot")
		}
		if !bootstrap && head.AuthorityHead == 0 {
			return errors.New("handoff: no active prior authority")
		}
		if err := s.verifyCurrentGoverning(ctx, tenant, head, bootstrap); err != nil {
			return err
		}
		fence = authority.LineageFencePayload{HandoffID: randomID(), Generation: 1, PriorLineage: prior, Reason: "guarded lineage handoff", ActorID: "guarded-operator"}
		if !bootstrap {
			fence.Generation = head.AuthorityHead + 1
		}
		b, _ := json.Marshal(fence)
		// The lineage fence is a control-owner FENCE transition: serialize
		// it on the tenant row boundary exactly like the recovery
		// admission. On the prepared-holder path (records.AcquireTenantBoundary)
		// the fence holds the tenant's recheck advisory lock across this
		// append, and every authority-sensitive ordinary window (resolver,
		// fresh transitions, protected releases) takes that advisory
		// inside its row-locked transaction before its authority recheck,
		// so the fence cannot interleave with any recheck-to-commit
		// window — by construction, independent of transport latency. The
		// contract's fence-then-drain ordering and the positive-drain
		// requirement for the grant are preserved.
		release, probe, berr := records.AcquireTenantBoundary(ctx, s.PG, tenant)
		if berr != nil {
			return berr
		}
		// RunFenceAppend (F03) commits the durable pending-fence marker while
		// this boundary is held, probes the boundary's liveness, issues the
		// fence append, resolves any ambiguous transport outcome to a
		// terminal disposition while the boundary is still held, and clears
		// the marker only on positive resolution. An unresolved outcome
		// retains the marker — the tenant stays closed for ordinary windows
		// — and returns an error wrapping records.ErrFenceAppendUnresolved;
		// a definitive refusal clears the marker and returns the refusal.
		// The boundary is released exactly once on every path.
		_, aerr := records.RunFenceAppend(ctx, s.AC, s.PG, "handoff", fence.HandoffID, fence.Generation,
			&authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, Payload: b,
				ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead}, probe)
		release()
		if aerr != nil {
			return aerr
		}
	}
	if grant == nil {
		if !positiveDrain(evidence, prior) {
			if err := s.auditDrain(ctx, tenant, false, evidence); err != nil {
				return fmt.Errorf("handoff: drain denied and refusal audit failed: %w", err)
			}
			return errors.New("handoff: positive drain evidence required; tenant held closed")
		}
		if err := s.auditDrain(ctx, tenant, true, evidence); err != nil {
			return err
		}
		current, err := s.AC.Head(ctx, tenant)
		if err != nil {
			return err
		}
		gov, err := s.governingDigest(ctx, tenant)
		if err != nil {
			return err
		}
		// The fence changed the slot, not the authority head; compare against the
		// same positioned record before advancing it.
		if current.AuthorityHead > 0 {
			recs, e := s.AC.Chain(ctx, tenant, 0)
			if e != nil {
				return e
			}
			var expected authority.Digest
			for i := range recs {
				if recs[i].Position == current.AuthorityHead {
					expected = recs[i].GoverningDigest
					break
				}
			}
			if gov != expected {
				return errors.New("handoff: governing rows drifted from AC head")
			}
		}
		auditID, err := s.nextAuditID(ctx)
		if err != nil {
			return err
		}
		receipt := receiptDigest(tenant, fence.HandoffID, fence.Generation, next, gov, evidence, auditID)
		payload = authority.LineageGrantPayload{HandoffID: fence.HandoffID, Generation: fence.Generation, NewLineage: next, FencedLineage: prior, TargetImage: evidence.SystemIdentifier, DrainEvidence: mustJSON(evidence), ReceiptDigest: receipt, AuditID: fmt.Sprint(auditID)}
		b, _ := json.Marshal(payload)
		grant, _, err = s.AC.Append(ctx, &authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: tenant, Position: current.AuthorityHead + 1, GoverningDigest: gov, ExpectedSlot: current.SlotHead + 1, ExpectedAuthorityHead: current.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: fence.HandoffID, Generation: fence.Generation}, Payload: b})
		if err != nil {
			return err
		}
	}
	return s.finish(ctx, tenant, fence, grant, next)
}

func (s *Service) finish(ctx context.Context, tenant string, fence authority.LineageFencePayload, grant *authority.Record, next authority.Digest) error {
	if grant == nil {
		return errors.New("handoff: grant record missing")
	}
	var payload authority.LineageGrantPayload
	if err := json.Unmarshal(grant.Payload, &payload); err != nil {
		return err
	}
	if payload.HandoffID != fence.HandoffID || payload.Generation != fence.Generation || payload.NewLineage != next {
		return errors.New("handoff: grant binding mismatch")
	}
	if err := s.ackGrant(ctx, tenant, *grant, payload); err != nil {
		return err
	}
	info, err := s.AC.Head(ctx, tenant)
	if err != nil {
		return err
	}
	// A completed retry is a read-only success; do not append another terminal record.
	if info.ControlSlot.Kind == "" && info.ActiveLineage == next {
		return nil
	}
	if info.ControlSlot.Kind != "handoff" || info.ControlSlot.ID != fence.HandoffID || info.ControlSlot.Generation != fence.Generation {
		return errors.New("handoff: ownership changed before completion")
	}
	b, _ := json.Marshal(authority.LineageHandoffCompletePayload{HandoffID: fence.HandoffID, Generation: fence.Generation, GrantPosition: grant.Position, GrantDigest: grant.Digest, TargetImage: payload.TargetImage, ReceiptDigest: payload.ReceiptDigest, AuditID: payload.AuditID})
	_, _, err = s.AC.Append(ctx, &authority.AppendRequest{Kind: authority.KindLineageHandoffComplete, TenantID: tenant, Payload: b, ExpectedSlot: info.SlotHead + 1, ExpectedAuthorityHead: info.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: fence.HandoffID, Generation: fence.Generation}})
	return err
}

func (s *Service) ackGrant(ctx context.Context, tenant string, grant authority.Record, p authority.LineageGrantPayload) error {
	// Test-only crash seam (inert in production): consulted after the
	// lineage grant is durable on the AC and read back, before the PG
	// acknowledgment commits — the Q-35 lost-ACK window.
	if AckFault != nil && AckFault() {
		return errors.New("handoff: acknowledgment fault injected")
	}
	var auditID int64
	if _, err := fmt.Sscan(p.AuditID, &auditID); err != nil || auditID <= 0 {
		return errors.New("handoff: grant audit identity malformed")
	}
	tx, err := s.PG.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var locked string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		return err
	}
	gov, err := records.GoverningDigest(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if gov != grant.GoverningDigest {
		return errors.New("handoff: target governing rows differ from grant")
	}
	var existingDigest, existingReceipt []byte
	err = tx.QueryRow(ctx, `SELECT record_digest,receipt_digest FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, tenant, grant.Position).Scan(&existingDigest, &existingReceipt)
	if err == nil {
		if !equal(existingDigest, grant.Digest[:]) || !equal(existingReceipt, p.ReceiptDigest[:]) {
			return errors.New("handoff: conflicting existing acknowledgment")
		}
	} else if err == pgx.ErrNoRows {
		var position, acked uint64
		var oldDigest []byte
		e := tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1 FOR UPDATE`, tenant).Scan(&position, &acked, &oldDigest)
		if e == pgx.ErrNoRows && grant.Position == 1 && p.FencedLineage == authority.ZeroDigest {
			if _, e = tx.Exec(ctx, `INSERT INTO synthetic_authority_position(tenant_id,position,acked_position,acked_digest) VALUES($1,0,0,$2)`, tenant, authority.ZeroDigest[:]); e == nil {
				position, acked, oldDigest = 0, 0, authority.ZeroDigest[:]
			}
		}
		if e != nil {
			return e
		}
		if position+1 != grant.Position || acked > grant.Position {
			return errors.New("handoff: authority position is not the grant predecessor")
		}
		if _, e = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2,acked_position=$2,acked_digest=$3 WHERE tenant_id=$1`, tenant, grant.Position, grant.Digest[:]); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO synthetic_control_acknowledgments(tenant_id,kind,position,record_digest,receipt_digest,audit_id,completion_root) VALUES($1,'lineage_grant',$2,$3,$4,$5,$6)`, tenant, grant.Position, grant.Digest[:], p.ReceiptDigest[:], auditID, grant.CompletionRoot[:]); e != nil {
			return e
		}
		// The guarded writer binds the deployment identity on first
		// acknowledgment (I-5); the serving login never writes instance.
		if _, e = tx.Exec(ctx, `UPDATE instance SET deployment_id=$1 WHERE deployment_id IS NULL`, s.AC.Deployment()); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO synthetic_recovery_audit(id,tenant_id,action,outcome,actor_id,detail_digest) VALUES($1,$2,'completion','allow',NULL,$3)`, auditID, tenant, p.ReceiptDigest[:]); e != nil {
			return e
		}
	} else {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	// Exact tuple readback occurs in a fresh transaction.
	readTx, err := s.PG.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer readTx.Rollback(ctx)
	var pos uint64
	var rec, receipt, root []byte
	var gotAudit int64
	err = readTx.QueryRow(ctx, `SELECT position,record_digest,receipt_digest,audit_id,completion_root FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2 AND kind='lineage_grant'`, tenant, grant.Position).Scan(&pos, &rec, &receipt, &gotAudit, &root)
	if err != nil {
		return err
	}
	if pos != grant.Position || !equal(rec, grant.Digest[:]) || !equal(receipt, p.ReceiptDigest[:]) || gotAudit != auditID || !equal(root, grant.CompletionRoot[:]) {
		return errors.New("handoff: committed acknowledgment readback mismatch")
	}
	var marked, acked uint64
	var markerDigest []byte
	if err = readTx.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&marked, &acked, &markerDigest); err != nil {
		return err
	}
	if marked != pos || acked != pos || !equal(markerDigest, grant.Digest[:]) {
		return errors.New("handoff: authority marker readback mismatch")
	}
	return readTx.Commit(ctx)
}

func (s *Service) Status(ctx context.Context, tenant string) (authority.HeadInfo, error) {
	return s.AC.Head(ctx, tenant)
}
func (s *Service) verifyCurrentGoverning(ctx context.Context, tenant string, h authority.HeadInfo, bootstrap bool) error {
	gov, err := s.governingDigest(ctx, tenant)
	if err != nil {
		return err
	}
	if bootstrap {
		var position, acked uint64
		var marker []byte
		err = s.PG.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &marker)
		if err == pgx.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		if position != 0 || acked != 0 || !equal(marker, authority.ZeroDigest[:]) {
			return errors.New("handoff: bootstrap marker is not at genesis")
		}
		return nil
	}
	recs, err := s.AC.Chain(ctx, tenant, 0)
	if err != nil {
		return err
	}
	var current *authority.Record
	for i := range recs {
		if recs[i].Position == h.AuthorityHead {
			current = &recs[i]
			break
		}
	}
	if current == nil || current.GoverningDigest != gov {
		return errors.New("handoff: governing rows drifted from AC head")
	}
	var position, acked uint64
	var digest []byte
	if err = s.PG.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &digest); err != nil {
		return err
	}
	if position != h.AuthorityHead || acked != h.AuthorityHead || !equal(digest, current.Digest[:]) {
		return errors.New("handoff: target authority markers do not match AC head")
	}
	return nil
}
func (s *Service) governingDigest(ctx context.Context, tenant string) (authority.Digest, error) {
	return records.GoverningDigest(ctx, s.PG, tenant)
}
func (s *Service) auditDrain(ctx context.Context, tenant string, allowed bool, e DrainEvidence) error {
	outcome := "deny"
	if allowed {
		outcome = "allow"
	}
	detail := receiptDigest(tenant, "drain", 0, e.OldLineageDigest, authority.Digest{}, e, 0)
	_, err := s.PG.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome,actor_id,detail_digest) VALUES($1,'drain',$2,NULL,$3)`, tenant, outcome, detail[:])
	return err
}
func (s *Service) nextAuditID(ctx context.Context) (int64, error) {
	var id int64
	err := s.PG.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('synthetic_recovery_audit','id'))`).Scan(&id)
	return id, err
}
func positiveDrain(e DrainEvidence, old authority.Digest) bool {
	barrier := false
	if e.AdmissionBarrierVerified && len(e.Evidence) > 0 {
		var receipt map[string]json.RawMessage
		barrier = json.Unmarshal(e.Evidence, &receipt) == nil && len(receipt) > 0
	}
	return (e.EngineTerminated || barrier) && e.SystemIdentifier != "" && e.NoPreparedXacts && e.OldLineageDigest == old
}
func randomID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	return x == 0
}
func receiptDigest(tenant, id string, generation uint64, lineage, gov authority.Digest, e DrainEvidence, audit int64) authority.Digest {
	b, _ := json.Marshal(struct {
		Domain, Tenant, ID  string
		Generation          uint64
		Lineage, Governance authority.Digest
		Evidence            DrainEvidence
		Audit               int64
	}{"pp10-lineage-ack-v1", tenant, id, generation, lineage, gov, e, audit})
	sum := sha256.Sum256(b)
	return authority.Digest(sum)
}
