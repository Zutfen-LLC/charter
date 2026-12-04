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
	"sort"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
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
	EngineTerminated bool             `json:"engine_terminated"`
	SystemIdentifier string           `json:"system_identifier"`
	NoPreparedXacts  bool             `json:"no_prepared_xacts"`
	OldLineageDigest authority.Digest `json:"old_lineage_digest"`
}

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
	if !errors.As(err, &api) || api.Code != "illegal" {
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

func (s *Service) run(ctx context.Context, tenant string, prior, next authority.Digest, evidence DrainEvidence, bootstrap bool) error {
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
		_, _, err = s.AC.Append(ctx, &authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, Payload: b, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead})
		if err != nil {
			return err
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
	gov, err := governingDigestTx(ctx, tx, tenant)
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
	return governingDigestTx(ctx, s.PG, tenant)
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
	return e.EngineTerminated && e.SystemIdentifier != "" && e.NoPreparedXacts && e.OldLineageDigest == old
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

type governingRow struct {
	ID      string `json:"id"`
	Revoked string `json:"revoked_at"`
}
type governingInvalidation struct {
	Table    string `json:"grant_table"`
	Grant    string `json:"grant_id"`
	Recovery string `json:"recovery_id"`
	Reason   string `json:"reason"`
}
type governingEpoch struct {
	ID     string `json:"id"`
	Epoch  string `json:"protected_membership_epoch"`
	Matter string `json:"matter_id,omitempty"`
}

// TEMPORARY-DUPLICATE: canonical PP10 governing serialization pending the
// records-layer implementation/integration. Sort by stable primary key and
// encode nullable revocation as UTC Unix microseconds, then SHA-256 the JSON frame.
func governingDigestTx(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, tenant string) (authority.Digest, error) {
	var inspections, memberships, reads []governingRow
	for _, spec := range []struct {
		table string
		dst   *[]governingRow
	}{{"synthetic_inspection_requests", &inspections}, {"synthetic_membership_grants", &memberships}, {"synthetic_read_grants", &reads}} {
		rows, err := q.Query(ctx, `SELECT id::text,COALESCE((extract(epoch from revoked_at)*1000000)::bigint::text,'') FROM `+spec.table+` WHERE tenant_id=$1 ORDER BY id`, tenant)
		if err != nil {
			return authority.Digest{}, err
		}
		for rows.Next() {
			var r governingRow
			if err = rows.Scan(&r.ID, &r.Revoked); err != nil {
				rows.Close()
				return authority.Digest{}, err
			}
			*spec.dst = append(*spec.dst, r)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			return authority.Digest{}, err
		}
		rows.Close()
	}
	invRows, err := q.Query(ctx, `SELECT grant_table,grant_id::text,recovery_id,reason FROM synthetic_grant_invalidations WHERE tenant_id=$1 ORDER BY grant_table,grant_id,recovery_id,reason`, tenant)
	if err != nil {
		return authority.Digest{}, err
	}
	var invalidations []governingInvalidation
	for invRows.Next() {
		var v governingInvalidation
		if err = invRows.Scan(&v.Table, &v.Grant, &v.Recovery, &v.Reason); err != nil {
			invRows.Close()
			return authority.Digest{}, err
		}
		invalidations = append(invalidations, v)
	}
	if err = invRows.Err(); err != nil {
		invRows.Close()
		return authority.Digest{}, err
	}
	invRows.Close()
	users, err := readEpochs(ctx, q, `SELECT id::text,protected_membership_epoch::text,'' FROM users WHERE tenant_id=$1 ORDER BY id`, tenant)
	if err != nil {
		return authority.Digest{}, err
	}
	projects, err := readEpochs(ctx, q, `SELECT id::text,protected_membership_epoch::text,matter_id::text FROM projects WHERE tenant_id=$1 ORDER BY id`, tenant)
	if err != nil {
		return authority.Digest{}, err
	}
	// Defensive stable ordering is retained even if a driver/query implementation changes.
	sort.Slice(invalidations, func(i, j int) bool {
		a, b := invalidations[i], invalidations[j]
		if a.Table != b.Table {
			return a.Table < b.Table
		}
		if a.Grant != b.Grant {
			return a.Grant < b.Grant
		}
		if a.Recovery != b.Recovery {
			return a.Recovery < b.Recovery
		}
		return a.Reason < b.Reason
	})
	frame := struct {
		Domain, Tenant                  string
		Inspections, Memberships, Reads []governingRow
		Invalidations                   []governingInvalidation
		Users, Projects                 []governingEpoch
	}{"pp10-governing-v1", tenant, inspections, memberships, reads, invalidations, users, projects}
	b, err := json.Marshal(frame)
	if err != nil {
		return authority.Digest{}, err
	}
	return authority.Digest(sha256.Sum256(b)), nil
}
func readEpochs(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, sql, tenant string) ([]governingEpoch, error) {
	rows, err := q.Query(ctx, sql, tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []governingEpoch
	for rows.Next() {
		var e governingEpoch
		if err = rows.Scan(&e.ID, &e.Epoch, &e.Matter); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
