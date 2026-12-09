package records

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

// SyntheticMembership serves a disposable workspace projection. It does not
// use or modify ordinary project membership or confer inspection authority.
type SyntheticMembership struct{ inspection *SyntheticInspection }

func NewSyntheticMembershipStore(inspection *SyntheticInspection) *SyntheticMembership {
	return &SyntheticMembership{inspection: inspection}
}

type SyntheticMembershipIntent struct {
	Project   string `json:"project_id"`
	Matter    string `json:"matter_id"`
	Subject   string `json:"subject_id"`
	Operation string `json:"operation"`
	Purpose   string `json:"purpose"`
	Lifetime  int64  `json:"lifetime_seconds"`
}

type SyntheticMembershipRequest struct {
	ID     string `json:"request_id"`
	Digest string `json:"intent_digest"`
}

type SyntheticMembershipGrant struct {
	ID        string    `json:"grant_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type SyntheticWorkspaceDocument struct {
	Title string `json:"title"`
	Body  string `json:"body,omitempty"`
}

type membershipPolicy struct {
	project, matter            string
	sponsors, owners, revokers []string
	limit, epoch               int64
}

type membershipRequest struct {
	id, project, matter, proposer, subject, operation   string
	proposerEpoch, subjectEpoch, mappingEpoch, lifetime int64
	digest                                              []byte
}

type membershipGrant struct {
	SyntheticMembershipGrant
	approver      string
	approverEpoch int64
	revoked       bool
}

func (s *SyntheticMembership) transaction(ctx context.Context, p store.Principal, f func(context.Context, pgx.Tx, store.Principal) error) error {
	return s.inspection.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		var mode string
		if err := tx.QueryRow(ctx, `SELECT deployment_mode FROM instance WHERE singleton`).Scan(&mode); err != nil || mode != syntheticMembershipMode {
			return ErrSyntheticUnavailable
		}
		return f(ctx, tx, p)
	})
}

func membershipIDs(ids ...*string) bool {
	for _, id := range ids {
		canonical, ok := store.CanonicalID(*id)
		if !ok {
			return false
		}
		*id = canonical
	}
	return true
}

func membershipOperation(op string) bool { return op == "read" || op == "summary" }

func loadMembershipPolicy(ctx context.Context, tx pgx.Tx, tenant, project, matter string) (membershipPolicy, error) {
	p := membershipPolicy{project: project, matter: matter}
	err := tx.QueryRow(ctx, `SELECT s.sponsors::text[],s.owners::text[],s.revokers::text[],s.max_seconds,p.protected_membership_epoch
 FROM synthetic_membership_policies s JOIN projects p ON p.tenant_id=s.tenant_id AND p.id=s.project_id AND p.matter_id=s.matter_id
 WHERE s.tenant_id=$1 AND s.project_id=$2 AND s.matter_id=$3
 AND NOT EXISTS (SELECT 1 FROM unnest(s.sponsors||s.owners||s.revokers) AS appointed(id)
   WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.tenant_id=s.tenant_id AND u.id=appointed.id))`, tenant, project, matter).
		Scan(&p.sponsors, &p.owners, &p.revokers, &p.limit, &p.epoch)
	return p, membershipMissing(err)
}

func membershipMissing(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func membershipUnexpired(ctx context.Context, tx pgx.Tx, expiresAt time.Time) (bool, error) {
	var live bool
	err := tx.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, expiresAt).Scan(&live)
	return live, err
}

func membershipEpoch(ctx context.Context, tx pgx.Tx, tenant, actor string) (int64, error) {
	var epoch int64
	err := tx.QueryRow(ctx, `SELECT protected_membership_epoch FROM users WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, tenant, actor).Scan(&epoch)
	return epoch, membershipMissing(err)
}

func membershipEpochMatches(ctx context.Context, tx pgx.Tx, tenant, actor string, expected int64) (bool, error) {
	epoch, err := membershipEpoch(ctx, tx, tenant, actor)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return epoch == expected, err
}

func (r membershipRequest) current(ctx context.Context, tx pgx.Tx, tenant string, p membershipPolicy) (bool, error) {
	if r.mappingEpoch != p.epoch || !slices.Contains(p.sponsors, r.proposer) || r.lifetime > p.limit {
		return false, nil
	}
	for _, bind := range []struct {
		id    string
		epoch int64
	}{{r.proposer, r.proposerEpoch}, {r.subject, r.subjectEpoch}} {
		ok, err := membershipEpochMatches(ctx, tx, tenant, bind.id, bind.epoch)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func lookupMembership(ctx context.Context, tx pgx.Tx, tenant, id string, byGrant bool) (membershipRequest, membershipGrant, error) {
	var r membershipRequest
	var g membershipGrant
	// Both lookups constrain tenant before selecting the immutable request.
	const fields = `r.id::text,r.project_id::text,r.matter_id::text,r.proposer_id::text,r.subject_id::text,r.operation,r.proposer_epoch,r.subject_epoch,r.mapping_epoch,r.lifetime_seconds,r.intent_digest`
	args := []any{&r.id, &r.project, &r.matter, &r.proposer, &r.subject, &r.operation, &r.proposerEpoch, &r.subjectEpoch, &r.mappingEpoch, &r.lifetime, &r.digest}
	if byGrant {
		err := tx.QueryRow(ctx, `SELECT `+fields+`,g.id::text,g.approver_id::text,g.approver_epoch,g.expires_at,g.revoked_at IS NOT NULL
    FROM synthetic_membership_grants g JOIN synthetic_membership_requests r ON r.tenant_id=g.tenant_id AND r.id=g.request_id
    WHERE g.tenant_id=$1 AND g.id=$2`, tenant, id).Scan(append(args, &g.ID, &g.approver, &g.approverEpoch, &g.ExpiresAt, &g.revoked)...)
		return r, g, membershipMissing(err)
	}
	if err := tx.QueryRow(ctx, `SELECT `+fields+` FROM synthetic_membership_requests r WHERE r.tenant_id=$1 AND r.id=$2`, tenant, id).Scan(args...); err != nil {
		return r, g, membershipMissing(err)
	}
	err := tx.QueryRow(ctx, `SELECT id::text,approver_id::text,approver_epoch,expires_at,revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2`, tenant, id).
		Scan(&g.ID, &g.approver, &g.approverEpoch, &g.ExpiresAt, &g.revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return r, g, err
}

func membershipAudit(ctx context.Context, tx pgx.Tx, p store.Principal, scope membershipPolicy, action, outcome string, reason, req, grant *string, digest []byte) error {
	// Test-only fault seam (inert in production): "insert" fails the audit
	// write, "commit" lets the write succeed but fails the turn, and
	// "suppressed" drops the row silently (Q-14).
	if MembershipAuditFault != nil {
		switch MembershipAuditFault() {
		case "insert":
			return ErrSyntheticUnavailable
		case "suppressed":
			return nil
		}
	}
	written, err := tx.Exec(ctx, `INSERT INTO synthetic_membership_audit
 (tenant_id,project_id,matter_id,actor_id,action,outcome,reason,request_id,grant_id,intent_digest)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, p.TenantID, scope.project, scope.matter, p.UserID, action, outcome, reason, req, grant, digest)
	if err != nil || written.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	if MembershipAuditFault != nil && MembershipAuditFault() == "commit" {
		// The row is written but the turn fails: the rollback leaves no
		// durable allow (Q-14).
		return ErrSyntheticUnavailable
	}
	return nil
}

func membershipAllow(ctx context.Context, tx pgx.Tx, p store.Principal, scope membershipPolicy, action string, r membershipRequest, grant *string) error {
	return membershipAudit(ctx, tx, p, scope, action, "allow", nil, &r.id, grant, r.digest)
}

// The caller's relationship to an authoritative scope must already be known.
// No target identifiers or request fields are recorded on refusal.
// MembershipAuditFault is a test-only seam for the audit fault rows.
// Production never sets it.
var MembershipAuditFault func() string

func membershipRefuse(ctx context.Context, tx pgx.Tx, p store.Principal, scope membershipPolicy, action, reason string) error {
	outcome, response := "deny", ErrNotFound
	if reason == "fixture_unavailable" {
		outcome, response = "unknown", ErrSyntheticUnavailable
	}
	if err := membershipAudit(ctx, tx, p, scope, action, outcome, &reason, nil, nil, nil); err != nil {
		return err
	}
	return syntheticAuditedRefusal{response}
}

func (s *SyntheticMembership) Request(ctx context.Context, p store.Principal, in SyntheticMembershipIntent) (SyntheticMembershipRequest, error) {
	in.Purpose = strings.TrimSpace(in.Purpose)
	if !membershipIDs(&in.Project, &in.Matter, &in.Subject) || !membershipOperation(in.Operation) || len(in.Purpose) < 1 || len(in.Purpose) > 256 || strings.ContainsRune(in.Purpose, 0) || in.Lifetime < 1 {
		return SyntheticMembershipRequest{}, ErrNotFound
	}
	var out SyntheticMembershipRequest
	err := s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		scope, err := loadMembershipPolicy(ctx, tx, p.TenantID, in.Project, in.Matter)
		if err != nil {
			return err
		}
		if !slices.Contains(scope.sponsors, p.UserID) {
			return ErrNotFound
		}
		if in.Lifetime > scope.limit {
			return membershipRefuse(ctx, tx, p, scope, "request", "scope")
		}
		actorEpoch, err := membershipEpoch(ctx, tx, p.TenantID, p.UserID)
		if err != nil {
			return err
		}
		subjectEpoch, err := membershipEpoch(ctx, tx, p.TenantID, in.Subject)
		if errors.Is(err, ErrNotFound) {
			return membershipRefuse(ctx, tx, p, scope, "request", "authority")
		}
		if err != nil {
			return err
		}
		// The digest commits exact canonical scope, actor bindings and the versions
		// that authorized it. A request ID additionally binds approval to this row.
		encoded, err := json.Marshal([]any{"synthetic-membership-v1", p.TenantID, p.UserID, actorEpoch, subjectEpoch, scope.epoch, in})
		if err != nil {
			return err
		}
		d := sha256.Sum256(encoded)
		r := membershipRequest{digest: d[:]}
		if err = tx.QueryRow(ctx, `INSERT INTO synthetic_membership_requests
    (tenant_id,project_id,matter_id,proposer_id,proposer_epoch,subject_id,subject_epoch,mapping_epoch,operation,purpose,lifetime_seconds,intent_digest)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text`, p.TenantID, in.Project, in.Matter, p.UserID, actorEpoch, in.Subject, subjectEpoch, scope.epoch, in.Operation, in.Purpose, in.Lifetime, d[:]).Scan(&r.id); err != nil {
			return err
		}
		out = SyntheticMembershipRequest{ID: r.id, Digest: hex.EncodeToString(d[:])}
		return membershipAllow(ctx, tx, p, scope, "request", r, nil)
	})
	if err != nil {
		return SyntheticMembershipRequest{}, err
	}
	return out, nil
}

func (s *SyntheticMembership) Approve(ctx context.Context, p store.Principal, id, digest string) (SyntheticMembershipGrant, error) {
	if !membershipIDs(&id) || len(digest) != sha256.Size*2 {
		return SyntheticMembershipGrant{}, ErrNotFound
	}
	presented, err := hex.DecodeString(digest)
	if err != nil {
		return SyntheticMembershipGrant{}, ErrNotFound
	}
	var out SyntheticMembershipGrant
	if s.inspection.gate != nil {
		var boundID string
		if terr := s.inspection.transition(ctx, p, authorityPlan{
			kind: "approve", grantTable: "synthetic_membership_grants", actorID: p.UserID,
			bindGrantID: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, error) {
				err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT id FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2), gen_random_uuid())::text`, p.TenantID, id).Scan(&boundID)
				return boundID, err
			},
			op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
				if err := s.approveOp(ctx, tx, p, id, presented, boundID, &out); err != nil {
					return err
				}
				if out.ID != boundID {
					return ErrSyntheticUnavailable
				}
				return nil
			},
			afterRow: func(ctx context.Context, p store.Principal) (string, string) {
				var grantID string
				if err := s.inspection.service.Store.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2`,
					p.TenantID, id).Scan(&grantID); err != nil {
					return "synthetic_membership_grants", ""
				}
				return "synthetic_membership_grants", grantID
			},
		}); terr != nil {
			return SyntheticMembershipGrant{}, terr
		}
		return out, nil
	}
	err = s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.approveOp(ctx, tx, p, id, presented, "", &out)
	})
	if err != nil {
		return SyntheticMembershipGrant{}, err
	}
	return out, nil
}

// approveOp is the shared approve body used by both paths.
func (s *SyntheticMembership) approveOp(ctx context.Context, tx pgx.Tx, p store.Principal, id string, presented []byte, boundID string, out *SyntheticMembershipGrant) error {
	r, g, err := lookupMembership(ctx, tx, p.TenantID, id, false)
	if err != nil {
		return err
	}
	scope, err := loadMembershipPolicy(ctx, tx, p.TenantID, r.project, r.matter)
	if err != nil {
		return err
	}
	if p.UserID == r.proposer || p.UserID == r.subject {
		return membershipRefuse(ctx, tx, p, scope, "approve", "independence")
	}
	if !slices.Contains(scope.owners, p.UserID) {
		return ErrNotFound
	}
	if !bytes.Equal(presented, r.digest) {
		return membershipRefuse(ctx, tx, p, scope, "approve", "intent")
	}
	current, err := r.current(ctx, tx, p.TenantID, scope)
	if err != nil {
		return err
	}
	if !current {
		return membershipRefuse(ctx, tx, p, scope, "approve", "stale")
	}
	epoch, err := membershipEpoch(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return err
	}
	if g.ID != "" {
		if g.approver != p.UserID {
			return membershipRefuse(ctx, tx, p, scope, "approve", "authority")
		}
		if g.revoked || g.approverEpoch != epoch {
			return membershipRefuse(ctx, tx, p, scope, "approve", "revoked")
		}
		live, err := membershipUnexpired(ctx, tx, g.ExpiresAt)
		if err != nil {
			return err
		}
		if !live {
			return membershipRefuse(ctx, tx, p, scope, "approve", "expired")
		}
		*out = g.SyntheticMembershipGrant
		return nil
	}
	if err = tx.QueryRow(ctx, `WITH decision AS (SELECT clock_timestamp() AS at)
    INSERT INTO synthetic_membership_grants(id,tenant_id,request_id,proposer_id,subject_id,approver_id,approver_epoch,approved_at,expires_at)
    SELECT COALESCE(NULLIF($8,'')::uuid, gen_random_uuid()),$1,$2,$3,$4,$5,$6,at,at+$7*interval '1 second' FROM decision RETURNING id::text,expires_at`, p.TenantID, id, r.proposer, r.subject, p.UserID, epoch, r.lifetime, boundID).
		Scan(&out.ID, &out.ExpiresAt); err != nil {
		return err
	}
	return membershipAllow(ctx, tx, p, scope, "approve", r, &out.ID)
}

func (s *SyntheticMembership) Revoke(ctx context.Context, p store.Principal, id string) error {
	if !membershipIDs(&id) {
		return ErrNotFound
	}
	if s.inspection.gate != nil {
		return s.inspection.transition(ctx, p, authorityPlan{
			kind: "revoke", grantTable: "synthetic_membership_grants", grantID: id, actorID: p.UserID,
			op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
				return s.revokeOp(ctx, tx, p, id)
			},
			beforeRow: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, string) {
				return "synthetic_membership_grants", id
			},
			afterRow: func(ctx context.Context, p store.Principal) (string, string) {
				return "synthetic_membership_grants", id
			},
		})
	}
	return s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.revokeOp(ctx, tx, p, id)
	})
}

// revokeOp is the shared revoke body used by both paths.
func (s *SyntheticMembership) revokeOp(ctx context.Context, tx pgx.Tx, p store.Principal, id string) error {
	r, g, err := lookupMembership(ctx, tx, p.TenantID, id, true)
	if err != nil {
		return err
	}
	scope, err := loadMembershipPolicy(ctx, tx, p.TenantID, r.project, r.matter)
	if err != nil {
		return err
	}
	owner := slices.Contains(scope.owners, p.UserID)
	var admin bool
	if !owner && slices.Contains(scope.revokers, p.UserID) {
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='tenant_admin')`, p.TenantID, p.UserID).Scan(&admin); err != nil {
			return err
		}
	}
	if !owner && !admin {
		if p.UserID == r.proposer || p.UserID == r.subject || slices.Contains(scope.revokers, p.UserID) {
			return membershipRefuse(ctx, tx, p, scope, "revoke", "authority")
		}
		return ErrNotFound
	}
	if g.revoked {
		return nil
	}
	updated, err := tx.Exec(ctx, `UPDATE synthetic_membership_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, p.TenantID, id)
	if err != nil || updated.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	return membershipAllow(ctx, tx, p, scope, "revoke", r, &id)
}

func (s *SyntheticMembership) Workspace(ctx context.Context, p store.Principal, project, id, op string) (SyntheticWorkspaceDocument, error) {
	if !membershipIDs(&project, &id) || !membershipOperation(op) {
		return SyntheticWorkspaceDocument{}, ErrNotFound
	}
	var doc SyntheticWorkspaceDocument
	err := s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		r, g, err := lookupMembership(ctx, tx, p.TenantID, id, true)
		if err != nil {
			return err
		}
		if p.UserID != r.subject || project != r.project {
			return ErrNotFound
		}
		scope, err := loadMembershipPolicy(ctx, tx, p.TenantID, project, r.matter)
		if err != nil {
			return err
		}
		if r.operation != op {
			return membershipRefuse(ctx, tx, p, scope, "use", "scope")
		}
		if g.revoked {
			return membershipRefuse(ctx, tx, p, scope, "use", "revoked")
		}
		// A recovery invalidation makes the grant stale (R6, D-3):
		// conservatively refused even though revoked_at is unset.
		var invalidated bool
		if err := tx.QueryRow(ctx, `SELECT true FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_membership_grants' AND grant_id=$2`, p.TenantID, id).Scan(&invalidated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if invalidated {
			return membershipRefuse(ctx, tx, p, scope, "use", "stale")
		}
		current, err := r.current(ctx, tx, p.TenantID, scope)
		if err != nil {
			return err
		}
		owner, err := membershipEpochMatches(ctx, tx, p.TenantID, g.approver, g.approverEpoch)
		if err != nil {
			return err
		}
		if !current || !owner || !slices.Contains(scope.owners, g.approver) {
			return membershipRefuse(ctx, tx, p, scope, "use", "stale")
		}
		live, err := membershipUnexpired(ctx, tx, g.ExpiresAt)
		if err != nil {
			return err
		}
		if !live {
			return membershipRefuse(ctx, tx, p, scope, "use", "expired")
		}
		if err = tx.QueryRow(ctx, `SELECT title,CASE WHEN $4='read' THEN body ELSE '' END FROM synthetic_membership_documents
    WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3`, p.TenantID, project, r.matter, op).Scan(&doc.Title, &doc.Body); errors.Is(err, pgx.ErrNoRows) {
			return membershipRefuse(ctx, tx, p, scope, "use", "fixture_unavailable")
		} else if err != nil {
			return err
		}
		if err := membershipAllow(ctx, tx, p, scope, "use", r, &id); err != nil {
			return err
		}
		// Fail without bytes or an allow receipt if the audit wait consumed the
		// remaining lifetime. Revocation stays fenced through the actual commit.
		live, err = membershipUnexpired(ctx, tx, g.ExpiresAt)
		if err != nil || !live {
			return ErrSyntheticUnavailable
		}
		return nil
	})
	if err != nil {
		return SyntheticWorkspaceDocument{}, err
	}
	return doc, nil
}
