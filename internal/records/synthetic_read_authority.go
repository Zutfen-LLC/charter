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
	"unicode/utf8"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

const (
	ProjectionLifecycle = "lifecycle"
	ProjectionAudit     = "audit"
)

type SyntheticReadIntent struct {
	Project    string `json:"project_id"`
	Matter     string `json:"matter_id"`
	Reader     string `json:"reader_id"`
	Projection string `json:"projection"`
	Purpose    string `json:"purpose"`
	Lifetime   int64  `json:"lifetime_seconds"`
}

type SyntheticReadRequest struct {
	ID     string `json:"request_id"`
	Digest string `json:"intent_digest"`
}

type SyntheticReadGrant struct {
	ID        string    `json:"grant_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type readPolicy struct {
	sponsors, owners, revokers []string
	limit, mapping             int64
}

type readIntent struct {
	id, project, matter, sponsor, reader, projection string
	sponsorEpoch, readerEpoch, mapping, lifetime     int64
	digest                                           []byte
}

type readGrant struct {
	SyntheticReadGrant
	owner      string
	ownerEpoch int64
	revoked    bool
}

func validProjection(p string) bool { return p == ProjectionLifecycle || p == ProjectionAudit }

func loadReadPolicy(ctx context.Context, tx pgx.Tx, tenant, project, matter string) (readPolicy, error) {
	var scope readPolicy
	// The sources are keyed by tenant/matter. Refuse an unresolved or ambiguous
	// project mapping rather than choosing one of multiple possible projects.
	err := tx.QueryRow(ctx, `SELECT s.sponsors::text[],s.owners::text[],s.revokers::text[],s.max_seconds,p.protected_membership_epoch
 FROM synthetic_read_policies s JOIN projects p ON p.tenant_id=s.tenant_id AND p.id=s.project_id AND p.matter_id=s.matter_id
 WHERE s.tenant_id=$1 AND s.project_id=$2 AND s.matter_id=$3
 AND NOT EXISTS (SELECT 1 FROM projects x WHERE x.tenant_id=s.tenant_id AND x.matter_id=s.matter_id AND x.id<>s.project_id)
 AND NOT EXISTS (SELECT 1 FROM unnest(s.sponsors||s.owners||s.revokers) AS appointed(id)
   WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.tenant_id=s.tenant_id AND u.id=appointed.id))`, tenant, project, matter).
		Scan(&scope.sponsors, &scope.owners, &scope.revokers, &scope.limit, &scope.mapping)
	return scope, membershipMissing(err)
}

func findReadIntent(ctx context.Context, tx pgx.Tx, tenant, id string, byGrant bool) (readIntent, readGrant, error) {
	var r readIntent
	var g readGrant
	selector := "r.id=$2"
	if byGrant {
		selector = "g.id=$2"
	}
	err := tx.QueryRow(ctx, `SELECT r.id::text,r.project_id::text,r.matter_id::text,r.sponsor_id::text,r.reader_id::text,
 r.projection,r.sponsor_epoch,r.reader_epoch,r.mapping_epoch,r.lifetime_seconds,r.intent_digest,
 coalesce(g.id::text,''),coalesce(g.owner_id::text,''),coalesce(g.owner_epoch,0),coalesce(g.expires_at,'epoch'),g.revoked_at IS NOT NULL
 FROM synthetic_read_requests r LEFT JOIN synthetic_read_grants g ON g.tenant_id=r.tenant_id AND g.request_id=r.id
 WHERE r.tenant_id=$1 AND `+selector, tenant, id).
		Scan(&r.id, &r.project, &r.matter, &r.sponsor, &r.reader, &r.projection, &r.sponsorEpoch, &r.readerEpoch, &r.mapping, &r.lifetime,
			&r.digest, &g.ID, &g.owner, &g.ownerEpoch, &g.ExpiresAt, &g.revoked)
	return r, g, membershipMissing(err)
}

func (r readIntent) stale(ctx context.Context, tx pgx.Tx, tenant string, scope readPolicy) (bool, error) {
	if r.mapping != scope.mapping || r.lifetime > scope.limit || !slices.Contains(scope.sponsors, r.sponsor) {
		return true, nil
	}
	sponsor, err := membershipEpochMatches(ctx, tx, tenant, r.sponsor, r.sponsorEpoch)
	if err != nil || !sponsor {
		return !sponsor, err
	}
	reader, err := membershipEpochMatches(ctx, tx, tenant, r.reader, r.readerEpoch)
	return !reader, err
}

func (r readIntent) audit(ctx context.Context, tx pgx.Tx, p store.Principal, action, reason string, grant *string) error {
	outcome := "allow"
	var req, refusal *string
	var digest []byte
	if reason == "" {
		req, digest = &r.id, r.digest
	} else {
		outcome, refusal, grant = "deny", &reason, nil
	}
	wrote, err := tx.Exec(ctx, `INSERT INTO synthetic_read_decisions
 (tenant_id,project_id,matter_id,actor_id,projection,action,outcome,reason_class,request_id,grant_id,intent_digest)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, p.TenantID, r.project, r.matter, p.UserID, r.projection, action, outcome, refusal, req, grant, digest)
	if err != nil || wrote.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	if refusal != nil {
		return syntheticAuditedRefusal{ErrNotFound}
	}
	return nil
}

func (s *SyntheticProtectedReads) Request(ctx context.Context, p store.Principal, in SyntheticReadIntent) (SyntheticReadRequest, error) {
	in.Purpose = strings.TrimSpace(in.Purpose)
	if !membershipIDs(&in.Project, &in.Matter, &in.Reader) || !validProjection(in.Projection) ||
		in.Lifetime < 1 || len(in.Purpose) < 1 || len(in.Purpose) > 256 || strings.ContainsRune(in.Purpose, 0) || !utf8.ValidString(in.Purpose) {
		return SyntheticReadRequest{}, ErrNotFound
	}
	var out SyntheticReadRequest
	err := s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		scope, err := loadReadPolicy(ctx, tx, p.TenantID, in.Project, in.Matter)
		if err != nil {
			return err
		}
		if !slices.Contains(scope.sponsors, p.UserID) {
			return ErrNotFound
		}
		r := readIntent{project: in.Project, matter: in.Matter, projection: in.Projection}
		if in.Lifetime > scope.limit {
			return r.audit(ctx, tx, p, "request", "scope", nil)
		}
		sponsorEpoch, err := membershipEpoch(ctx, tx, p.TenantID, p.UserID)
		if err != nil {
			return err
		}
		readerEpoch, err := membershipEpoch(ctx, tx, p.TenantID, in.Reader)
		if errors.Is(err, ErrNotFound) {
			return r.audit(ctx, tx, p, "request", "authority", nil)
		}
		if err != nil {
			return err
		}
		encoded, err := json.Marshal([]any{"synthetic-protected-read-v1", p.TenantID, p.UserID, sponsorEpoch, readerEpoch, scope.mapping, in})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(encoded)
		r.digest = digest[:]
		err = tx.QueryRow(ctx, `INSERT INTO synthetic_read_requests
 (tenant_id,project_id,matter_id,sponsor_id,sponsor_epoch,reader_id,reader_epoch,mapping_epoch,projection,purpose,lifetime_seconds,intent_digest)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text`, p.TenantID, in.Project, in.Matter, p.UserID,
			sponsorEpoch, in.Reader, readerEpoch, scope.mapping, in.Projection, in.Purpose, in.Lifetime, r.digest).Scan(&r.id)
		if err != nil {
			return err
		}
		out = SyntheticReadRequest{ID: r.id, Digest: hex.EncodeToString(r.digest)}
		return r.audit(ctx, tx, p, "request", "", nil)
	})
	if err != nil {
		return SyntheticReadRequest{}, err
	}
	return out, nil
}

func (s *SyntheticProtectedReads) Approve(ctx context.Context, p store.Principal, id, digest string) (SyntheticReadGrant, error) {
	if !membershipIDs(&id) || len(digest) != sha256.Size*2 {
		return SyntheticReadGrant{}, ErrNotFound
	}
	presented, err := hex.DecodeString(digest)
	if err != nil {
		return SyntheticReadGrant{}, ErrNotFound
	}
	var out SyntheticReadGrant
	if s.fixture.inspection.gate != nil {
		var boundID string
		// Four-phase authority transition (§7.1). The grant populated by
		// the inner approve op is the response: discarding it would return
		// a zero-valued grant to the caller (the gated path must match the
		// ordinary path's result contract).
		if terr := s.fixture.inspection.transition(ctx, p, authorityPlan{
			kind: "approve", grantTable: "synthetic_read_grants", actorID: p.UserID,
			bindGrantID: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, error) {
				err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT id FROM synthetic_read_grants WHERE tenant_id=$1 AND request_id=$2), gen_random_uuid())::text`, p.TenantID, id).Scan(&boundID)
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
				if err := s.fixture.inspection.service.Store.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_read_grants WHERE tenant_id=$1 AND request_id=$2`,
					p.TenantID, id).Scan(&grantID); err != nil {
					return "synthetic_read_grants", ""
				}
				return "synthetic_read_grants", grantID
			},
		}); terr != nil {
			return SyntheticReadGrant{}, terr
		}
		return out, nil
	}
	err = s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.approveOp(ctx, tx, p, id, presented, "", &out)
	})
	if err != nil {
		return SyntheticReadGrant{}, err
	}
	return out, nil
}

// approveOp is the shared approve body (governance checks, mutation and
// audit) used by both the ordinary path and the gated transition.
func (s *SyntheticProtectedReads) approveOp(ctx context.Context, tx pgx.Tx, p store.Principal, id string, presented []byte, boundID string, out *SyntheticReadGrant) error {
	r, g, err := findReadIntent(ctx, tx, p.TenantID, id, false)
	if err != nil {
		return err
	}
	scope, err := loadReadPolicy(ctx, tx, p.TenantID, r.project, r.matter)
	if err != nil {
		return err
	}
	if r.sponsor == p.UserID || r.reader == p.UserID {
		return r.audit(ctx, tx, p, "approve", "independence", nil)
	}
	if !slices.Contains(scope.owners, p.UserID) {
		return ErrNotFound
	}
	if !bytes.Equal(presented, r.digest) {
		return r.audit(ctx, tx, p, "approve", "intent", nil)
	}
	stale, err := r.stale(ctx, tx, p.TenantID, scope)
	if err != nil {
		return err
	}
	if stale {
		return r.audit(ctx, tx, p, "approve", "stale", nil)
	}
	epoch, err := membershipEpoch(ctx, tx, p.TenantID, p.UserID)
	if err != nil {
		return err
	}
	if g.ID != "" {
		if g.owner != p.UserID {
			return r.audit(ctx, tx, p, "approve", "authority", nil)
		}
		if g.revoked || g.ownerEpoch != epoch {
			return r.audit(ctx, tx, p, "approve", "revoked", nil)
		}
		live, err := membershipUnexpired(ctx, tx, g.ExpiresAt)
		if err != nil {
			return err
		}
		if !live {
			return r.audit(ctx, tx, p, "approve", "expired", nil)
		}
		*out = g.SyntheticReadGrant
		return nil
	}
	err = tx.QueryRow(ctx, `WITH decision AS (SELECT clock_timestamp() AS at)
 INSERT INTO synthetic_read_grants(id,tenant_id,request_id,sponsor_id,reader_id,owner_id,owner_epoch,approved_at,expires_at)
 SELECT COALESCE(NULLIF($8,'')::uuid,gen_random_uuid()),$1,$2,$3,$4,$5,$6,at,at+$7*interval '1 second' FROM decision RETURNING id::text,expires_at`, p.TenantID, r.id, r.sponsor, r.reader, p.UserID, epoch, r.lifetime, boundID).
		Scan(&out.ID, &out.ExpiresAt)
	if err != nil {
		return err
	}
	if err = r.audit(ctx, tx, p, "approve", "", &out.ID); err != nil {
		return err
	}
	return readReleaseLive(ctx, tx, out.ExpiresAt)
}

func (s *SyntheticProtectedReads) Revoke(ctx context.Context, p store.Principal, id string) error {
	if !membershipIDs(&id) {
		return ErrNotFound
	}
	if s.fixture.inspection.gate != nil {
		return s.fixture.inspection.transition(ctx, p, authorityPlan{
			kind: "revoke", grantTable: "synthetic_read_grants", grantID: id, actorID: p.UserID,
			op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
				return s.revokeOp(ctx, tx, p, id)
			},
			beforeRow: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, string) {
				return "synthetic_read_grants", id
			},
			afterRow: func(ctx context.Context, p store.Principal) (string, string) {
				return "synthetic_read_grants", id
			},
		})
	}
	return s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.revokeOp(ctx, tx, p, id)
	})
}

// revokeOp is the shared revoke body used by both paths.
func (s *SyntheticProtectedReads) revokeOp(ctx context.Context, tx pgx.Tx, p store.Principal, id string) error {
	r, g, err := findReadIntent(ctx, tx, p.TenantID, id, true)
	if err != nil {
		return err
	}
	scope, err := loadReadPolicy(ctx, tx, p.TenantID, r.project, r.matter)
	if err != nil {
		return err
	}
	owner := slices.Contains(scope.owners, p.UserID)
	var admin bool
	if !owner && slices.Contains(scope.revokers, p.UserID) {
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='tenant_admin')`, p.TenantID, p.UserID).Scan(&admin); err != nil {
			return err
		}
	}
	if !owner && !admin {
		if r.sponsor == p.UserID || r.reader == p.UserID || slices.Contains(scope.revokers, p.UserID) {
			return r.audit(ctx, tx, p, "revoke", "authority", nil)
		}
		return ErrNotFound
	}
	if g.revoked {
		return nil
	}
	wrote, err := tx.Exec(ctx, `UPDATE synthetic_read_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, p.TenantID, g.ID)
	if err != nil || wrote.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	return r.audit(ctx, tx, p, "revoke", "", &g.ID)
}
