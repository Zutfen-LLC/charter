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

type SyntheticRequest struct {
	SyntheticSelection
	Reviewer string `json:"reviewer_id"`
	Purpose  string `json:"purpose"`
}

type SyntheticRequestResult struct {
	ID         string `json:"request_id,omitempty"`
	Digest     string `json:"selection_digest,omitempty"`
	Escalation string `json:"escalation,omitempty"`
}

type SyntheticGrant struct {
	ID      string    `json:"grant_id"`
	Expires time.Time `json:"expires_at"`
}

type syntheticRequest struct {
	SyntheticSelection
	id, sponsor, reviewer string
	purpose               string
	epoch, revision       int64
	digest                []byte
	grant, approver       *string
	expires, revoked      *time.Time
}

func readSyntheticRequest(ctx context.Context, tx pgx.Tx, tenant, id string, isGrant bool) (syntheticRequest, error) {
	var r syntheticRequest
	err := tx.QueryRow(ctx, `SELECT id::text,matter_id::text,project_id::text,turn_id::text,hold_id::text,scope_epoch,
		sponsor_id::text,reviewer_id::text,purpose,policy_revision,selection_digest,grant_id::text,approver_id::text,expires_at,revoked_at
		FROM synthetic_inspection_requests WHERE tenant_id=$1 AND
		(CASE WHEN $3::boolean THEN grant_id ELSE id END)=$2`, tenant, id, isGrant).
		Scan(&r.id, &r.Matter, &r.Project, &r.Turn, &r.Hold, &r.epoch, &r.sponsor, &r.reviewer, &r.purpose, &r.revision, &r.digest, &r.grant, &r.approver, &r.expires, &r.revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func syntheticIntentDigest(sponsor, reviewer, purpose string, digest []byte) []byte {
	// Only strings and a byte slice: this fixed JSON frame cannot fail to encode.
	encoded, _ := json.Marshal([]string{"pp10-inspection-intent-v1", sponsor, reviewer, purpose, hex.EncodeToString(digest)})
	hash := sha256.Sum256(encoded)
	return hash[:]
}

func validSyntheticID(id string) bool {
	canonical, ok := store.CanonicalID(id)
	return ok && canonical == id
}

func (s *SyntheticInspection) Request(ctx context.Context, actor store.Principal, in SyntheticRequest) (SyntheticRequestResult, error) {
	if !in.SyntheticSelection.valid() || !validSyntheticID(in.Reviewer) || strings.TrimSpace(in.Purpose) == "" ||
		len(in.Purpose) > 500 || !utf8.ValidString(in.Purpose) || strings.ContainsRune(in.Purpose, '\x00') {
		return SyntheticRequestResult{}, ErrNotFound
	}
	var result SyntheticRequestResult
	err := s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		officer, err := syntheticSponsor(ctx, tx, p.TenantID, in.Matter, p.UserID)
		if err != nil || !officer {
			return errOrSyntheticDeny(err)
		}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, in.Matter)
		if err != nil {
			return err
		}
		if cfg.Project != in.Project || !slices.Contains(cfg.Reviewers, in.Reviewer) {
			return ErrNotFound
		}
		active, err := syntheticActive(ctx, tx, p.TenantID, in.Reviewer)
		if err != nil || !active {
			return errOrSyntheticDeny(err)
		}
		eligible := false
		for _, id := range cfg.Approvers {
			if id == p.UserID || id == in.Reviewer {
				continue
			}
			active, err := syntheticActive(ctx, tx, p.TenantID, id)
			if err != nil {
				return err
			}
			if active {
				eligible = true
				break
			}
		}
		if !eligible {
			// Show only the already-authorized matter's configured route. Do not
			// consult or distinguish the caller-supplied turn/hold in this branch.
			result.Escalation = cfg.Escalation
			if result.Escalation == "" {
				result.Escalation = "no_coverage"
			}
			return syntheticAudit(ctx, tx, p, in.Matter, "request", "deny", nil, nil, nil, &cfg.Revision, nil)
		}
		_, digest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, in.SyntheticSelection)
		if err != nil {
			return err
		}
		digest = syntheticIntentDigest(p.UserID, in.Reviewer, in.Purpose, digest)
		if err := tx.QueryRow(ctx, `INSERT INTO synthetic_inspection_requests
			(tenant_id,project_id,matter_id,turn_id,hold_id,scope_epoch,sponsor_id,reviewer_id,purpose,selection_digest,policy_revision)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id::text`,
			p.TenantID, in.Project, in.Matter, in.Turn, in.Hold, epoch, p.UserID, in.Reviewer, in.Purpose, digest, cfg.Revision).Scan(&result.ID); err != nil {
			return err
		}
		result.Digest = hex.EncodeToString(digest)
		return syntheticAudit(ctx, tx, p, in.Matter, "request", "allow", &result.ID, nil, nil, &cfg.Revision, digest)
	})
	if err != nil {
		return SyntheticRequestResult{}, err
	}
	return result, nil
}

func (s *SyntheticInspection) Approve(ctx context.Context, actor store.Principal, id, expectedDigest string) (SyntheticGrant, error) {
	digest, err := hex.DecodeString(expectedDigest)
	if !validSyntheticID(id) || err != nil || len(digest) != 32 {
		return SyntheticGrant{}, ErrNotFound
	}
	var grant SyntheticGrant
	err = s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		r, err := readSyntheticRequest(ctx, tx, p.TenantID, id, false)
		if err != nil || r.grant != nil || r.revoked != nil || r.sponsor == p.UserID || r.reviewer == p.UserID || !bytes.Equal(r.digest, digest) {
			return errOrSyntheticDeny(err)
		}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
		if err != nil || cfg.Project != r.Project || cfg.Revision != r.revision || !slices.Contains(cfg.Approvers, p.UserID) || !slices.Contains(cfg.Reviewers, r.reviewer) {
			return errOrSyntheticDeny(err)
		}
		sponsor, err := syntheticSponsor(ctx, tx, p.TenantID, r.Matter, r.sponsor)
		if err != nil || !sponsor {
			return errOrSyntheticDeny(err)
		}
		active, err := syntheticActive(ctx, tx, p.TenantID, r.reviewer)
		if err != nil || !active {
			return errOrSyntheticDeny(err)
		}
		current, currentDigest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, r.SyntheticSelection)
		if err != nil || epoch != r.epoch || !bytes.Equal(syntheticIntentDigest(r.sponsor, r.reviewer, r.purpose, currentDigest), digest) {
			return errOrSyntheticDeny(err)
		}
		err = tx.QueryRow(ctx, `WITH boundary AS MATERIALIZED (SELECT clock_timestamp() AS at)
			UPDATE synthetic_inspection_requests SET grant_id=gen_random_uuid(),approver_id=$3,approval_revision=$4,
			approved_at=boundary.at,expires_at=least(boundary.at+$5*interval '1 second',$6::timestamptz)
			FROM boundary WHERE tenant_id=$1 AND id=$2 AND boundary.at < $6::timestamptz
			RETURNING grant_id::text,expires_at`, p.TenantID, id, p.UserID, cfg.Revision, cfg.LifetimeSeconds, current.ValidUntil).
			Scan(&grant.ID, &grant.Expires)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return syntheticAudit(ctx, tx, p, r.Matter, "approve", "allow", &r.id, &grant.ID, &r.revision, &cfg.Revision, digest)
	})
	if err != nil {
		return SyntheticGrant{}, err
	}
	return grant, nil
}

func (s *SyntheticInspection) Revoke(ctx context.Context, actor store.Principal, grant string) error {
	if !validSyntheticID(grant) {
		return ErrNotFound
	}
	return s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		r, err := readSyntheticRequest(ctx, tx, p.TenantID, grant, true)
		if err != nil {
			return err
		}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
		if err != nil || cfg.Project != r.Project || (p.UserID != cfg.Editor && !slices.Contains(cfg.Approvers, p.UserID)) {
			return errOrSyntheticDeny(err)
		}
		if r.revoked != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE synthetic_inspection_requests SET revoked_at=clock_timestamp()
			WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, p.TenantID, r.id); err != nil {
			return err
		}
		return syntheticAudit(ctx, tx, p, r.Matter, "revoke", "allow", &r.id, &grant, nil, &cfg.Revision, r.digest)
	})
}

// Inspect returns only the already-buffered exact selection after the release
// audit commits. The audit is an authorization decision, not delivery proof.
func (s *SyntheticInspection) Inspect(ctx context.Context, actor store.Principal, grant string) ([]byte, error) {
	if !validSyntheticID(grant) {
		return nil, ErrNotFound
	}
	var payload []byte
	err := s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		r, err := readSyntheticRequest(ctx, tx, p.TenantID, grant, true)
		if err != nil || r.reviewer != p.UserID || r.revoked != nil || r.approver == nil || r.expires == nil {
			return errOrSyntheticDeny(err)
		}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
		if err != nil || cfg.Project != r.Project || !slices.Contains(cfg.Approvers, *r.approver) || !slices.Contains(cfg.Reviewers, p.UserID) {
			return errOrSyntheticDeny(err)
		}
		sponsor, err := syntheticSponsor(ctx, tx, p.TenantID, r.Matter, r.sponsor)
		if err != nil || !sponsor {
			return errOrSyntheticDeny(err)
		}
		active, err := syntheticActive(ctx, tx, p.TenantID, *r.approver)
		if err != nil || !active {
			return errOrSyntheticDeny(err)
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, r.expires).Scan(&live); err != nil || !live {
			return errOrSyntheticDeny(err)
		}
		set, evidenceDigest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, r.SyntheticSelection)
		digest := syntheticIntentDigest(r.sponsor, r.reviewer, r.purpose, evidenceDigest)
		if err != nil || epoch != r.epoch || !bytes.Equal(digest, r.digest) {
			return errOrSyntheticDeny(err)
		}
		// Use the database clock again at the final decision, after readback.
		written, err := tx.Exec(ctx, `INSERT INTO synthetic_inspection_audit
			(tenant_id,matter_id,actor_id,action,outcome,request_id,grant_id,policy_revision,selection_digest)
			SELECT $1,$2,$3,'use','allow',$4,$5,$6,$7 WHERE clock_timestamp() < least($8::timestamptz,$9::timestamptz)`,
			p.TenantID, r.Matter, p.UserID, r.id, grant, cfg.Revision, digest, r.expires, set.ValidUntil)
		if err != nil {
			return ErrSyntheticUnavailable
		}
		if written.RowsAffected() != 1 {
			return ErrNotFound
		}
		payload = set.Events
		return nil
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}
