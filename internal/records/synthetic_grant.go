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
		scope := syntheticRefusalScope{matter: in.Matter}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, in.Matter)
		if errors.Is(err, ErrNotFound) {
			return scope.refuse(ctx, tx, p, "request", syntheticAuthorityInvalid, ErrNotFound)
		}
		if err != nil {
			return err
		}
		scope.revision = &cfg.Revision
		if cfg.Project != in.Project {
			return scope.refuse(ctx, tx, p, "request", syntheticSelectionMismatch, ErrNotFound)
		}
		if !slices.Contains(cfg.Reviewers, in.Reviewer) {
			return scope.refuse(ctx, tx, p, "request", syntheticAuthorityInvalid, ErrNotFound)
		}
		active, err := syntheticActive(ctx, tx, p.TenantID, in.Reviewer)
		if err != nil {
			return err
		}
		if !active {
			return scope.refuse(ctx, tx, p, "request", syntheticAuthorityInvalid, ErrNotFound)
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
			return scope.append(ctx, tx, p, "request", syntheticApproverUnavailable)
		}
		_, digest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, in.SyntheticSelection)
		if err != nil {
			return scope.selectionFailure(ctx, tx, p, "request", err)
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
	if s.gate != nil {
		// Four-phase authority transition (§7.1): the intent fence is
		// written before any commit; success returns only after Phase 3.
		if terr := s.transition(ctx, actor, authorityPlan{
			kind: "approve", grantTable: "synthetic_inspection_requests", grantID: id, actorID: actor.UserID,
			op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
				return s.approveOp(ctx, tx, p, id, digest, &grant)
			},
			afterRow: func(ctx context.Context, p store.Principal) (string, string) {
				return "synthetic_inspection_requests", id
			},
		}); terr != nil {
			return SyntheticGrant{}, terr
		}
		return grant, nil
	}
	err = s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.approveOp(ctx, tx, p, id, digest, &grant)
	})
	if err != nil {
		return SyntheticGrant{}, err
	}
	return grant, nil
}

// approveOp is the shared approve body (governance checks, mutation and
// audit) used by both the ordinary single-transaction path and the gated
// four-phase transition.
func (s *SyntheticInspection) approveOp(ctx context.Context, tx pgx.Tx, p store.Principal, id string, digest []byte, grant *SyntheticGrant) error {
	r, err := readSyntheticRequest(ctx, tx, p.TenantID, id, false)
	if err != nil {
		return err
	}
	scope := syntheticRefusalScope{matter: r.Matter}
	if r.sponsor == p.UserID || r.reviewer == p.UserID {
		return scope.refuse(ctx, tx, p, "approve", syntheticIndependenceRequired, ErrNotFound)
	}
	cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
	if err != nil || cfg.Project != r.Project || !cfg.names(p.UserID) {
		return errOrSyntheticDeny(err)
	}
	scope.revision = &cfg.Revision
	if !slices.Contains(cfg.Approvers, p.UserID) || !slices.Contains(cfg.Reviewers, r.reviewer) {
		return scope.refuse(ctx, tx, p, "approve", syntheticAuthorityInvalid, ErrNotFound)
	}
	if cfg.Revision != r.revision {
		return scope.refuse(ctx, tx, p, "approve", syntheticPolicyRevisionMismatch, ErrNotFound)
	}
	if r.grant != nil || r.revoked != nil {
		return scope.refuse(ctx, tx, p, "approve", syntheticRequestNotPending, ErrNotFound)
	}
	if !bytes.Equal(r.digest, digest) {
		return scope.refuse(ctx, tx, p, "approve", syntheticSelectionMismatch, ErrNotFound)
	}
	sponsor, err := syntheticSponsor(ctx, tx, p.TenantID, r.Matter, r.sponsor)
	if err != nil {
		return err
	}
	if !sponsor {
		return scope.refuse(ctx, tx, p, "approve", syntheticAuthorityInvalid, ErrNotFound)
	}
	active, err := syntheticActive(ctx, tx, p.TenantID, r.reviewer)
	if err != nil {
		return err
	}
	if !active {
		return scope.refuse(ctx, tx, p, "approve", syntheticAuthorityInvalid, ErrNotFound)
	}
	current, currentDigest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, r.SyntheticSelection)
	if err != nil {
		return scope.selectionFailure(ctx, tx, p, "approve", err)
	}
	if epoch != r.epoch || !bytes.Equal(syntheticIntentDigest(r.sponsor, r.reviewer, r.purpose, currentDigest), digest) {
		return scope.refuse(ctx, tx, p, "approve", syntheticSelectionMismatch, ErrNotFound)
	}
	err = tx.QueryRow(ctx, `WITH boundary AS MATERIALIZED (SELECT clock_timestamp() AS at)
		UPDATE synthetic_inspection_requests SET grant_id=gen_random_uuid(),approver_id=$3,approval_revision=$4,
		approved_at=boundary.at,expires_at=least(boundary.at+$5*interval '1 second',$6::timestamptz)
		FROM boundary WHERE tenant_id=$1 AND id=$2 AND boundary.at < $6::timestamptz
		RETURNING grant_id::text,expires_at`, p.TenantID, id, p.UserID, cfg.Revision, cfg.LifetimeSeconds, current.ValidUntil).
		Scan(&grant.ID, &grant.Expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return scope.refuse(ctx, tx, p, "approve", syntheticCoverageUnavailable, ErrNotFound)
	}
	if err != nil {
		return err
	}
	return syntheticAudit(ctx, tx, p, r.Matter, "approve", "allow", &r.id, &grant.ID, &r.revision, &cfg.Revision, digest)
}

func (s *SyntheticInspection) Revoke(ctx context.Context, actor store.Principal, grant string) error {
	if !validSyntheticID(grant) {
		return ErrNotFound
	}
	if s.gate != nil {
		return s.transition(ctx, actor, authorityPlan{
			kind: "revoke", grantTable: "synthetic_inspection_requests", actorID: actor.UserID,
			bindGrantID: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, error) {
				r, _, err := authorizeInspectionRevoke(ctx, tx, p, grant)
				return r.id, err
			},
			op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
				return s.revokeOp(ctx, tx, p, grant)
			},
			beforeRow: func(ctx context.Context, tx pgx.Tx, p store.Principal) (string, string) {
				var requestID string
				if err := tx.QueryRow(ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`,
					p.TenantID, grant).Scan(&requestID); err != nil {
					return "synthetic_inspection_requests", ""
				}
				return "synthetic_inspection_requests", requestID
			},
			afterRow: func(ctx context.Context, p store.Principal) (string, string) {
				var requestID string
				if err := s.service.Store.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`,
					p.TenantID, grant).Scan(&requestID); err != nil {
					return "synthetic_inspection_requests", ""
				}
				return "synthetic_inspection_requests", requestID
			},
		})
	}
	return s.transaction(ctx, actor, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		return s.revokeOp(ctx, tx, p, grant)
	})
}

// revokeOp is the shared revoke body (governance checks, mutation and
// audit) used by both paths; the gated transition resolves its intent with
// the recorded applied values.
// authorizeInspectionRevoke is shared by the pre-intent binding and the
// mutation, so a refused or foreign target never reaches the authority log.
func authorizeInspectionRevoke(ctx context.Context, tx pgx.Tx, p store.Principal, grant string) (syntheticRequest, int64, error) {
	r, err := readSyntheticRequest(ctx, tx, p.TenantID, grant, true)
	if err != nil {
		return r, 0, err
	}
	cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return r, 0, err
	}
	policyMatches := err == nil && cfg.Project == r.Project
	if !policyMatches || (p.UserID != cfg.Editor && !slices.Contains(cfg.Approvers, p.UserID)) {
		if r.reviewer != p.UserID && r.sponsor != p.UserID && !(policyMatches && cfg.names(p.UserID)) {
			return r, 0, ErrNotFound
		}
		scope := syntheticRefusalScope{matter: r.Matter}
		if policyMatches {
			scope.revision = &cfg.Revision
		}
		return r, 0, scope.refuse(ctx, tx, p, "revoke", syntheticAuthorityInvalid, ErrNotFound)
	}
	return r, cfg.Revision, nil
}

func (s *SyntheticInspection) revokeOp(ctx context.Context, tx pgx.Tx, p store.Principal, grant string) error {
	r, revision, err := authorizeInspectionRevoke(ctx, tx, p, grant)
	if err != nil {
		return err
	}
	if r.revoked != nil {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE synthetic_inspection_requests SET revoked_at=clock_timestamp()
		WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, p.TenantID, r.id); err != nil {
		return err
	}
	return syntheticAudit(ctx, tx, p, r.Matter, "revoke", "allow", &r.id, &grant, nil, &revision, r.digest)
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
		if err != nil || r.reviewer != p.UserID {
			return errOrSyntheticDeny(err)
		}
		scope := syntheticRefusalScope{matter: r.Matter, request: &r.id, grant: r.grant}
		if r.revoked != nil {
			return scope.refuse(ctx, tx, p, "use", syntheticGrantRevoked, ErrNotFound)
		}
		if r.approver == nil || r.expires == nil {
			return scope.refuse(ctx, tx, p, "use", syntheticAuthorityInvalid, ErrNotFound)
		}
		cfg, err := readSyntheticPolicy(ctx, tx, p.TenantID, r.Matter)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if err != nil || cfg.Project != r.Project || !slices.Contains(cfg.Approvers, *r.approver) || !slices.Contains(cfg.Reviewers, p.UserID) {
			return scope.refuse(ctx, tx, p, "use", syntheticAuthorityInvalid, ErrNotFound)
		}
		scope.revision = &cfg.Revision
		sponsor, err := syntheticSponsor(ctx, tx, p.TenantID, r.Matter, r.sponsor)
		if err != nil {
			return err
		}
		if !sponsor {
			return scope.refuse(ctx, tx, p, "use", syntheticAuthorityInvalid, ErrNotFound)
		}
		active, err := syntheticActive(ctx, tx, p.TenantID, *r.approver)
		if err != nil {
			return err
		}
		if !active {
			return scope.refuse(ctx, tx, p, "use", syntheticAuthorityInvalid, ErrNotFound)
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp() < $1::timestamptz`, r.expires).Scan(&live); err != nil {
			return err
		}
		if !live {
			return scope.refuse(ctx, tx, p, "use", syntheticGrantExpired, ErrNotFound)
		}
		set, evidenceDigest, epoch, err := s.verifiedSelection(ctx, tx, p.TenantID, r.SyntheticSelection)
		if err != nil {
			return scope.selectionFailure(ctx, tx, p, "use", err)
		}
		digest := syntheticIntentDigest(r.sponsor, r.reviewer, r.purpose, evidenceDigest)
		if epoch != r.epoch || !bytes.Equal(digest, r.digest) {
			return scope.refuse(ctx, tx, p, "use", syntheticSelectionMismatch, ErrNotFound)
		}
		// Sample the clock in the release statement. A skipped insert due to
		// expiry is distinguishable from a suppressed audit on a live grant.
		// RETURNING a constant requires no audit read privilege.
		var grantLive, coverageLive, written bool
		if err := tx.QueryRow(ctx, `WITH boundary AS MATERIALIZED (SELECT clock_timestamp() AS at),
			decision AS MATERIALIZED (SELECT at < $8::timestamptz AS grant_live, at < $9::timestamptz AS coverage_live FROM boundary),
			written AS (INSERT INTO synthetic_inspection_audit
			(tenant_id,matter_id,actor_id,action,outcome,request_id,grant_id,policy_revision,selection_digest)
			SELECT $1,$2,$3,'use','allow',$4,$5,$6,$7 FROM decision WHERE grant_live AND coverage_live RETURNING 1)
			SELECT grant_live, coverage_live, EXISTS(SELECT 1 FROM written) FROM decision`,
			p.TenantID, r.Matter, p.UserID, r.id, grant, cfg.Revision, digest, r.expires, set.ValidUntil).Scan(&grantLive, &coverageLive, &written); err != nil {
			return ErrSyntheticUnavailable
		}
		if !grantLive {
			return scope.refuse(ctx, tx, p, "use", syntheticGrantExpired, ErrNotFound)
		}
		if !coverageLive {
			return scope.refuse(ctx, tx, p, "use", syntheticCoverageUnavailable, ErrNotFound)
		}
		if !written {
			return ErrSyntheticUnavailable
		}
		payload = set.Events
		return nil
	})
	if err != nil {
		return nil, err
	}
	return payload, nil
}
