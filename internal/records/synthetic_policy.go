package records

import (
	"context"
	"errors"
	"slices"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SyntheticPolicy is the deliberately bounded fixture configuration vocabulary.
// The editor is a canonical user, not a tenant role or an identity claim.
type SyntheticPolicy struct {
	Editor          string   `json:"editor_id"`
	Approvers       []string `json:"approver_ids"`
	Reviewers       []string `json:"reviewer_ids"`
	LifetimeSeconds int64    `json:"max_lifetime_seconds"`
	Escalation      string   `json:"escalation"`
}

var ErrSyntheticUnavailable = errors.New("synthetic inspection unavailable")

type syntheticPolicy struct {
	SyntheticPolicy
	Revision int64
	Project  string
}

// A policy naming the actor proves matter attribution, not authority for
// the attempted operation. Each caller still checks its exact role.
func (p syntheticPolicy) names(actor string) bool {
	return p.Editor == actor || slices.Contains(p.Approvers, actor) || slices.Contains(p.Reviewers, actor)
}

// CheckSyntheticPolicySeed is a read-only admission check on the trusted
// initial policy revisions. Unconfigured matters may still be independently
// preserved; a later inspection outage must not remove their hold fences.
func CheckSyntheticPolicySeed(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return ErrSyntheticUnavailable
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck
	type scope struct{ tenant, matter string }
	rows, err := tx.Query(ctx, `SELECT DISTINCT tenant_id::text, matter_id::text FROM synthetic_inspection_policy_revisions LIMIT 129`)
	if err != nil {
		return ErrSyntheticUnavailable
	}
	scopes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (scope, error) {
		var v scope
		err := row.Scan(&v.tenant, &v.matter)
		return v, err
	})
	if err != nil || len(scopes) == 0 || len(scopes) > 128 {
		return ErrSyntheticUnavailable
	}
	for _, v := range scopes {
		if _, err := loadSyntheticPolicy(ctx, tx, v.tenant, v.matter, true); err != nil {
			return ErrSyntheticUnavailable
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return ErrSyntheticUnavailable
	}
	return nil
}

func readSyntheticPolicy(ctx context.Context, tx pgx.Tx, tenant, matter string) (syntheticPolicy, error) {
	return loadSyntheticPolicy(ctx, tx, tenant, matter, false)
}

func loadSyntheticPolicy(ctx context.Context, tx pgx.Tx, tenant, matter string, seed bool) (syntheticPolicy, error) {
	var p syntheticPolicy
	err := tx.QueryRow(ctx, `SELECT r.revision,r.project_id::text,r.editor_id::text,r.approvers::text[],r.reviewers::text[],
		r.max_lifetime_seconds,r.escalation FROM (SELECT * FROM synthetic_inspection_policy_revisions
		WHERE tenant_id=$1 AND matter_id=$2 AND (NOT $3::boolean OR revision=1) ORDER BY revision DESC LIMIT 1) r
		JOIN projects p ON p.id=r.project_id AND p.tenant_id=r.tenant_id AND p.matter_id=r.matter_id`, tenant, matter, seed).
		Scan(&p.Revision, &p.Project, &p.Editor, &p.Approvers, &p.Reviewers, &p.LifetimeSeconds, &p.Escalation)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !validSyntheticPolicy(p.SyntheticPolicy)) {
		return syntheticPolicy{}, ErrNotFound
	}
	if err != nil {
		return syntheticPolicy{}, err
	}
	// Invalid seed data is not a partial policy. Underlying inactivity is
	// handled separately so that an unavailable eligible owner can escalate.
	var scoped bool
	err = tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM unnest($2::text[]::uuid[]) AS a(id)
		WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.tenant_id=$1 AND u.id=a.id))`,
		tenant, slices.Concat([]string{p.Editor}, p.Approvers, p.Reviewers)).Scan(&scoped)
	if err != nil || !scoped {
		return syntheticPolicy{}, errOrSyntheticDeny(err)
	}
	return p, nil
}

func validSyntheticPolicy(p SyntheticPolicy) bool {
	if _, ok := store.CanonicalID(p.Editor); !ok || p.LifetimeSeconds < 1 || p.LifetimeSeconds > 604800 ||
		(p.Escalation != "" && p.Escalation != "records_desk" && p.Escalation != "alternate_desk") {
		return false
	}
	for _, ids := range [][]string{p.Approvers, p.Reviewers} {
		if len(ids) > 32 {
			return false
		}
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			if canonical, ok := store.CanonicalID(id); !ok || canonical != id || seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	canonical, _ := store.CanonicalID(p.Editor)
	return canonical == p.Editor
}

func syntheticActive(ctx context.Context, tx pgx.Tx, tenant, actor string) (bool, error) {
	var active bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL)`, tenant, actor).Scan(&active)
	return active, err
}

func syntheticSponsor(ctx context.Context, tx pgx.Tx, tenant, matter, actor string) (bool, error) {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM synthetic_preserve_duties d
		JOIN users u ON u.tenant_id=d.tenant_id AND u.id=d.actor_id AND u.disabled_at IS NULL
		JOIN tenant_roles r ON r.tenant_id=d.tenant_id AND r.user_id=d.actor_id AND r.role='records_officer'
		WHERE d.tenant_id=$1 AND d.matter_id=$2 AND d.actor_id=$3 AND d.active
		AND EXISTS (SELECT 1 FROM projects p WHERE p.tenant_id=d.tenant_id AND p.matter_id=d.matter_id))`, tenant, matter, actor).Scan(&ok)
	return ok, err
}

func syntheticAudit(ctx context.Context, tx pgx.Tx, p store.Principal, matter, action, outcome string, requestID, grantID *string, priorRevision, revision *int64, digest []byte) error {
	written, err := tx.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,request_id,grant_id,prior_revision,policy_revision,selection_digest)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, p.TenantID, matter, p.UserID, action, outcome, requestID, grantID, priorRevision, revision, digest)
	if err != nil || written.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	return nil
}

// EditPolicy authorizes against the prior committed editor. An edit and any
// irreversible grant reductions share a transaction and audit. There is no
// first-request default editor and no API to change classifications/mappings.
func (s *SyntheticInspection) EditPolicy(ctx context.Context, p store.Principal, matter string, expected int64, next SyntheticPolicy) (int64, error) {
	if m, ok := store.CanonicalID(matter); !ok || m != matter || !validSyntheticPolicy(next) || expected < 1 {
		return 0, ErrNotFound
	}
	next.Approvers = append([]string{}, next.Approvers...)
	next.Reviewers = append([]string{}, next.Reviewers...)
	var revision int64
	err := s.transaction(ctx, p, func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
		prior, err := readSyntheticPolicy(ctx, tx, p.TenantID, matter)
		if err != nil {
			return err
		}
		if !prior.names(p.UserID) {
			return ErrNotFound
		}
		scope := syntheticRefusalScope{matter: matter, revision: &prior.Revision}
		if prior.Editor != p.UserID {
			return scope.refuse(ctx, tx, p, "policy_edit", syntheticAuthorityInvalid, ErrNotFound)
		}
		if prior.Revision != expected {
			return scope.refuse(ctx, tx, p, "policy_edit", syntheticPolicyRevisionMismatch, ErrNotFound)
		}
		for _, id := range slices.Concat([]string{next.Editor}, next.Approvers, next.Reviewers) {
			ok, err := syntheticActive(ctx, tx, p.TenantID, id)
			if err != nil {
				return err
			}
			if !ok {
				return scope.refuse(ctx, tx, p, "policy_edit", syntheticAuthorityInvalid, ErrNotFound)
			}
		}
		// Let SQL allocate the successor revision only from the actual prior.
		if err := tx.QueryRow(ctx, `INSERT INTO synthetic_inspection_policy_revisions
			(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
			VALUES ($1,$2,$3,$4::bigint+1,$4,$5,$6::text[]::uuid[],$7::text[]::uuid[],$8,$9) RETURNING revision`,
			p.TenantID, matter, prior.Project, prior.Revision, next.Editor, next.Approvers, next.Reviewers, next.LifetimeSeconds, next.Escalation).Scan(&revision); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE synthetic_inspection_requests SET revoked_at=clock_timestamp()
			WHERE tenant_id=$1 AND matter_id=$2 AND grant_id IS NOT NULL AND revoked_at IS NULL
			AND (NOT(approver_id=ANY($3::text[]::uuid[])) OR NOT(reviewer_id=ANY($4::text[]::uuid[])))`,
			p.TenantID, matter, next.Approvers, next.Reviewers); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE synthetic_inspection_requests SET expires_at=approved_at+$3*interval '1 second'
			WHERE tenant_id=$1 AND matter_id=$2 AND revoked_at IS NULL AND expires_at>approved_at+$3*interval '1 second'`,
			p.TenantID, matter, next.LifetimeSeconds); err != nil {
			return err
		}
		return syntheticAudit(ctx, tx, p, matter, "policy_edit", "allow", nil, nil, &prior.Revision, &revision, nil)
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

func errOrSyntheticDeny(err error) error {
	if err != nil {
		return err
	}
	return ErrNotFound
}
