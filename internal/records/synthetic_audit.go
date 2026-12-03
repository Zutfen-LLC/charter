package records

import (
	"context"
	"errors"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

type syntheticReason string

const (
	syntheticAuthorityInvalid       syntheticReason = "authority_invalid"
	syntheticSelectionMismatch      syntheticReason = "selection_mismatch"
	syntheticApproverUnavailable    syntheticReason = "approver_unavailable"
	syntheticIndependenceRequired   syntheticReason = "independence_required"
	syntheticRequestNotPending      syntheticReason = "request_not_pending"
	syntheticPolicyRevisionMismatch syntheticReason = "policy_revision_mismatch"
	syntheticGrantExpired           syntheticReason = "grant_expired"
	syntheticGrantRevoked           syntheticReason = "grant_revoked"
	syntheticCoverageUnavailable    syntheticReason = "coverage_unavailable"
)

// Only construct after establishing the actor's relationship to this matter
// in the tenant transaction. Only the named reviewer on use binds request
// and grant IDs from storage. Never copy request selectors or digests here.
type syntheticRefusalScope struct {
	matter         string
	request, grant *string
	revision       *int64
}

// The transaction commits this private signal only after the refusal append
// succeeded. Bare errors (including the same public error) still roll back.
type syntheticAuditedRefusal struct{ response error }

func (r syntheticAuditedRefusal) Error() string { return r.response.Error() }

func (v syntheticRefusalScope) append(ctx context.Context, tx pgx.Tx, p store.Principal, action string, reason syntheticReason) error {
	outcome := "deny"
	if reason == syntheticCoverageUnavailable {
		outcome = "unknown"
	}
	written, err := tx.Exec(ctx, `INSERT INTO synthetic_inspection_audit
		(tenant_id,matter_id,actor_id,action,outcome,reason_class,request_id,grant_id,policy_revision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, p.TenantID, v.matter, p.UserID, action, outcome, reason, v.request, v.grant, v.revision)
	if err != nil || written.RowsAffected() != 1 {
		return ErrSyntheticUnavailable
	}
	return nil
}

func (v syntheticRefusalScope) refuse(ctx context.Context, tx pgx.Tx, p store.Principal, action string, reason syntheticReason, response error) error {
	if err := v.append(ctx, tx, p, action, reason); err != nil {
		return err
	}
	return syntheticAuditedRefusal{response}
}

func (v syntheticRefusalScope) selectionFailure(ctx context.Context, tx pgx.Tx, p store.Principal, action string, err error) error {
	switch {
	case errors.Is(err, errSyntheticCoverageUnverified):
		return v.refuse(ctx, tx, p, action, syntheticCoverageUnavailable, ErrNotFound)
	case errors.Is(err, ErrSyntheticUnavailable):
		return v.refuse(ctx, tx, p, action, syntheticCoverageUnavailable, ErrSyntheticUnavailable)
	case errors.Is(err, ErrNotFound):
		return v.refuse(ctx, tx, p, action, syntheticSelectionMismatch, ErrNotFound)
	default:
		// A failed SQL operation may already have aborted the transaction.
		// Never retry the audit out of band without the decision's fence.
		return err
	}
}
