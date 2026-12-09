// SPDX-License-Identifier: Apache-2.0

package records

import (
	"context"
	"errors"
	"time"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

// SetUserEnabled is a guarded administrative transition for an explicit fresh
// enable or disable. It is intentionally available only through the distinct
// authenticated recovery login; it is not an HTTP/store SQL escape hatch.
func (s *SyntheticInspection) SetUserEnabled(ctx context.Context, actor store.Principal, userID string, enabled bool) error {
	if s == nil || s.service == nil || s.service.Store == nil || s.service.Store.DB == nil || s.gate == nil {
		return ErrSyntheticUnavailable
	}
	p, ok := canonP(actor)
	if !ok {
		return ErrNotFound
	}
	target, ok := store.CanonicalID(userID)
	if !ok {
		return ErrNotFound
	}
	var sessionUser, currentUser string
	var recoveryMember, inspectionMember, elevated, ownerMember bool
	if err := s.service.Store.DB.QueryRow(ctx, `SELECT session_user::text,current_user::text,
		pg_has_role(session_user,'charter_synthetic_recovery','MEMBER'),
		pg_has_role(session_user,'charter_synthetic_inspection','MEMBER'),
		(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls),
		(pg_has_role(session_user,n.nspowner,'MEMBER') OR pg_has_role(session_user,d.datdba,'MEMBER'))
		FROM pg_roles r CROSS JOIN pg_namespace n CROSS JOIN pg_database d
		WHERE r.rolname=session_user AND n.nspname=current_schema() AND d.datname=current_database()`).Scan(&sessionUser, &currentUser, &recoveryMember, &inspectionMember, &elevated, &ownerMember); err != nil || sessionUser != currentUser || sessionUser == "charter_synthetic_recovery" || !recoveryMember || inspectionMember || elevated || ownerMember {
		return ErrNotFound
	}
	subKind, action := "disable", "user.disable"
	if enabled {
		subKind, action = "re-enable", "user.enable"
	}
	return s.transition(ctx, p, authorityPlan{
		kind: "epoch_advance", subKind: subKind, grantTable: "users", grantID: target, actorID: p.UserID,
		op: func(ctx context.Context, tx pgx.Tx, p store.Principal) error {
			var authorized, targetExists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM tenant_roles r JOIN users u ON u.id=r.user_id AND u.tenant_id=r.tenant_id
				WHERE r.tenant_id=$1 AND r.user_id=$2 AND r.role='tenant_admin' AND u.disabled_at IS NULL),
				EXISTS (SELECT 1 FROM users WHERE tenant_id=$1 AND id=$3 FOR UPDATE)`, p.TenantID, p.UserID, target).Scan(&authorized, &targetExists); err != nil {
				return err
			}
			if !authorized || !targetExists {
				return ErrNotFound
			}
			var disabled *time.Time
			if err := tx.QueryRow(ctx, `SELECT disabled_at FROM users WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, p.TenantID, target).Scan(&disabled); err != nil {
				return err
			}
			if enabled && disabled == nil || !enabled && disabled != nil {
				return ErrNotFound
			}
			if !enabled {
				var targetAdmin bool
				var others int
				if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(r.user_id=$2),false), count(*) FILTER (WHERE r.user_id<>$2)
					FROM tenant_roles r JOIN users u ON u.id=r.user_id AND u.tenant_id=r.tenant_id
					WHERE r.tenant_id=$1 AND r.role='tenant_admin' AND u.disabled_at IS NULL`, p.TenantID, target).Scan(&targetAdmin, &others); err != nil {
					return err
				}
				if targetAdmin && others == 0 {
					return syntheticAuditedRefusal{store.ErrForbidden}
				}
			}
			var tag pgconnCommandTag
			var err error
			if enabled {
				tag, err = tx.Exec(ctx, `UPDATE users SET disabled_at=NULL, protected_membership_epoch=protected_membership_epoch+1 WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NOT NULL`, p.TenantID, target)
			} else {
				tag, err = tx.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp(), protected_membership_epoch=protected_membership_epoch+1 WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, p.TenantID, target)
			}
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrNotFound
			}
			written, err := tx.Exec(ctx, `INSERT INTO audit_log(tenant_id,actor_id,action,detail) VALUES($1,$2,$3,jsonb_build_object('user_id',$4::text))`, p.TenantID, p.UserID, action, target)
			if err != nil || written.RowsAffected() != 1 {
				if err != nil {
					return err
				}
				return errors.New("guarded user audit insert did not affect one row")
			}
			return nil
		},
	})
}

// pgconnCommandTag keeps the RowsAffected check explicit without exposing a
// general SQL callback from the guarded API.
type pgconnCommandTag interface{ RowsAffected() int64 }
