package records

import (
	"context"

	"github.com/Zutfen-LLC/charter/internal/evidence"
)

// RecoveryInventory exposes the durable catalog and exact disposal plans in
// one snapshot, under the already acquired startup writer fence. The records
// service still owns all transitions and all protection/deletion authority.
// A plan may survive restoration to active after partial disposal.
func (s *Store) RecoveryInventory(ctx context.Context) (map[evidence.TurnRef]evidence.RecoveryRecord, error) {
	rows, err := s.DB.Query(ctx, `SELECT COALESCE(i.tenant_id,p.tenant_id)::text, COALESCE(i.turn_id,p.turn_id)::text, i.state,
		p.turn_id IS NOT NULL, p.key, p.version, p.disposition
		FROM retention_items i FULL JOIN disposal_plans p ON p.tenant_id=i.tenant_id AND p.turn_id=i.turn_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[evidence.TurnRef]evidence.RecoveryRecord{}
	for rows.Next() {
		var id evidence.TurnRef
		var hasPlanRow bool
		var state, key, version, disposition *string
		if err := rows.Scan(&id.TenantID, &id.TurnID, &state, &hasPlanRow, &key, &version, &disposition); err != nil {
			return nil, err
		}
		r := out[id]
		r.CatalogMissing = state == nil
		r.Disposed = state != nil && *state == ItemDisposed
		if hasPlanRow {
			if key == nil || version == nil || disposition == nil {
				r.PlanUnreadable = true
				out[id] = r
				continue
			}
			var v evidence.RecoveryVersion
			switch *disposition {
			case OutcomeDeleted, OutcomeAbsent:
				v.Gone = true
			case OutcomeRetainedShared:
				v.Shared = true
			case "planned", OutcomeProtected:
			default:
				r.PlanUnreadable = true
				out[id] = r
				continue
			}
			if r.Plan == nil {
				r.Plan = map[evidence.VersionRef]evidence.RecoveryVersion{}
			}
			r.Plan[evidence.VersionRef{Key: *key, Version: *version}] = v
		}
		out[id] = r
	}
	return out, rows.Err()
}
