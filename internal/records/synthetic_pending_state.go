// SPDX-License-Identifier: Apache-2.0
package records

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
)

// explainsPending distinguishes a recognized, closed transition from a fork.
// It never admits a release: both outcomes stay closed. Numeric position
// equality alone cannot explain a conflicting record at a pending position.
func (g *AuthorityGate) explainsPending(ctx context.Context, tx pgx.Tx, tenant string, head authority.HeadInfo, m authorityMarkers) (bool, error) {
	if m.position == m.acked {
		return head.AuthorityHead == m.acked && len(head.UnresolvedIntents) > 0, nil
	}
	if m.position != m.acked+1 || (head.AuthorityHead != m.acked && head.AuthorityHead != m.position) {
		return false, nil
	}
	var plan authorityPlan
	var position uint64
	var intentID, binding string
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT position,kind,coalesce(sub_kind,''),grant_table,coalesce(grant_id::text,''),coalesce(actor_id::text,''),coalesce(project_id::text,''),coalesce(matter_id::text,''),governing_digest,intent_id,db_binding
 FROM synthetic_authority_pending WHERE tenant_id=$1 AND position=$2`, tenant, m.position).Scan(&position, &plan.kind, &plan.subKind, &plan.grantTable, &plan.grantID, &plan.actorID, &plan.projectID, &plan.matterID, &digest, &intentID, &binding)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(digest) != 32 || intentID == "" || position != m.position {
		return false, nil
	}
	// db_binding is the original Phase-1 WAL LSN/transaction ID, not
	// this observer transaction's identity. It must remain present, but
	// comparing it to a fresh txid would reject every legitimate retry.
	if binding == "" {
		return false, nil
	}
	actualDigest, err := GoverningDigest(ctx, tx, tenant)
	if err != nil {
		return false, err
	}
	if !bytesEqual(digest, actualDigest[:]) {
		return false, nil
	}
	chain, err := g.client.Chain(ctx, tenant, 0)
	if err != nil {
		return false, err
	}
	if err := g.client.VerifyChain(chain, head); err != nil {
		return false, nil
	}
	expected := transitionIdentity(marshalPayload(plan.transitionPayload(intentID, nil)))
	for _, record := range chain {
		if head.AuthorityHead == m.position && record.Position == m.position {
			return record.Kind == authorityKindOf(plan.kind) && bytesEqual(record.GoverningDigest[:], digest) && transitionIdentity(record.Payload) == expected, nil
		}
		if head.AuthorityHead == m.acked && record.Kind == authority.KindIntent {
			var intent authority.IntentPayload
			if json.Unmarshal(record.Payload, &intent) != nil || intent.IntentID != intentID {
				continue
			}
			unresolved := false
			for _, id := range head.UnresolvedIntents {
				if id == intentID {
					unresolved = true
				}
			}
			return unresolved && transitionIdentity(marshalPayload(intent.Transition)) == expected, nil
		}
	}
	return false, nil
}
