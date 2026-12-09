//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10DecisionObserversLocal(t *testing.T) {
	t.Run("D05", func(t *testing.T) { drillRowD05GoverningDrift(t, nil) })
	t.Run("D15_hold", func(t *testing.T) { drillRowD15DrainHoldClosed(t, nil) })
}

func pp10InvalidationPreparedStep(t *testing.T, fx *pp10ContinuityFixture, rid string) recovery.StepPlan {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	var found []authority.ReplayPreparePayload
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) != nil {
			t.Fatal("malformed producer prepare")
		}
		if p.RecoveryID == rid {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		t.Fatalf("producer prepare count=%d want=1", len(found))
	}
	p := found[0]
	return recovery.StepPlan{ID: p.StepID, Index: p.StepIndex, Predecessor: p.Predecessor, Operation: p.Operation, BeforeDigest: p.BeforeDigest, AfterDigest: p.AfterDigest, Affected: p.Affected, Rationale: p.Rationale, IntentID: p.SourceIntentID}
}

func pp10InvalidationSnapshot(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var invalidations, receipts string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY grant_table,grant_id),'[]'::jsonb)::text FROM synthetic_grant_invalidations r WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&invalidations); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY recovery_id,step_index,step_id),'[]'::jsonb)::text FROM synthetic_recovery_steps r WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s|%d|%d|%s|%s", gov.String(), head.SlotHead, head.AuthorityHead, invalidations, receipts)
}

func TestPP10AutomaticInvalidationReplayLocal(t *testing.T) {
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	for _, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			surfaces := pp10AllSurfaces(t, fx)
			target := pp10SurfaceByID(t, surfaces, "M")
			svc := replayRecovery(t, fx)
			rid, generation, cap, _ := replayBarrierStart(t, nil, fx, svc, surfaces)
			grants := []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: target.Grant, Reason: "uncertain"}}
			previous := recovery.StepFault
			defer func() { recovery.StepFault = previous }()
			injected := 0
			recovery.StepFault = func(at string) bool {
				if at == boundary {
					injected++
					return true
				}
				return false
			}
			err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants)
			if err == nil || injected != 1 {
				t.Fatalf("expected exact %s injection once, got=%d err=%v", boundary, injected, err)
			}
			step := pp10InvalidationPreparedStep(t, fx, rid)
			wantReceipt := boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
			replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, wantReceipt, boundary == recovery.StepBoundaryProgressAck)
			recovery.StepFault = nil
			fresh := replayRecovery(t, fx)
			if err := fresh.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err != nil {
				t.Fatalf("fresh planner did not reconstruct immutable prepare: %v", err)
			}
			replayIdentity(t, fx, fresh, rid, generation, cap.FenceID, step, true, true)
			before := pp10InvalidationSnapshot(t, fx)
			if err := replayRecovery(t, fx).Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err != nil {
				t.Fatalf("completed exact retry: %v", err)
			}
			if pp10InvalidationSnapshot(t, fx) != before {
				t.Fatal("exact retry duplicated or changed authority/receipt/invalidation state")
			}
			changed := []recovery.Invalidation{{GrantTable: grants[0].GrantTable, GrantID: grants[0].GrantID, Reason: "gap_touched"}}
			if err := fresh.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, changed); err == nil {
				t.Fatal("changed immutable rationale accepted")
			}
			if pp10InvalidationSnapshot(t, fx) != before {
				t.Fatal("conflicting replay changed durable state")
			}
			fx.http.exec(t, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["erin"])
			tampered := pp10InvalidationSnapshot(t, fx)
			if tampered == before {
				t.Fatal("negative fixture failed to change canonical governing rows")
			}
			if err := fresh.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err == nil {
				t.Fatal("unknown governing state accepted as completed retry")
			}
			if pp10InvalidationSnapshot(t, fx) != tampered {
				t.Fatal("unknown-state refusal changed durable state")
			}
		})
	}
	t.Run("multiple_grants_completed_prefix", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		svc := replayRecovery(t, fx)
		rid, _, cap, _ := replayBarrierStart(t, nil, fx, svc, surfaces)
		m, l := pp10SurfaceByID(t, surfaces, "M"), pp10SurfaceByID(t, surfaces, "L")
		grants := []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: m.Grant, Reason: "uncertain"}, {GrantTable: "synthetic_read_grants", GrantID: l.Grant, Reason: "gap_touched"}}
		if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err != nil {
			t.Fatalf("multi-grant initial plan: %v", err)
		}
		before := pp10InvalidationSnapshot(t, fx)
		if err := replayRecovery(t, fx).Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err != nil {
			t.Fatalf("multi-step completed-prefix retry: %v", err)
		}
		if pp10InvalidationSnapshot(t, fx) != before {
			t.Fatal("completed-prefix replay changed durable rows or AC slots")
		}
	})
}
