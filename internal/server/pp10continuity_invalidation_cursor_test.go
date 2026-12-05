//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10InvalidationCursorLocal(t *testing.T) {
	for _, name := range []string{"misbound_receipt", "sparse_receipt_prefix", "unrecognized_receipt", "earlier_authenticated_cursor_SURROGATE"} {
		t.Run(name, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			surfaces := pp10AllSurfaces(t, fx)
			svc := replayRecovery(t, fx)
			rid, _, cap, _ := replayBarrierStart(t, nil, fx, svc, surfaces)
			m, l := pp10SurfaceByID(t, surfaces, "M"), pp10SurfaceByID(t, surfaces, "L")
			grants := []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: m.Grant, Reason: "uncertain"}, {GrantTable: "synthetic_read_grants", GrantID: l.Grant, Reason: "gap_touched"}}
			baseline, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants); err != nil {
				t.Fatal(err)
			}
			before := pp10InvalidationLogicalSnapshot(t, fx)
			tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			// Disposable fixture only: emulate a restore bypassing immutability.
			// This is explicitly not a physical rollback qualification claim.
			if _, err := tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
				t.Fatal(err)
			}
			query := ""
			want := "sparse or misbound"
			switch name {
			case "misbound_receipt":
				query = `UPDATE synthetic_recovery_steps SET prepare_digest=decode(repeat('00',32),'hex') WHERE tenant_id=$1 AND step_index=0`
			case "sparse_receipt_prefix":
				query = `DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND step_index=0`
			case "unrecognized_receipt":
				query = `INSERT INTO synthetic_recovery_steps(tenant_id,recovery_id,step_id,step_index,prepare_digest,after_digest) SELECT tenant_id,recovery_id,'unknown-fixture',99,prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND step_index=0`
				want = "unrecognized local receipt"
			case "earlier_authenticated_cursor_SURROGATE":
				if _, err := tx.Exec(fx.http.ctx, `DELETE FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
					t.Fatal(err)
				}
				query = `DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1`
			}
			if tag, err := tx.Exec(fx.http.ctx, query, fx.http.e.tenant); err != nil || tag.RowsAffected() == 0 {
				t.Fatalf("mutation fixture inactive: %v", err)
			}
			if err := tx.Commit(fx.http.ctx); err != nil {
				t.Fatal(err)
			}
			if name == "earlier_authenticated_cursor_SURROGATE" {
				observed, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
				if err != nil || observed != baseline {
					t.Fatalf("earlier-image fixture did not restore exact authenticated before-state: %v", err)
				}
			}
			tampered := pp10InvalidationSnapshot(t, fx)
			err = replayRecovery(t, fx).Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, grants)
			if name == "earlier_authenticated_cursor_SURROGATE" {
				if err != nil {
					t.Fatalf("immutable sequential replay after authenticated earlier cursor: %v", err)
				}
				if pp10InvalidationLogicalSnapshot(t, fx) != before {
					t.Fatal("reconstructed tuple/metadata or AC cursor differs from exact original plan")
				}

				t.Log("SURROGATE: exact authenticated earlier receipt cursor replayed; no physical rollback claim")
			} else {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("expected %s refusal, got %v", want, err)
				}
				if pp10InvalidationSnapshot(t, fx) != tampered {
					t.Fatal("refusal changed durable state or authority slots")
				}
			}
		})
	}
}

func pp10InvalidationLogicalSnapshot(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var invalidations, receipts string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY grant_table,grant_id),'[]'::jsonb)::text FROM synthetic_grant_invalidations r WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&invalidations); err != nil {
		t.Fatal(err)
	}
	// A re-established receipt has a new local creation time, never imported
	// source history; its immutable identity is index + prepare + after digest.
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(jsonb_agg(to_jsonb(r)-'created_at' ORDER BY step_index),'[]'::jsonb)::text FROM synthetic_recovery_steps r WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d|%d|%s|%s", head.SlotHead, head.AuthorityHead, invalidations, receipts)
}

func TestPP10InvalidationLegacyPrepareLocal(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	rid, _, cap, _ := replayBarrierStart(t, nil, fx, svc, surfaces)
	g := recovery.Invalidation{GrantTable: "synthetic_membership_grants", GrantID: pp10SurfaceByID(t, surfaces, "M").Grant, Reason: "uncertain"}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	affected, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	previous := recovery.StepFault
	defer func() { recovery.StepFault = previous }()
	recovery.StepFault = func(at string) bool { return at == recovery.StepBoundaryPrepareAck }
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, recovery.StepPlan{ID: "invalidate-000000-" + g.GrantID, Index: 0, Operation: "invalidate_stale", BeforeDigest: gov, AfterDigest: gov, Affected: affected, Rationale: "uncertain"}); err == nil {
		t.Fatal("legacy prepare ACK fixture did not interrupt")
	}
	recovery.StepFault = nil
	before := pp10InvalidationSnapshot(t, fx)
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, []recovery.Invalidation{g}); err == nil || !strings.Contains(err.Error(), "immutable prepared values") {
		t.Fatalf("unbound legacy timestamp must hold closed: %v", err)
	}
	if pp10InvalidationSnapshot(t, fx) != before {
		t.Fatal("legacy refusal rewrote state")
	}
}
