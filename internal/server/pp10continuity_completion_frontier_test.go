//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/store"
)

func pp10Q30PrepareDisabledUser(t *testing.T, fx *pp10ContinuityFixture) (string, int64) {
	t.Helper()
	target := fx.http.e.users["frank"]
	actor := store.Principal{TenantID: fx.http.e.tenant, UserID: fx.http.e.users["carol"]}
	writer := pp10EpochInspection(t, fx, fx.guarded)
	if err := writer.SetUserEnabled(fx.http.ctx, actor, target, false); err != nil {
		t.Fatalf("Q30 actual pre-recovery disable: %v", err)
	}
	var epoch int64
	var disabled bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL,protected_membership_epoch FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target).Scan(&disabled, &epoch); err != nil || !disabled {
		t.Fatalf("Q30 disabled source image missing: disabled=%t epoch=%d err=%v", disabled, epoch, err)
	}
	return target, epoch
}

// pp10Q30AdvanceFrontier is shared by the native positive and physical driver:
// A+1 is a real approval and A+2 a fresh guarded re-enable, never fixture SQL.
func pp10Q30AdvanceFrontier(t *testing.T, fx *pp10ContinuityFixture, target string, completed authority.HeadInfo) authority.HeadInfo {
	t.Helper()
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	if completed.CompletionRoot == authority.ZeroDigest || completed.ControlSlot.Kind != "" {
		t.Fatal("Q30 frontier lacks an exact terminal completion")
	}
	request := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	if _, err := readApproveWithResult(t, fx.http, "erin", request); err != nil {
		t.Fatalf("Q30 A+1 actual approval: %v", err)
	}
	first, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || first.AuthorityHead != completed.AuthorityHead+1 || first.CompletionRoot != completed.CompletionRoot {
		t.Fatalf("Q30 A+1 exact root/frontier: err=%v head=%+v", err, first)
	}
	actor := store.Principal{TenantID: fx.http.e.tenant, UserID: fx.http.e.users["carol"]}
	if err := pp10EpochInspection(t, fx, fx.guarded).SetUserEnabled(fx.http.ctx, actor, target, true); err != nil {
		t.Fatalf("Q30 A+2 fresh guarded re-enable: %v", err)
	}
	advanced, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || advanced.AuthorityHead != completed.AuthorityHead+2 || advanced.CompletionRoot != completed.CompletionRoot {
		t.Fatalf("Q30 A+2 exact root/frontier: err=%v head=%+v", err, advanced)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, advanced); err != nil {
		t.Fatal(err)
	}
	var approval, enable int
	for _, rec := range chain {
		if rec.Position <= completed.AuthorityHead || rec.Position > advanced.AuthorityHead {
			continue
		}
		if rec.CompletionRoot != completed.CompletionRoot {
			t.Fatal("Q30 ordinary transition changed historical completion root")
		}
		var payload authority.TransitionPayload
		if err := json.Unmarshal(rec.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if rec.Position == completed.AuthorityHead+1 && rec.Kind == authority.KindApprove {
			approval++
		}
		if rec.Position == completed.AuthorityHead+2 && rec.Kind == authority.KindEpochAdvance && payload.Kind == "epoch_advance" && payload.SubKind == "re-enable" && payload.GrantTable == "users" && payload.GrantID == target && payload.ActorID == actor.UserID {
			enable++
		}
	}
	if approval != 1 || enable != 1 {
		t.Fatalf("Q30 actual positioned approval/re-enable missing: approval=%d enable=%d", approval, enable)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	t.Logf("PP10_Q30_FRONTIER approval_position=%d reenable_position=%d completion_root=%s", first.AuthorityHead, advanced.AuthorityHead, advanced.CompletionRoot)
	return advanced
}

// pp10Q30ImageState observes every durable table row and sequence value in the
// owned fixture schema, not just authority/grant projections. The legacy target
// argument is deliberately not a filter. No database values are printed.
func pp10Q30ImageState(t *testing.T, fx *pp10ContinuityFixture, _ string) string {
	t.Helper()
	tx, err := fx.http.e.st.DB.BeginTx(fx.http.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(fx.http.ctx)
	rows, err := tx.Query(fx.http.ctx, `SELECT n.nspname,c.relname,c.relkind::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind IN ('r','p','S') ORDER BY c.relname COLLATE "C"`)
	if err != nil {
		t.Fatal(err)
	}
	type relation struct{ schema, name, kind string }
	var relations []relation
	for rows.Next() {
		var r relation
		if err := rows.Scan(&r.schema, &r.name, &r.kind); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		relations = append(relations, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		t.Fatal(err)
	}
	state := make(map[string]json.RawMessage, len(relations))
	for _, r := range relations {
		name := pgx.Identifier{r.schema, r.name}.Sanitize()
		query := `SELECT COALESCE(jsonb_agg(to_jsonb(v) ORDER BY to_jsonb(v)::text COLLATE "C"),'[]'::jsonb)::text FROM ` + name + ` AS v`
		if r.kind == "S" {
			query = `SELECT jsonb_build_object('last_value',last_value,'is_called',is_called)::text FROM ` + name
		}
		var raw string
		if err := tx.QueryRow(fx.http.ctx, query).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		state[r.kind+":"+r.name] = json.RawMessage(raw)
	}
	for _, required := range []string{"r:audit_log", "r:synthetic_recovery_audit", "r:synthetic_recovery_steps", "r:synthetic_control_acknowledgments", "r:synthetic_authority_position", "S:audit_log_id_seq"} {
		if _, ok := state[required]; !ok {
			t.Fatalf("durable snapshot missing required relation %s", required)
		}
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func pp10Q30CheckUserState(t *testing.T, fx *pp10ContinuityFixture, target string, disabled bool, epoch int64) {
	t.Helper()
	var gotDisabled bool
	var gotEpoch int64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL,protected_membership_epoch FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target).Scan(&gotDisabled, &gotEpoch); err != nil || gotDisabled != disabled || gotEpoch != epoch {
		t.Fatalf("Q30 rollback re-enable provenance changed: disabled=%t/%t epoch=%d/%d err=%v", gotDisabled, disabled, gotEpoch, epoch, err)
	}
}

// Native admission-barrier evidence only; no physical rollback or mTLS claim.
func TestPP10Q30ActualApprovalReenableFrontier(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	target, disabledEpoch := pp10Q30PrepareDisabledUser(t, fx)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	pp10CompleteEmptyRecovery(t, fx, svc, id, generation, &barrier)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	completed, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pp10Q30AdvanceFrontier(t, fx, target, completed)
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	beforeRetry := pp10Q30ImageState(t, fx, target)
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatalf("Q30 exact historical completion lookup after A+1/A+2: %v", err)
	}
	if pp10Q30ImageState(t, fx, target) != beforeRetry {
		t.Fatal("Q30 exact historical retry changed fixture-schema table rows or sequence values")
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation+1); err == nil {
		t.Fatal("Q30 wrong-generation historical retry was not refused")
	}
	if pp10Q30ImageState(t, fx, target) != beforeRetry {
		t.Fatal("Q30 refused historical retry changed fixture-schema table rows or sequence values")
	}
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
}
