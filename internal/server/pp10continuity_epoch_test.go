//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Compile-safe runtime discovery keeps feature absence as behavioral RED.
func TestPP10GuardedEpochFreshReenable(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	ctx := f.ctx
	var sessionUser, currentUser string
	var recoveryMember bool
	if err := fx.guarded.QueryRow(ctx, `SELECT session_user::text,current_user::text,
		pg_has_role(session_user,'charter_synthetic_recovery','MEMBER')`).Scan(&sessionUser, &currentUser, &recoveryMember); err != nil {
		t.Fatalf("guarded login census: %v", err)
	}
	if sessionUser != currentUser || sessionUser == "charter_synthetic_recovery" || !recoveryMember {
		t.Fatalf("fixture is not a distinct authenticated recovery login without role switching: session_user=%q current_user=%q recovery_member=%t", sessionUser, currentUser, recoveryMember)
	}
	service := *f.service
	service.Store = &records.Store{DB: fx.guarded}
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatalf("gate startup: %v", err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, &service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("guarded composition: %v", err)
	}
	type epochPort interface {
		SetUserEnabled(context.Context, store.Principal, string, bool) error
	}
	port, ok := any(inspection).(epochPort)
	if !ok {
		t.Fatal("guarded fresh re-enable API is absent")
	}
	actor := store.Principal{UserID: f.e.users["carol"], TenantID: f.e.tenant}
	target := f.e.users["alice"]
	oldSurfaces := pp10AllSurfaces(t, fx)
	for _, surface := range oldSurfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	var initialPosition uint64
	if err := f.e.st.DB.QueryRow(ctx, `SELECT position FROM synthetic_authority_position WHERE tenant_id=$1`, f.e.tenant).Scan(&initialPosition); err != nil {
		t.Fatal(err)
	}
	initialHead, err := fx.serving.Head(ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := port.SetUserEnabled(ctx, store.Principal{UserID: f.e.users["frank"], TenantID: f.e.tenant}, target, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("non-admin actor was not refused: %v", err)
	}
	servingInspection, err := records.NewGatedSyntheticInspectionStore(ctx, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("serving composition: %v", err)
	}
	servingPort, ok := any(servingInspection).(epochPort)
	if !ok || !errors.Is(servingPort.SetUserEnabled(ctx, actor, target, false), store.ErrNotFound) {
		t.Fatal("serving login was accepted by guarded epoch API")
	}
	var before int64
	if err := f.e.st.DB.QueryRow(ctx, `SELECT protected_membership_epoch FROM users WHERE id=$1`, target).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := port.SetUserEnabled(ctx, actor, target, false); err != nil {
		t.Fatalf("guarded disable: %v", err)
	}
	var disabledAt *string
	var afterDisable int64
	if err := f.e.st.DB.QueryRow(ctx, `SELECT disabled_at::text,protected_membership_epoch FROM users WHERE id=$1`, target).Scan(&disabledAt, &afterDisable); err != nil {
		t.Fatal(err)
	}
	if disabledAt == nil || afterDisable != before+1 {
		t.Fatalf("disable state mismatch: disabled=%v epoch_before=%d epoch_after=%d", disabledAt, before, afterDisable)
	}
	if err := port.SetUserEnabled(ctx, actor, target, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("same-state disable should refuse with ErrNotFound, got %v", err)
	}
	if err := port.SetUserEnabled(ctx, actor, target, true); err != nil {
		t.Fatalf("guarded re-enable: %v", err)
	}
	if err := f.e.st.DB.QueryRow(ctx, `SELECT disabled_at::text,protected_membership_epoch FROM users WHERE id=$1`, target).Scan(&disabledAt, &afterDisable); err != nil {
		t.Fatal(err)
	}
	if disabledAt != nil || afterDisable != before+2 {
		t.Fatalf("re-enable state mismatch: disabled=%v epoch_before=%d epoch_after=%d", disabledAt, before, afterDisable)
	}
	if err := port.SetUserEnabled(ctx, actor, target, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("same-state enable should refuse with ErrNotFound, got %v", err)
	}
	var disableCount, enableCount int
	if err := f.e.st.DB.QueryRow(ctx, `SELECT count(*) FILTER (WHERE action='user.disable'),count(*) FILTER (WHERE action='user.enable') FROM audit_log WHERE tenant_id=$1 AND actor_id=$2 AND detail->>'user_id'=$3`, f.e.tenant, actor.UserID, target).Scan(&disableCount, &enableCount); err != nil || disableCount != 1 || enableCount != 1 {
		t.Fatalf("admin audit tuple mismatch: disable=%d enable=%d err=%v", disableCount, enableCount, err)
	}
	var position, acked, pending int
	if err := f.e.st.DB.QueryRow(ctx, `SELECT p.position,p.acked_position,(SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=p.tenant_id) FROM synthetic_authority_position p WHERE tenant_id=$1`, f.e.tenant).Scan(&position, &acked, &pending); err != nil {
		t.Fatal(err)
	}
	head, err := fx.serving.Head(ctx, f.e.tenant)
	if err != nil || uint64(position) != initialPosition+2 || uint64(acked) != initialPosition+2 || pending != 0 || head.AuthorityHead != initialHead.AuthorityHead+2 {
		t.Fatalf("four-phase authority markers mismatch: position=%d acked=%d pending=%d head=%d err=%v", position, acked, pending, head.AuthorityHead, err)
	}
	chain, err := fx.serving.Chain(ctx, f.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var transitions []string
	for _, rec := range chain {
		if rec.Kind == authority.KindEpochAdvance {
			var payload authority.TransitionPayload
			if err := json.Unmarshal(rec.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			transitions = append(transitions, payload.SubKind)
		}
	}
	if len(transitions) != 2 || transitions[0] != "disable" || transitions[1] != "re-enable" {
		t.Fatalf("epoch transition authority records=%v", transitions)
	}
	if _, err := fx.http.records.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, f.e.tenant, target); err == nil {
		t.Fatal("serving login can update disabled_at")
	}
	// The explicit enable does not reset epoch-bound membership provenance.
	pp10SurfaceRead(t, fx, pp10SurfaceByID(t, oldSurfaces, "M"), http.StatusNotFound)
	for _, surface := range pp10AllSurfaces(t, fx) {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	t.Run("q26-reenable-never-auto-replays", func(t *testing.T) {
		pp10ReenableNotCarriedForward(t, newPP10ContinuityFixture(t))
	})
}

func pp10EpochInspection(t *testing.T, fx *pp10ContinuityFixture, pool *pgxpool.Pool) *records.SyntheticInspection {
	t.Helper()
	service := *fx.http.service
	service.Store = &records.Store{DB: pool}
	inspection, err := records.NewGatedSyntheticInspectionStore(fx.http.ctx, &service, fx.http.fixture.readback, records.NewAuthorityGate(fx.serving))
	if err != nil {
		t.Fatal(err)
	}
	return inspection
}

func TestPP10GuardedEpochAuditFailureRollsBack(t *testing.T) {
	for _, mode := range []string{"suppressed-insert", "deferred-commit"} {
		t.Run(mode, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			f, ctx := fx.http, fx.http.ctx
			inspection := pp10EpochInspection(t, fx, fx.guarded)
			actor := store.Principal{UserID: f.e.users["carol"], TenantID: f.e.tenant}
			target := f.e.users["alice"]
			if err := inspection.SetUserEnabled(ctx, actor, target, false); err != nil {
				t.Fatal(err)
			}
			dll := `CREATE FUNCTION epoch_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='user.enable' THEN RETURN NULL; END IF; RETURN NEW; END $$;
 CREATE TRIGGER epoch_audit_fault BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION epoch_audit_fault()`
			if mode == "deferred-commit" {
				dll = `CREATE FUNCTION epoch_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='user.enable' THEN RAISE EXCEPTION 'owned deferred epoch audit fault'; END IF; RETURN NEW; END $$;
 CREATE CONSTRAINT TRIGGER epoch_audit_fault AFTER INSERT ON audit_log DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION epoch_audit_fault()`
			}
			if _, err := f.e.st.DB.Exec(ctx, dll); err != nil {
				t.Fatal(err)
			}
			snapshot := func() string {
				var raw string
				if err := f.e.st.DB.QueryRow(ctx, `SELECT jsonb_build_array((SELECT to_jsonb(u) FROM users u WHERE id=$1),(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_log a),(SELECT to_jsonb(p) FROM synthetic_authority_position p WHERE tenant_id=$2))::text`, target, f.e.tenant).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			before := snapshot()
			head, err := fx.operator.Head(ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if err := inspection.SetUserEnabled(ctx, actor, target, true); err == nil {
				t.Fatal("re-enable succeeded without its durable administrative audit")
			}
			after, err := fx.operator.Head(ctx, f.e.tenant)
			if err != nil || after.AuthorityHead != head.AuthorityHead || after.SlotHead != head.SlotHead+1 || len(after.UnresolvedIntents) != 1 || snapshot() != before {
				t.Fatalf("failed audit committed enable/epoch/markers/authority: err=%v before=%+v after=%+v", err, head, after)
			}
			var pending int
			if err := f.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, f.e.tenant).Scan(&pending); err != nil || pending != 0 {
				t.Fatalf("failed epoch commit retained pending: count=%d err=%v", pending, err)
			}
			if records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, f.e.tenant) == records.GateOpenCurrent {
				t.Fatal("audit failure left protected authority open")
			}
		})
	}
}

func TestPP10GuardedEpochRefusalBoundaries(t *testing.T) {
	for _, name := range []string{"last-active-admin", "foreign-target", "closed-authority", "disabled-actor", "owner-login"} {
		t.Run(name, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			f, ctx := fx.http, fx.http.ctx
			actor := store.Principal{UserID: f.e.users["carol"], TenantID: f.e.tenant}
			target, pool := f.e.users["alice"], fx.guarded
			want, wantSlots := error(store.ErrNotFound), uint64(2)
			if name == "owner-login" {
				pool = f.e.st.DB
			}
			// Admit the composition while its lineage is current, then close
			// authority independently below. Constructor refusal is not the
			// guarded operation's closed-state regression.
			inspection := pp10EpochInspection(t, fx, pool)
			switch name {
			case "last-active-admin":
				target, want = actor.UserID, store.ErrForbidden
				var admins int
				if err := f.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM tenant_roles r JOIN users u ON u.id=r.user_id AND u.tenant_id=r.tenant_id WHERE r.tenant_id=$1 AND r.role='tenant_admin' AND u.disabled_at IS NULL`, f.e.tenant).Scan(&admins); err != nil || admins != 1 {
					t.Fatalf("last-admin positive precondition: count=%d err=%v", admins, err)
				}
			case "foreign-target":
				target = f.e.users["zed"]
			case "closed-authority":
				svc, err := recovery.NewService(fx.operator, fx.guarded)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := svc.Admission(ctx, f.e.tenant); err != nil {
					t.Fatal(err)
				}
				want, wantSlots = records.ErrGateClosed, 0
			case "disabled-actor":
				if _, err := f.e.st.DB.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, f.e.tenant, actor.UserID); err != nil {
					t.Fatal(err)
				}
				wantSlots = 0 // Active-actor refusal occurs before gate/intent.
			case "owner-login":
				pool, wantSlots = f.e.st.DB, 0
			}
			snapshot := func() string {
				var raw string
				if err := f.e.st.DB.QueryRow(ctx, `SELECT jsonb_build_array((SELECT jsonb_agg(jsonb_build_array(id,disabled_at,protected_membership_epoch) ORDER BY id) FROM users),(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_log a))::text`).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				return raw
			}
			before := snapshot()
			head, err := fx.operator.Head(ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if err := inspection.SetUserEnabled(ctx, actor, target, false); !errors.Is(err, want) {
				t.Fatalf("%s refusal=%v want=%v", name, err, want)
			}
			after, err := fx.operator.Head(ctx, f.e.tenant)
			if err != nil || after.AuthorityHead != head.AuthorityHead || after.SlotHead != head.SlotHead+wantSlots || len(after.UnresolvedIntents) != len(head.UnresolvedIntents) || after.ControlSlot != head.ControlSlot || snapshot() != before {
				t.Fatalf("%s refusal changed user/admin audit/authority/owner: err=%v before=%+v after=%+v", name, err, head, after)
			}
		})
	}
}
