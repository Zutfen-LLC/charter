//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

type f04RecordingAC struct {
	*authority.Client
	kinds []authority.Kind
}

func (a *f04RecordingAC) Append(ctx context.Context, r *authority.AppendRequest) (*authority.Record, authority.HeadInfo, error) {
	a.kinds = append(a.kinds, r.Kind)
	return a.Client.Append(ctx, r)
}

func TestF04PendingClosesBothControlClasses(t *testing.T) {
	for _, class := range []string{"recovery", "handoff"} {
		t.Run(class, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			ctx := fx.http.ctx
			tenant := fx.http.e.tenant
			surface := pp10AllSurfaces(t, fx)[0]
			before := pp10SurfaceAllows(t, fx, surface)
			h, err := fx.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			var kind authority.Kind
			var payload []byte
			if class == "recovery" {
				kind = authority.KindRecoveryAdmission
				payload, _ = json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "gate", Generation: 1, PriorLineage: h.ActiveLineage})
			} else {
				kind = authority.KindLineageFence
				payload, _ = json.Marshal(authority.LineageFencePayload{HandoffID: "gate", Generation: 1, PriorLineage: h.ActiveLineage})
			}
			p1 := authority.AppendRequest{Kind: kind, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: class, ID: "gate", Generation: 1}}
			body, _ := json.Marshal(authority.FencePendingPayload{ControlClass: class, OpID: "gate", Generation: 1, Request: p1})
			if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: body, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
				t.Fatal(err)
			}
			response := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("pending %s gate status %d", class, response.Code)
			}
			if after := pp10SurfaceAllows(t, fx, surface); after != before {
				t.Fatalf("allow rows %d -> %d", before, after)
			}
		})
	}
}

func TestF04PendingReadbackPrecedesAdmission(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	release, probe, err := records.AcquireTenantBoundary(ctx, fx.guarded, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-order", Generation: 1, PriorLineage: h.ActiveLineage})
	ac := &f04RecordingAC{Client: fx.operator}
	probes := 0
	rec, err := records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "f04-order", 1, &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}, func() error {
		probes++
		if len(ac.kinds) != 1 || ac.kinds[0] != authority.KindFencePending {
			t.Fatalf("probe before P0 readback: %v", ac.kinds)
		}
		return probe()
	})
	if err != nil {
		t.Fatal(err)
	}
	if probes != 1 || len(ac.kinds) != 2 || ac.kinds[1] != authority.KindRecoveryAdmission || rec.Slot != h.SlotHead+2 {
		t.Fatalf("order=%v probes=%d record=%+v", ac.kinds, probes, rec)
	}
}

func TestF04ProbeFailureRetainsP0AndDoesNotDispatchP1(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	release, _, err := records.AcquireTenantBoundary(ctx, fx.guarded, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-probe", Generation: 1, PriorLineage: h.ActiveLineage})
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	ac := &f04RecordingAC{Client: fx.operator}
	_, err = records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "f04-probe", 1, req, func() error { return errors.New("lost boundary") })
	if !errors.Is(err, records.ErrFenceAppendUnresolved) {
		t.Fatalf("expected unresolved: %v", err)
	}
	if len(ac.kinds) != 1 || ac.kinds[0] != authority.KindFencePending {
		t.Fatalf("unexpected dispatches: %v", ac.kinds)
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "pending" {
		t.Fatalf("pending state: %+v %v", h.ControlSlot, err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m == nil || m.OpID != "f04-probe" {
		t.Fatalf("pending marker: %+v %v", m, err)
	}
}

func TestF04AdoptHandoffChainPendingWithoutMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.LineageFencePayload{HandoffID: "f04-handoff-adopt", Generation: 1, PriorLineage: h.ActiveLineage})
	p1 := authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: "f04-handoff-adopt", Generation: 1}}
	p0, _ := json.Marshal(authority.FencePendingPayload{ControlClass: "handoff", OpID: "f04-handoff-adopt", Generation: 1, Request: p1})
	if _, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: p0, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{}); err == nil {
		t.Fatal("missing drain evidence unexpectedly accepted")
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "fenced" || h.ControlSlot.ID != "f04-handoff-adopt" {
		t.Fatalf("adoption state %+v %v", h.ControlSlot, err)
	}
}

func TestF04AdoptChainPendingWithoutMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-adopt", Generation: 1, PriorLineage: h.ActiveLineage})
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "f04-adopt", Generation: 1}}
	p0, _ := json.Marshal(authority.FencePendingPayload{ControlClass: "recovery", OpID: "f04-adopt", Generation: 1, Request: p1})
	_, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: p0, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead})
	if err != nil {
		t.Fatal(err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker should be absent: %+v %v", m, err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, err := svc.Admission(ctx, tenant)
	if err != nil || id != "f04-adopt" || gen != 1 {
		t.Fatalf("adoption %q %d: %v", id, gen, err)
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "admitted" || h.ControlSlot.ID != id {
		t.Fatalf("adoption state %+v %v", h.ControlSlot, err)
	}
}
