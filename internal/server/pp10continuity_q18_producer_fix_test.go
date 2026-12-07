//go:build pp10continuity

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestPP10Q18InspectionProducerBindingAndDenials(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	var s pp10Surface
	for _, x := range pp10AllSurfaces(t, fx) {
		if x.ID == "I" {
			s = x
		}
	}
	if s.Grant == "" {
		t.Fatal("missing inspection fixture")
	}
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	var requestID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, tenant, s.Grant).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	h0, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain0, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain0, h0) != nil {
		t.Fatalf("initial chain: %v", err)
	}
	missing := "00000000-0000-4000-8000-000000000000"
	for _, tc := range []struct{ actor, id string }{{"alice", s.Grant}, {"bob", s.Grant}, {"erin", missing}} {
		body := fx.http.call(t, tc.actor, http.MethodPost, "/v1/synthetic/inspection/grants/"+tc.id+"/revoke", "", 404)
		if body != "{\"error\":\"not found\"}\n" {
			t.Fatalf("denial body=%q", body)
		}
	}
	h1, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain1, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain1, h1) != nil {
		t.Fatalf("denial chain: %v", err)
	}
	if h1.SlotHead != h0.SlotHead || h1.AuthorityHead != h0.AuthorityHead || len(chain1) != len(chain0) {
		t.Fatal("denial appended authority event")
	}
	pp10SurfaceRead(t, fx, s, 200)
	fx.http.call(t, "erin", http.MethodPost, "/v1/synthetic/inspection/grants/"+s.Grant+"/revoke", "", 204)
	h2, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain2, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain2, h2) != nil {
		t.Fatalf("normal chain: %v", err)
	}
	var intent authority.IntentPayload
	var transition authority.TransitionPayload
	foundIntent, foundRevoke := false, false
	for _, r := range chain2[len(chain1):] {
		if r.Kind == authority.KindIntent && json.Unmarshal(r.Payload, &intent) == nil && intent.Transition.Kind == "revoke" {
			foundIntent = true
		}
		if r.Kind == authority.KindRevoke && json.Unmarshal(r.Payload, &transition) == nil {
			foundRevoke = true
		}
	}
	if !foundIntent || !foundRevoke || intent.Transition.GrantID != requestID || transition.GrantID != requestID || transition.IntentID != intent.IntentID {
		t.Fatalf("wrong normal binding intent=%+v transition=%+v", intent, transition)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	pp10SurfaceRead(t, fx, s, 404)
}
