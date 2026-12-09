//go:build pp10continuity

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/oidc"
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

// The legacy producer omitted GrantID even though its captured before image
// contained the public grant. Resolution must not infer the internal row ID.
func TestPP10Q18InspectionHistoricalIncompleteRefuses(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	var s pp10Surface
	for _, x := range pp10AllSurfaces(t, fx) {
		if x.ID == "I" {
			s = x
		}
	}
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	h0, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := json.Marshal(map[string]any{"grant_id": s.Grant, "revoked_at": nil})
	if err != nil {
		t.Fatal(err)
	}
	id := "legacy-incomplete-inspection-revoke"
	tr := authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_inspection_requests", ActorID: fx.http.e.users["erin"], IntentID: id, Applied: applied}
	payload, err := json.Marshal(authority.IntentPayload{IntentID: id, Transition: tr})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fx.serving.Append(ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: tenant, ExpectedSlot: h0.SlotHead + 1, ExpectedAuthorityHead: h0.AuthorityHead, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	h1, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain1, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain1, h1) != nil {
		t.Fatalf("legacy chain: %v", err)
	}
	pp10RequireGateState(t, fx, records.GateClosedTransition)
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatal(err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	inspection.ResolveOutstanding(ctx, tenant)
	h2, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain2, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain2, h2) != nil {
		t.Fatalf("post-resolution chain: %v", err)
	}
	if h2.SlotHead != h1.SlotHead || len(h2.UnresolvedIntents) != 1 || len(chain2) != len(chain1) {
		t.Fatal("incomplete legacy intent was resolved")
	}
	for i := range chain1 {
		if chain1[i].Digest != chain2[i].Digest {
			t.Fatal("legacy chain rewritten")
		}
	}
	var revoked bool
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, tenant, s.Grant).Scan(&revoked); err != nil || revoked {
		t.Fatalf("legacy target mutated revoked=%t: %v", revoked, err)
	}
	pp10RequireGateState(t, fx, records.GateClosedTransition)
	pp10SurfaceRead(t, fx, s, 503)
}

func TestPP10Q18InspectionForeignTenantDenial(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	var s pp10Surface
	for _, x := range pp10AllSurfaces(t, fx) {
		if x.ID == "I" {
			s = x
		}
	}
	f := fx.http
	if err := fx.handoff.Bootstrap(f.ctx, f.e.otherTen, fx.lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(f.ctx); err != nil {
		t.Fatal(err)
	}
	verifier, err := oidc.NewVerifier(oidc.Config{Issuer: f.e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: f.e.idp.Scope, Keys: &oidc.JWKSFetcher{URL: f.e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.foreign, err = NewSyntheticProtectedReadsGated(f.ctx, verifier, f.identity, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	hA, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	hB, err := fx.serving.Head(f.ctx, f.e.otherTen)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{s.Grant, "00000000-0000-4000-8000-000000000000"} {
		body := f.call(t, "B:zed", http.MethodPost, "/v1/synthetic/inspection/grants/"+id+"/revoke", "", 404)
		if body != "{\"error\":\"not found\"}\n" {
			t.Fatalf("foreign denial %q", body)
		}
	}
	nextA, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	nextB, err := fx.serving.Head(f.ctx, f.e.otherTen)
	if err != nil {
		t.Fatal(err)
	}
	if hA.SlotHead != nextA.SlotHead || hB.SlotHead != nextB.SlotHead {
		t.Fatal("foreign denial changed authority chain")
	}
	pp10SurfaceRead(t, fx, s, 200)
}
