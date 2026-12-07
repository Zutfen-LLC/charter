//go:build pp10continuity

package server

import (
    "encoding/json"
    "net/http"
    "testing"

    "github.com/Zutfen-LLC/charter/internal/authority"
)

// This tests the forward typed grant binding. The reduced authenticated
// projection does not contain request_id; its independent binding remains open.
func TestPP10MembershipForwardGrantIdentity(t *testing.T) {
    fx := newPP10ContinuityFixture(t)
    ctx, tenant := fx.http.ctx, fx.http.e.tenant
    req := fx.http.propose(t)
    path, body := approveMembershipRequest(req)
    before, err := fx.serving.Head(ctx, tenant); if err != nil { t.Fatal(err) }
    fx.http.call(t, "", http.MethodPost, path, body, http.StatusUnauthorized)
    denied, err := fx.serving.Head(ctx, tenant); if err != nil { t.Fatal(err) }
    if denied.SlotHead != before.SlotHead || denied.AuthorityHead != before.AuthorityHead { t.Fatal("unauthenticated refusal appended authority") }
    grant := fx.http.grant(t, req)
    var storedRequest string
    if err := fx.http.records.QueryRow(ctx, `SELECT request_id::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, tenant, grant.ID).Scan(&storedRequest); err != nil || storedRequest != req.ID { t.Fatalf("committed grant/request join: request=%q err=%v", storedRequest, err) }
    check := func() {
        t.Helper()
        head, err := fx.serving.Head(ctx, tenant); if err != nil { t.Fatal(err) }
        chain, err := fx.serving.Chain(ctx, tenant, 0); if err != nil { t.Fatal(err) }
        if err := fx.serving.VerifyChain(chain, head); err != nil { t.Fatal(err) }
        var approval *authority.Record
        for i := range chain { if chain[i].Kind == authority.KindApprove && chain[i].Position == head.AuthorityHead { approval = &chain[i] } }
        if approval == nil { t.Fatal("missing positioned approval") }
        var p authority.TransitionPayload
        if err := json.Unmarshal(approval.Payload, &p); err != nil { t.Fatal(err) }
        var intent authority.IntentPayload
        found := false
        for _, record := range chain { if record.Kind == authority.KindIntent && record.Slot+1 == approval.Slot { if err := json.Unmarshal(record.Payload, &intent); err != nil { t.Fatal(err) }; found = true } }
        if !found || p.IntentID == "" || intent.IntentID != p.IntentID || intent.Transition.IntentID != p.IntentID || p.GrantTable != "synthetic_membership_grants" || intent.Transition.GrantTable != p.GrantTable || p.GrantID != grant.ID || intent.Transition.GrantID != grant.ID { t.Fatalf("signed intent and positioned approval do not bind committed grant %s for request %s: intent=%+v approval=%+v", grant.ID, req.ID, intent, p) }
        t.Logf("verified positioned approval and phase-0 intent bind committed grant %s; PG request=%s; authenticated request_id absent", grant.ID, req.ID)
    }
    check()
    retry := fx.http.grant(t, req)
    if retry.ID != grant.ID || !retry.ExpiresAt.Equal(grant.ExpiresAt) { t.Fatalf("retry changed grant: first=%+v retry=%+v", grant, retry) }
    check()
}
