package records_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

func TestSyntheticInspectionOrganizationsKeepIndependentPolicyAndEscalation(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	grantA := f.approve(f.request())
	newUser := func(name string) string {
		t.Helper()
		id, err := f.st.CreateUser(ctx, f.other, "sub-"+name, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	f.u["officer-b"] = newUser("officer-b")
	bOwner, bReviewer, bEditor := newUser("alternate-b"), newUser("reviewer-b"), newUser("editor-b")
	if err := f.st.SeedRole(ctx, f.other, f.u["officer-b"], store.RoleRecordsOfficer); err != nil {
		t.Fatal(err)
	}
	otherProject, err := f.st.CreateProject(ctx, f.other, "Inspection project B")
	if err != nil {
		t.Fatal(err)
	}
	var otherMatter string
	if err := f.pool.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, otherProject).Scan(&otherMatter); err != nil {
		t.Fatal(err)
	}
	policy := records.SyntheticPolicy{Editor: bEditor, Approvers: []string{bOwner}, Reviewers: []string{bReviewer}, LifetimeSeconds: 37, Escalation: "alternate_desk"}
	f.seedPolicy(f.other, otherMatter, otherProject, "officer-b", policy)
	turn := evidence.NewUUID()
	ref := evidence.VersionRef{Key: "fixture-b/events/" + turn, Version: "immutable-v1"}
	f.fb.addCommitTurn(evidence.TurnIdentity{TenantID: f.other, ProjectID: otherProject, MatterID: otherMatter, CustodianID: bReviewer, TurnID: turn, RecordedAt: time.Now().Add(-time.Hour)}, []fakeCommit{{slot: ref}})
	bOfficer := store.Principal{TenantID: f.other, UserID: f.u["officer-b"]}
	bApprove, bRead, bEdit := store.Principal{TenantID: f.other, UserID: bOwner}, store.Principal{TenantID: f.other, UserID: bReviewer}, store.Principal{TenantID: f.other, UserID: bEditor}
	hold, err := f.svc.PlaceSynthetic(ctx, bOfficer, records.Scope{MatterID: otherMatter}, "independent B fixture", "b-fixture")
	if err != nil || hold.State != records.HoldEffective {
		t.Fatalf("B preservation: %v", err)
	}
	// A scoped officer's own matter is auditable, but a substituted hold
	// from B must be indistinguishable from an absent hold and never logged.
	for _, id := range []string{hold.ID, evidence.NewUUID()} {
		in := f.in
		in.Hold = id
		before := auditCursor(f)
		if result, err := f.api.Request(ctx, f.principal("carol"), in); !errors.Is(err, records.ErrNotFound) || result != (records.SyntheticRequestResult{}) {
			t.Fatalf("foreign or absent hold did not yield the same refusal: %v", err)
		}
		expectSyntheticRefusal(f, before, "carol", "request", "deny", "selection_mismatch", "", "")
	}
	sel := records.SyntheticSelection{Project: otherProject, Matter: otherMatter, Turn: turn, Hold: hold.ID}
	b, err := records.NewSyntheticInspectionStore(f.svc, func(_ context.Context, tenant string, scope records.SyntheticSelection) (records.SyntheticEventSet, error) {
		if tenant != f.other || scope != sel {
			return records.SyntheticEventSet{}, errors.New("unknown B fixture scope")
		}
		return records.SyntheticEventSet{Events: []byte(syntheticEvents), Refs: []records.VersionRef{records.VersionRef(ref)}, ValidUntil: time.Now().Add(time.Minute)}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	request := records.SyntheticRequest{SyntheticSelection: sel, Reviewer: bReviewer, Purpose: "only B evidence"}
	r, err := b.Request(ctx, bOfficer, request)
	if err != nil || r.ID == "" {
		t.Fatalf("B request: %v", err)
	}
	if _, err := b.Approve(ctx, f.principal("erin"), r.ID, r.Digest); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("A owner could approve B: %v", err)
	}
	grantB, err := b.Approve(ctx, bApprove, r.ID, r.Digest)
	if err != nil {
		t.Fatalf("B approval: %v", err)
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_requests WHERE
		(tenant_id=$1 AND grant_id=$2 AND expires_at=approved_at+interval '100 seconds') OR
		(tenant_id=$3 AND grant_id=$4 AND expires_at=approved_at+interval '37 seconds')`, f.tenant, grantA.ID, f.other, grantB.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("tenant-specific grant lifetimes: %d %v", count, err)
	}
	if got, err := b.Inspect(ctx, bRead, grantB.ID); err != nil || string(got) != syntheticEvents {
		t.Fatalf("B exact read: %v", err)
	}
	policy.Approvers = []string{bReviewer}
	if _, err := b.EditPolicy(ctx, bEdit, otherMatter, 1, policy); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Request(ctx, bOfficer, request); err != nil || got.ID != "" || got.Escalation != "alternate_desk" {
		t.Fatalf("B escalation granted authority: %v", err)
	}
	policy.Escalation = ""
	if _, err := b.EditPolicy(ctx, bEdit, otherMatter, 2, policy); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Request(ctx, bOfficer, request); err != nil || got.ID != "" || got.Escalation != "no_coverage" {
		t.Fatalf("B missing route not explicit: %v", err)
	}
	if got, err := b.Inspect(ctx, bRead, grantB.ID); err == nil || len(got) != 0 {
		t.Fatal("withdrawn B alternate did not revoke grant")
	}
	f.inspect(f.principal("alice"), grantA.ID, true)
	policyA := f.policy
	policyA.Approvers = nil
	if _, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, 1, policyA); err != nil {
		t.Fatal(err)
	}
	if got, err := f.api.Request(ctx, f.principal("carol"), f.in); err != nil || got.ID != "" || got.Escalation != "records_desk" {
		t.Fatalf("A escalation not isolated: %v", err)
	}
}
