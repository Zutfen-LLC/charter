package server

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

func TestSyntheticInspectionStartupRequiresPolicySeed(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	r, identity := testdb.SyntheticRuntime(t, e.st.DB)
	storage := &inspectionStorageFixture{}
	service := &records.Service{Store: &records.Store{DB: r}, Backend: storage, Storage: storage, Retained: true}
	start := func(want bool, at string) {
		t.Helper()
		h, err := NewSyntheticInspection(ctx, e.auth.Verifier, identity, service, storage.readback)
		if (err == nil) != want || (h != nil) != want {
			t.Errorf("startup with %s seed: want allow=%v, got handler=%v err=%v", at, want, h != nil, err)
		}
	}
	start(false, "missing")
	var count int
	if err := e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_policy_revisions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("startup must not insert defaults: %d %v", count, err)
	}
	if _, err := e.st.DB.Exec(ctx, `INSERT INTO synthetic_inspection_policy_revisions
		(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
		SELECT p.tenant_id,p.matter_id,p.id,1,0,$2,ARRAY[$3::uuid],ARRAY[$4::uuid],100,'records_desk'
		FROM projects p WHERE p.id=$1`, e.p1, e.users["carol"], e.users["zed"], e.users["alice"]); err != nil {
		t.Fatal(err)
	}
	start(false, "foreign-approver")
	if _, err := e.st.DB.Exec(ctx, `UPDATE synthetic_inspection_policy_revisions SET approvers=ARRAY[$1::uuid] WHERE project_id=$2`, e.users["erin"], e.p1); err != nil {
		t.Fatal(err)
	}
	start(true, "valid")
}
