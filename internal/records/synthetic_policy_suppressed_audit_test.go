package records_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestSyntheticPolicyEditRefusesSuppressedAuditInsert(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	f.exec(`CREATE FUNCTION suppress_policy_edit_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RETURN NULL; END $$;
		CREATE TRIGGER suppress_policy_edit_audit BEFORE INSERT ON synthetic_inspection_audit
		FOR EACH ROW WHEN (NEW.action='policy_edit') EXECUTE FUNCTION suppress_policy_edit_audit()`)

	next := f.policy
	next.LifetimeSeconds--
	if revision, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, 1, next); !errors.Is(err, records.ErrSyntheticUnavailable) || revision != 0 {
		t.Fatalf("suppressed audit edit result = (%d, %v), want (0, ErrSyntheticUnavailable)", revision, err)
	}
	var revisions, auditRows int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_policy_revisions WHERE tenant_id=$1 AND matter_id=$2`, f.tenant, f.m1).Scan(&revisions); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_audit WHERE tenant_id=$1 AND matter_id=$2 AND action='policy_edit'`, f.tenant, f.m1).Scan(&auditRows); err != nil {
		t.Fatal(err)
	}
	if revisions != 1 || auditRows != 0 {
		t.Fatalf("suppressed audit left durable state: revisions=%d audit_rows=%d", revisions, auditRows)
	}
}
