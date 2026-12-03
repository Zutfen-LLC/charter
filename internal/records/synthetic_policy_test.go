package records_test

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/testdb"
)

func TestSyntheticInspectionRuntimeCannotRewriteAuthorityHistory(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	for _, c := range []struct {
		role, relation, privilege string
		want                      bool
	}{
		{"charter_synthetic_inspection", "synthetic_preserve_duties", "SELECT", true},
		{"charter_synthetic_inspection", "synthetic_preserve_duties", "INSERT", false},
		{"charter_synthetic_inspection", "synthetic_preserve_duties", "UPDATE", false},
		{"charter_synthetic_inspection", "synthetic_inspection_policy_revisions", "INSERT", true},
		{"charter_synthetic_inspection", "synthetic_inspection_policy_revisions", "UPDATE", false},
		{"charter_synthetic_inspection", "synthetic_inspection_requests", "UPDATE", false},
		{"charter_synthetic_inspection", "synthetic_inspection_audit", "INSERT", true},
		{"charter_synthetic_inspection", "synthetic_inspection_audit", "UPDATE", false},
		{"charter_workspace_app", "synthetic_inspection_requests", "INSERT", false},
		{"charter_evidence_app", "synthetic_inspection_requests", "SELECT", false},
	} {
		var got bool
		if err := pool.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3)`, c.role, c.relation, c.privilege).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s %s %s = %v, want %v", c.role, c.privilege, c.relation, got, c.want)
		}
	}
}
