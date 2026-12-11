package testdb

import "testing"

// The group-missing skip in Runtime is records-only (RC4-a correction).
// Cluster-wide groups cannot be made absent inside a shared test cluster,
// so the fail/no-fail decision itself is pinned here and the records-only
// skip is exercised end-to-end on a predecessor-only schema by
// TestRuntimeGroupGuards (internal/testdb/testdb_groups_test.go).
func TestMissingGroupToleratedRecordsOnly(t *testing.T) {
	if !missingGroupTolerated("charter_records_app") {
		t.Fatal("charter_records_app absence must be tolerated (pre-0024 schemas)")
	}
	for _, g := range []string{"charter_workspace_app", "charter_evidence_app", "charter_budget_app", "", "PUBLIC"} {
		if missingGroupTolerated(g) {
			t.Fatalf("absence of %q must fail Runtime, not be skipped", g)
		}
	}
}
