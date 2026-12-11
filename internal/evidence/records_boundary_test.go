package evidence_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RC4-a (#33 AC-05): CheckWorkspaceRuntime refuses a workspace login that
// gains a records-table write or loses the tenant_roles records guard, and
// completes promptly even on a single-connection pool (the guard probe must
// not deadlock against the check's own snapshot transaction).
func TestRC4ACheckWorkspaceRuntimeRefusesRecordsWrites(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("baseline workspace login rejected: %v", err)
	}
	// Records-table write privilege is refused.
	if _, err := owner.Exec(ctx, `GRANT INSERT ON holds TO `+c.WorkspaceRole); err != nil {
		t.Fatal(err)
	}
	err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace)
	if err == nil || !strings.Contains(err.Error(), "holds") {
		t.Fatalf("workspace INSERT on holds not refused: %v", err)
	}
	if _, err := owner.Exec(ctx, `REVOKE INSERT ON holds FROM `+c.WorkspaceRole); err != nil {
		t.Fatal(err)
	}
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("workspace login rejected after revoke: %v", err)
	}
	// A disabled guard trigger is refused (probe + trigger catalog check).
	if _, err := owner.Exec(ctx, `ALTER TABLE tenant_roles DISABLE TRIGGER tenant_roles_records_guard`); err != nil {
		t.Fatal(err)
	}
	err = evidence.CheckWorkspaceRuntime(ctx, c.Workspace)
	if err == nil || !strings.Contains(err.Error(), "tenant_roles") {
		t.Fatalf("disabled guard trigger not refused: %v", err)
	}
	if _, err := owner.Exec(ctx, `ALTER TABLE tenant_roles ENABLE TRIGGER tenant_roles_records_guard`); err != nil {
		t.Fatal(err)
	}
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("workspace login rejected after trigger re-enable: %v", err)
	}
	// Single-connection pool: the check completes instead of deadlocking.
	cfg := c.Workspace.Config().Copy()
	cfg.MaxConns = 1
	one, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Close()
	checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := evidence.CheckWorkspaceRuntime(checkCtx, one); err != nil {
		t.Fatalf("single-connection workspace check: %v", err)
	}
}
