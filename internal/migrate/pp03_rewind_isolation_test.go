package migrate_test

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rewindReserveToPre0013 rewinds a fully migrated schema to the exact
// 0012-era ledger shape the PP03 upgrade starts from: the 0006 reserve
// function (with the ACL and search_path pin 0006 applied right after
// creating it), the legacy (tenant, project, key) uniqueness, and the 0013
// migration row removed.
func rewindReserveToPre0013(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	// Rewind only the PP03 change: restore the 0006 reserve function and the
	// (tenant,project,key) uniqueness, and drop the ledger row. No CASCADE.
	old, err := migrations.FS.ReadFile("0006_governed_budget.sql")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?s)CREATE FUNCTION evidence_budget_reserve\(.*?END \$\$;`).Find(old)
	if fn == nil {
		t.Fatal("0006 reserve function not found")
	}
	if _, err := pool.Exec(ctx, `DROP INDEX evidence_budget_caller_key_idx; DROP FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint)`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(fn)); err != nil {
		t.Fatal(err)
	}
	// 0006 applied this ACL immediately after creating the function (REVOKE
	// FROM PUBLIC, GRANT EXECUTE to charter_budget_app) and re-pinned its
	// search_path in 0006's closing DO block (ALTER FUNCTION ... SET
	// search_path TO pg_catalog, <schema>, pg_temp). Restoring only the body
	// would leave the SECURITY DEFINER function with the default ACL (EXECUTE
	// granted to PUBLIC) for the rest of the test: charter_workspace_app is a
	// cluster-wide role holding USAGE on every migrated test schema, so every
	// concurrently running package that checks its serving credential would
	// fail. Restoring the ACL without the pin fails the other way: the budget
	// runtime check whitelists only the pinned, owner-held budget functions,
	// so a granted-but-unpinned function fails concurrent CheckBudgetRuntime.
	// Restore the exact 0006 post-create state.
	if _, err := pool.Exec(ctx, `REVOKE ALL ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) TO charter_budget_app`); err != nil {
		t.Fatal(err)
	}
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	if _, err := pool.Exec(ctx, `ALTER FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) SET search_path TO pg_catalog,`+pgx.Identifier{schema}.Sanitize()+`,pg_temp`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE evidence_budget_reservations ADD CONSTRAINT legacy_key_unique UNIQUE(tenant_id,project_id,idempotency_key);
		DELETE FROM schema_migrations WHERE version='0013_reservation_turn_identity.sql'`); err != nil {
		t.Fatal(err)
	}
}

// The PP03 rewind recreates the 0006-era SECURITY DEFINER reserve function in
// the test schema. charter_workspace_app is a cluster-wide role that holds
// USAGE on every migrated test schema (migration 0005) and is shared by every
// concurrently running test package, and the serving runtime topology check
// rejects any application SECURITY DEFINER function the workspace credential
// can execute — scanning every schema the role can see, not only its own. A
// rewind that restores only the function body leaves the recreated function
// with the default ACL (EXECUTE granted to PUBLIC) for the remainder of the
// test, which fails any concurrently running CheckWorkspaceRuntime with
// "can execute application SECURITY DEFINER code": the nondeterministic
// main CI failure observed in run 46457992685, job 141986130782. The budget
// runtime check must equally stay safe across the rewind, through the
// whitelist that admits exactly the pinned, owner-held budget functions.
func TestPP03RewindKeepsServingCredentialsSafe(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	rewindReserveToPre0013(t, pool)
	creds := testdb.Runtime(t, pool)
	// A distinct restricted budget login, exactly as a deployment and the C05
	// integration test provision it.
	suffix := strings.ReplaceAll(evidence.NewUUID(), "-", "")
	budgetLogin := "charter_budget_probe_" + suffix
	if _, err := pool.Exec(ctx, "CREATE ROLE "+budgetLogin+" LOGIN PASSWORD '"+suffix+"'; GRANT charter_budget_app TO "+budgetLogin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "DROP ROLE "+budgetLogin); err != nil {
			t.Error(err)
		}
	})
	cfg := pool.Config()
	cfg.ConnConfig.User = budgetLogin
	cfg.ConnConfig.Password = suffix
	budgetPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(budgetPool.Close)
	check := func(phase string) {
		t.Helper()
		if err := evidence.CheckWorkspaceRuntime(ctx, creds.Workspace); err != nil {
			t.Fatalf("workspace serving credential unsafe after %s: %v", phase, err)
		}
		if err := evidence.CheckBudgetRuntime(ctx, budgetPool); err != nil {
			t.Fatalf("budget serving credential unsafe after %s: %v", phase, err)
		}
	}
	check("rewind to the 0012-era ledger")
	applied, err := migrate.Up(ctx, pool)
	if err != nil || len(applied) != 1 || applied[0] != "0013_reservation_turn_identity.sql" {
		t.Fatalf("re-applying 0013: applied=%v err=%v", applied, err)
	}
	check("re-application of 0013")
	// The exact identity the poisoned state exposed: the reserve function must
	// not be executable by the shared workspace group. Queried through the
	// workspace login, which is a member of the group and may inspect it.
	var executable bool
	if err := creds.Workspace.QueryRow(ctx, `SELECT pg_catalog.has_function_privilege('charter_workspace_app','evidence_budget_reserve(uuid, uuid, uuid, text, text, text, text, text, bigint, bigint)','EXECUTE')`).Scan(&executable); err != nil || executable {
		t.Fatalf("workspace group can execute the reserve function after 0013 re-application: %v %v", executable, err)
	}
}
