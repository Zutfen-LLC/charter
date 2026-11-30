package migrate_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rewindReserveToPre0013 rewinds a fully migrated schema to the exact
// 0012-era ledger shape the PP03 upgrade starts from: the 0006 reserve
// function (with the ACL and search_path pin 0006 applied right after
// creating it), the legacy (tenant, project, key) uniqueness, and the 0013
// migration row removed.
func rewindReserveToPre0013(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if err := rewindReserve(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
}

func rewindReserve(ctx context.Context, pool *pgxpool.Pool) (err error) {
	old, err := migrations.FS.ReadFile("0006_governed_budget.sql")
	if err != nil {
		return err
	}
	fn := regexp.MustCompile(`(?s)CREATE FUNCTION evidence_budget_reserve\(.*?END \$\$;`).Find(old)
	if fn == nil {
		return errors.New("0006 reserve function not found")
	}
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	// Do not publish the predecessor between CREATE and ACL/search_path repair:
	// serving credential checks in other schemas can see every committed
	// SECURITY DEFINER function exposed to their cluster-wide roles. Publish
	// the repaired function, legacy uniqueness, and ledger change together.
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin PP03 rewind: %w", err)
	}
	defer func() {
		// A canceled statement context must not prevent cleanup.
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if rollbackErr := tx.Rollback(cleanup); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			err = errors.Join(err, fmt.Errorf("rollback PP03 rewind: %w", rollbackErr))
		}
	}()

	if _, err := tx.Exec(ctx, `DROP INDEX evidence_budget_caller_key_idx; DROP FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint)`); err != nil {
		return fmt.Errorf("drop 0013 index and function: %w", err)
	}
	if _, err := tx.Exec(ctx, string(fn)); err != nil {
		return fmt.Errorf("restore 0006 reserve function: %w", err)
	}
	if _, err := tx.Exec(ctx, `REVOKE ALL ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) TO charter_budget_app`); err != nil {
		return fmt.Errorf("restore 0006 reserve ACL: %w", err)
	}
	if _, err := tx.Exec(ctx, `ALTER FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) SET search_path TO pg_catalog,`+pgx.Identifier{schema}.Sanitize()+`,pg_temp`); err != nil {
		return fmt.Errorf("restore 0006 reserve search_path: %w", err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE evidence_budget_reservations ADD CONSTRAINT legacy_key_unique UNIQUE(tenant_id,project_id,idempotency_key);
		DELETE FROM schema_migrations WHERE version='0013_reservation_turn_identity.sql'`); err != nil {
		return fmt.Errorf("restore legacy uniqueness and remove 0013 ledger row: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit PP03 rewind: %w", err)
	}
	return nil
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
	budgetPool := newPP03BudgetRuntime(t, pool)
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

func newPP03BudgetRuntime(t *testing.T, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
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
	return budgetPool
}

// pgx runs TraceQueryEnd synchronously after PostgreSQL finishes the statement,
// but before the rewind can issue its next statement or commit. The observers
// use different connections; no scheduling guesses or changes to runtime checks.
type pp03RewindTrace struct {
	after func(sql string)
}

type pp03RewindSQLKey struct{}

func (tr pp03RewindTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, pp03RewindSQLKey{}, data.SQL)
}

func (tr pp03RewindTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if sql, ok := ctx.Value(pp03RewindSQLKey{}).(string); ok && data.Err == nil {
		tr.after(sql)
	}
}

// Read the catalog without taking locks on the reservation table/index. Bind
// every object to the observer's fixture schema and include the original
// function identity, definition, config, ACL, index/constraint and ledger row.
func pp03RewindSnapshot(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var snapshot string
	err := pool.QueryRow(ctx, `SELECT jsonb_build_object(
		'reserve', (SELECT jsonb_build_object('oid', f.oid, 'definition', md5(f.prosrc),
			'owner', f.proowner, 'definer', f.prosecdef, 'acl', f.proacl, 'config', f.proconfig)
			FROM pg_proc f JOIN pg_namespace n ON n.oid=f.pronamespace
			WHERE n.nspname=current_schema() AND f.proname='evidence_budget_reserve'),
		'caller_index', (SELECT to_jsonb(i) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid
			JOIN pg_namespace n ON n.oid=c.relnamespace
			WHERE n.nspname=current_schema() AND c.relname='evidence_budget_caller_key_idx'),
		'legacy_unique', (SELECT to_jsonb(c) FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace
			WHERE n.nspname=current_schema() AND c.conrelid='evidence_budget_reservations'::regclass
			AND c.conname='legacy_key_unique'),
		'ledger', (SELECT to_jsonb(m) FROM schema_migrations m WHERE version='0013_reservation_turn_identity.sql')
	)::text`).Scan(&snapshot)
	return snapshot, err
}

func TestPP03RewindHasNoIntermediateCommittedState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := testdb.New(t)
	// Serving processes in a neighboring schema still scan this schema's
	// SECURITY DEFINER functions through their shared group memberships.
	serving := testdb.New(t)
	workspace := testdb.Runtime(t, serving).Workspace
	budget := newPP03BudgetRuntime(t, serving)
	before, err := pp03RewindSnapshot(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := evidence.CheckWorkspaceRuntime(ctx, workspace); err != nil {
		t.Fatalf("workspace baseline: %v", err)
	}
	if err := evidence.CheckBudgetRuntime(ctx, budget); err != nil {
		t.Fatalf("budget baseline: %v", err)
	}

	type observation struct {
		snapshot                            string
		catalogErr, workspaceErr, budgetErr error
	}
	observations := map[string]observation{}
	phases := []string{"DROP INDEX", "CREATE FUNCTION", "REVOKE ALL", "ALTER FUNCTION", "ALTER TABLE"}
	cfg := owner.Config()
	cfg.ConnConfig.Tracer = pp03RewindTrace{after: func(sql string) {
		for _, phase := range phases {
			if strings.HasPrefix(sql, phase+" ") {
				snap, err := pp03RewindSnapshot(ctx, owner)
				observations[phase] = observation{snap, err,
					evidence.CheckWorkspaceRuntime(ctx, workspace), evidence.CheckBudgetRuntime(ctx, budget)}
				return
			}
		}
	}}
	writer, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := rewindReserve(ctx, writer); err != nil {
		t.Fatal(err)
	}

	for _, phase := range phases {
		o, ok := observations[phase]
		if !ok {
			t.Errorf("missing interleave after %s", phase)
			continue
		}
		if o.catalogErr != nil {
			t.Errorf("catalog observation after %s: %v", phase, o.catalogErr)
		} else if o.snapshot != before {
			t.Errorf("intermediate committed state after %s:\n got %s\nwant %s", phase, o.snapshot, before)
		}
		for _, result := range []struct {
			kind string
			err  error
		}{{"workspace", o.workspaceErr}, {"budget", o.budgetErr}} {
			if result.err != nil {
				t.Errorf("%s credential check after %s: %v", result.kind, phase, result.err)
			}
		}
	}
	pending, err := migrate.Pending(ctx, owner)
	if err != nil || len(pending) != 1 || pending[0] != "0013_reservation_turn_identity.sql" {
		t.Fatalf("expected committed rewind after return: pending=%v err=%v", pending, err)
	}
}

func TestPP03RewindRollsBackOnLedgerDeleteFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	owner := testdb.New(t)
	cfg := owner.Config()
	cfg.MaxConns = 1
	writer, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	// Fail in PostgreSQL at the last operation, after the function, ACL,
	// search_path and uniqueness DDL have all run on the writer connection.
	const fault = "injected PP03 ledger delete failure"
	if _, err := owner.Exec(ctx, `CREATE FUNCTION pp03_reject_ledger_delete() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION '`+fault+`'; END $$;
		CREATE TRIGGER pp03_reject_ledger_delete AFTER DELETE ON schema_migrations
		FOR EACH ROW WHEN (OLD.version = '0013_reservation_turn_identity.sql')
		EXECUTE FUNCTION pp03_reject_ledger_delete()`); err != nil {
		t.Fatal(err)
	}
	before, err := pp03RewindSnapshot(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	err = rewindReserve(ctx, writer)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "P0001" || pgErr.Message != fault {
		t.Fatalf("expected injected PostgreSQL ledger delete failure, got %v", err)
	}
	after, err := pp03RewindSnapshot(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed rewind changed committed state:\n got %s\nwant %s", after, before)
	}
	// Removing the fault must permit a complete rewind through the same
	// one-slot pool: the failure path must not strand a transaction or lock.
	if _, err := owner.Exec(ctx, `DROP TRIGGER pp03_reject_ledger_delete ON schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if err := rewindReserve(ctx, writer); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	pending, err := migrate.Pending(ctx, owner)
	if err != nil || len(pending) != 1 || pending[0] != "0013_reservation_turn_identity.sql" {
		t.Fatalf("expected committed retry: pending=%v err=%v", pending, err)
	}
}
