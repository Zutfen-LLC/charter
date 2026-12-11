package migrate_test

import (
	"context"
	"io/fs"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rc4aNext = "0024_records_credentials.sql"

var rc4aNine = []string{
	"retention_policies", "matter_hold_epochs", "holds", "hold_custodians",
	"retention_items", "tenant_protection", "hold_version_claims",
	"disposal_plans", "scoped_exports",
}

// RC4-a (#33 AC-01/02): migration 0024 applies cleanly on the exact 0023
// predecessor and on a fresh database, is a no-op on re-run, changes no
// predecessor data, and lands exactly the documented ACL delta.
func TestRC4ARecordsCredentialMigration(t *testing.T) {
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Fresh database: full chain then no-op.
	fresh := testdb.New(t)
	applied, err := migrate.Up(ctx, fresh)
	must(err)
	if len(applied) != 0 {
		t.Fatalf("fresh database second run applied %v, want no-op", applied)
	}
	assertRC4ACatalog(t, ctx, fresh)

	// Exact predecessor: install every migration below 0024.
	pool := testdb.Unmigrated(t)
	{
		names, err := fs.Glob(migrations.FS, "*.sql")
		must(err)
		ordered := []string{}
		for _, name := range names {
			if name >= rc4aNext {
				continue
			}
			ordered = append(ordered, name)
		}
		if len(ordered) != 23 {
			t.Fatalf("exact predecessor requires 23 migrations, got %d", len(ordered))
		}
		tx, err := pool.Begin(ctx)
		must(err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
		must(err)
		for _, name := range ordered {
			sql, err := migrations.FS.ReadFile(name)
			must(err)
			_, err = tx.Exec(ctx, string(sql))
			must(err)
			_, err = tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, name)
			must(err)
		}
		must(tx.Commit(ctx))
	}

	// Real predecessor state.
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://rc4a-migration.invalid", "rc4a", "predecessor tenant")
	must(err)
	user, err := s.CreateUser(ctx, tenant, "rc4a-user", "predecessor user")
	must(err)
	must(s.SeedRole(ctx, tenant, user, store.RoleTenantAdmin))
	project, err := s.CreateProject(ctx, tenant, "predecessor project")
	must(err)
	_ = project

	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM tenants r),
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM users r),
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id) FROM tenant_roles r),
			(SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version < $1)
		)::text`, rc4aNext).Scan(&raw))
		return raw
	}
	before := snapshot()

	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 1 || applied[0] != rc4aNext {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if snapshot() != before {
		t.Fatal("0024 changed predecessor data or ledger")
	}
	assertRC4ACatalog(t, ctx, pool)

	// Second run is a no-op.
	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 0 {
		t.Fatalf("second run applied %v, want no-op", applied)
	}
	if p, err := migrate.Pending(ctx, pool); err != nil || len(p) != 0 {
		t.Fatalf("pending after 0024: %v %v", p, err)
	}
	// Re-executing the migration file itself (the documented rollback
	// recovery path) is also a no-op.
	sql0024, err := migrations.FS.ReadFile(rc4aNext)
	must(err)
	if _, err := pool.Exec(ctx, string(sql0024)); err != nil {
		t.Fatalf("manual 0024 re-execution: %v", err)
	}
	assertRC4ACatalog(t, ctx, pool)
}

func assertRC4ACatalog(t *testing.T, ctx context.Context, db *pgxpool.Pool) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var groupLogin bool
	must(db.QueryRow(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname='charter_records_app'`).Scan(&groupLogin))
	if groupLogin {
		t.Fatal("charter_records_app can log in; want NOLOGIN group")
	}
	for _, table := range rc4aNine {
		var wsWrite, wsSelect, recSelect bool
		must(db.QueryRow(ctx, `SELECT has_any_column_privilege('charter_workspace_app',$1,'INSERT,UPDATE,REFERENCES')
			OR has_table_privilege('charter_workspace_app',$1,'INSERT,UPDATE,DELETE,TRUNCATE'),
			has_table_privilege('charter_workspace_app',$1,'SELECT'),
			has_table_privilege('charter_records_app',$1,'SELECT')`, table).Scan(&wsWrite, &wsSelect, &recSelect))
		if wsWrite {
			t.Errorf("workspace still writes %s after 0024", table)
		}
		if !wsSelect {
			t.Errorf("workspace lost SELECT on %s (D-RC4-3 keeps it)", table)
		}
		if !recSelect {
			t.Errorf("records group lacks SELECT on %s", table)
		}
	}
	// Spot-check the documented records write set and its limits.
	checks := []struct {
		query string
		want  bool
		name  string
	}{
		{`SELECT has_column_privilege('charter_records_app','holds','state','UPDATE')`, true, "records UPDATE(state) on holds"},
		{`SELECT has_column_privilege('charter_records_app','holds','tenant_id','UPDATE')`, false, "records must not UPDATE(tenant_id) on holds"},
		{`SELECT has_table_privilege('charter_records_app','holds','DELETE')`, false, "records must not DELETE holds"},
		{`SELECT has_table_privilege('charter_records_app','hold_custodians','DELETE')`, true, "records DELETE hold_custodians"},
		{`SELECT has_table_privilege('charter_records_app','disposal_plans','DELETE')`, true, "records DELETE disposal_plans"},
		{`SELECT has_table_privilege('charter_records_app','holds','TRUNCATE')`, false, "records must not TRUNCATE holds"},
		{`SELECT has_table_privilege('charter_records_app','evidence_events','SELECT')`, false, "records must not read evidence_events"},
		{`SELECT has_column_privilege('charter_records_app','tenant_roles','role','INSERT')`, true, "records INSERT(role) on tenant_roles"},
		{`SELECT has_table_privilege('charter_records_app','tenant_roles','DELETE')`, true, "records DELETE tenant_roles"},
		{`SELECT has_table_privilege('charter_records_app','tenant_roles','UPDATE')`, false, "records must not UPDATE tenant_roles"},
		{`SELECT has_table_privilege('charter_records_app','audit_log','INSERT')`, false, "records audit INSERT is column-level only"},
		{`SELECT has_column_privilege('charter_records_app','audit_log','action','INSERT')`, true, "records INSERT(action) on audit_log"},
		{`SELECT has_sequence_privilege('charter_records_app','audit_log_id_seq','USAGE')`, true, "records USAGE on audit_log_id_seq"},
		{`SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
			WHERE t.tgname='tenant_roles_records_guard' AND NOT t.tgisinternal AND NOT f.prosecdef)`, true, "invoker guard trigger installed"},
	}
	for _, c := range checks {
		var got bool
		must(db.QueryRow(ctx, c.query).Scan(&got))
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
