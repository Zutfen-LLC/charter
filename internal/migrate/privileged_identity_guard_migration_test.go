package migrate_test

import (
	"context"
	"io/fs"
	"sort"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

const i84Next = "0025_privileged_identity_guard.sql"

var i84Four = []string{"tenants", "users", "identities", "tenant_roles"}

// installBelow installs every embedded migration below limit (lexicographic)
// into pool's schema, exactly like the RC4-a predecessor install.
func installBelow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, limit string) int {
	t.Helper()
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	ordered := []string{}
	for _, name := range names {
		if name >= limit {
			continue
		}
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range ordered {
		sql, err := migrations.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("install %s: %v", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return len(ordered)
}

// I84 (#84 AC-01/02/08): migration 0025 applies cleanly on a database at
// 0024 and on a fresh database, is a no-op on re-run (including manual
// re-execution of the file), changes no predecessor data, and lands exactly
// the documented catalog: workspace ACL on the four identity tables, both
// guard triggers enabled/ROW/BEFORE-correct, SECURITY INVOKER, pinned
// search_path, records ACL unchanged. At 0023 the gated-migration check
// names both 0024 and 0025 and refuses until both are acknowledged.
func TestI84PrivilegedIdentityGuardMigration(t *testing.T) {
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
	assertI84Catalog(t, ctx, fresh)

	// Exact 0024 predecessor.
	pool := testdb.Unmigrated(t)
	if n := installBelow(t, ctx, pool, i84Next); n != 24 {
		t.Fatalf("exact 0024 predecessor requires 24 migrations, got %d", n)
	}
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://i84-migration.invalid", "i84", "predecessor tenant")
	must(err)
	user, err := s.CreateUser(ctx, tenant, "i84-user", "predecessor user")
	must(err)
	must(s.SeedRole(ctx, tenant, user, store.RoleTenantAdmin))
	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM tenants r),
			(SELECT jsonb_agg(to_jsonb(r)-'authority_generation' ORDER BY id) FROM users r),
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id) FROM tenant_roles r),
			(SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version < $1)
		)::text`, i84Next).Scan(&raw))
		return raw
	}
	before := snapshot()
	recordsBefore := i84RecordsInventory(t, ctx, pool)

	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 2 || applied[0] != i84Next || applied[1] != "0026_inspection_grants.sql" {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if snapshot() != before {
		t.Fatal("0025 changed predecessor data or ledger")
	}
	if after := i84RecordsInventory(t, ctx, pool); !sameSet(recordsBefore, after) {
		t.Fatalf("0025 changed the charter_records_app ACL:\nbefore=%v\nafter=%v", recordsBefore, after)
	}
	assertI84Catalog(t, ctx, pool)

	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 0 {
		t.Fatalf("second run applied %v, want no-op", applied)
	}
	sql0025, err := migrations.FS.ReadFile(i84Next)
	must(err)
	if _, err := pool.Exec(ctx, string(sql0025)); err != nil {
		t.Fatalf("manual 0025 re-execution: %v", err)
	}
	assertI84Catalog(t, ctx, pool)

	// AC-01 combined ack at 0023: GatedPending names every gated migration
	// not yet applied (0024, 0025, and 0026 since GL-a gated it too);
	// CheckAcknowledged (the refusal `charter migrate` enforces) refuses
	// without the ack naming each missing one, and passes with all of
	// them; Up then applies all three.
	at0023 := testdb.Unmigrated(t)
	if n := installBelow(t, ctx, at0023, "0024_records_credentials.sql"); n != 23 {
		t.Fatalf("exact 0023 predecessor requires 23 migrations, got %d", n)
	}
	gated, err := migrate.GatedPending(ctx, at0023)
	must(err)
	if len(gated) != 3 || gated[0] != "0024_records_credentials.sql" || gated[1] != i84Next || gated[2] != "0026_inspection_grants.sql" {
		t.Fatalf("GatedPending at 0023: got %v, want [0024 0025 0026]", gated)
	}
	for _, ack := range []string{""} {
		err := migrate.CheckAcknowledged(gated, ack)
		if err == nil || !strings.Contains(err.Error(), "0024_records_credentials") || !strings.Contains(err.Error(), "0025_privileged_identity_guard") || !strings.Contains(err.Error(), "0026_inspection_grants") {
			t.Fatalf("ack %q: want refusal naming all three migrations, got %v", ack, err)
		}
	}
	// Partial acknowledgements refuse naming a still-missing migration.
	if err := migrate.CheckAcknowledged(gated, "0024_records_credentials"); err == nil || !strings.Contains(err.Error(), "0025_privileged_identity_guard") {
		t.Fatalf("ack 0024 only: want refusal naming 0025, got %v", err)
	}
	if err := migrate.CheckAcknowledged(gated, "0025_privileged_identity_guard"); err == nil || !strings.Contains(err.Error(), "0024_records_credentials") {
		t.Fatalf("ack 0025 only: want refusal naming 0024, got %v", err)
	}
	if err := migrate.CheckAcknowledged(gated, "0024_records_credentials,0025_privileged_identity_guard"); err == nil || !strings.Contains(err.Error(), "0026_inspection_grants") {
		t.Fatalf("ack 0024+0025 only: want refusal naming 0026, got %v", err)
	}
	if err := migrate.CheckAcknowledged(gated, "0024_records_credentials,0025_privileged_identity_guard,0026_inspection_grants"); err != nil {
		t.Fatalf("combined ack refused: %v", err)
	}
	applied, err = migrate.Up(ctx, at0023)
	must(err)
	if len(applied) != 3 || applied[0] != "0024_records_credentials.sql" || applied[1] != i84Next || applied[2] != "0026_inspection_grants.sql" {
		t.Fatalf("applied at 0023 with combined ack: %v", applied)
	}
	assertI84Catalog(t, ctx, at0023)
}

func sameSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// i84RecordsInventory snapshots charter_records_app table/column ACL lines
// on the four identity tables (before/after must be identical: D-84-1 needs
// no records ACL change).
func i84RecordsInventory(t *testing.T, ctx context.Context, db *pgxpool.Pool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	scan := func(query string) {
		t.Helper()
		rows, err := db.Query(ctx, query, i84Four)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			out[line] = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
	}
	scan(`SELECT 'T|' || c.relname || '|' || a.privilege_type || '|' || a.is_grantable
		FROM pg_catalog.pg_class c
		CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
		WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
			AND c.relname = ANY($1) AND a.grantee = 'charter_records_app'::pg_catalog.regrole`)
	scan(`SELECT 'C|' || c.relname || '.' || att.attname || '|' || a.privilege_type || '|' || a.is_grantable
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_attribute att ON att.attrelid = c.oid AND att.attnum > 0 AND NOT att.attisdropped
		CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
		WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
			AND c.relname = ANY($1) AND att.attacl IS NOT NULL AND a.grantee = 'charter_records_app'::pg_catalog.regrole`)
	return out
}

func assertI84Catalog(t *testing.T, ctx context.Context, db *pgxpool.Pool) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Exact workspace ACL on the four tables (table + column lines,
	// grantable=false everywhere): nothing else may be held.
	want := map[string]bool{
		"T|identities|SELECT|false":        true,
		"T|users|SELECT|false":             true,
		"C|users.disabled_at|UPDATE|false": true,
		"T|tenants|SELECT|false":           true,
		"C|tenants.name|UPDATE|false":      true,
		"T|tenant_roles|SELECT|false":      true,
		"T|tenant_roles|INSERT|false":      true,
		"T|tenant_roles|DELETE|false":      true,
	}
	got := map[string]bool{}
	for _, query := range []string{
		`SELECT 'T|' || c.relname || '|' || a.privilege_type || '|' || a.is_grantable
			FROM pg_catalog.pg_class c
			CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
			WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
				AND c.relname = ANY($1) AND a.grantee = 'charter_workspace_app'::pg_catalog.regrole`,
		`SELECT 'C|' || c.relname || '.' || att.attname || '|' || a.privilege_type || '|' || a.is_grantable
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_attribute att ON att.attrelid = c.oid AND att.attnum > 0 AND NOT att.attisdropped
			CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
			WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
				AND c.relname = ANY($1) AND att.attacl IS NOT NULL AND a.grantee = 'charter_workspace_app'::pg_catalog.regrole`,
	} {
		rows, err := db.Query(ctx, query, i84Four)
		must(err)
		for rows.Next() {
			var line string
			must(rows.Scan(&line))
			got[line] = true
		}
		must(rows.Err())
		rows.Close()
	}
	if !sameSet(want, got) {
		t.Fatalf("workspace ACL on identity tables:\n got %v\nwant %v", got, want)
	}
	// No PUBLIC privileges on the four tables for the workspace-relevant
	// write types (SELECT for PUBLIC would also break exactness above via
	// has_table_privilege paths in serving checks).
	var publicWrite bool
	must(db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c
		CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
		WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
			AND c.relname = ANY($1) AND a.grantee = 0)`, i84Four).Scan(&publicWrite))
	if publicWrite {
		t.Error("PUBLIC holds privileges on identity tables")
	}

	// Both guard triggers: present, enabled, correct timing/events,
	// SECURITY INVOKER, pinned search_path (exact proconfig element).
	checks := []struct {
		query string
		want  bool
		name  string
	}{
		{`SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
			WHERE t.tgname='tenant_roles_records_guard' AND NOT t.tgisinternal AND t.tgenabled='O'
			AND (t.tgtype & 1) <> 0 AND (t.tgtype & 2) <> 0 AND (t.tgtype & 4) <> 0
			AND (t.tgtype & 8) <> 0 AND (t.tgtype & 16) <> 0 AND NOT f.prosecdef
			AND f.proname='tenant_roles_records_guard'
			AND EXISTS (SELECT 1 FROM pg_catalog.unnest(COALESCE(f.proconfig,'{}'::text[])) pc
				WHERE pc='search_path=pg_catalog, pg_temp'))`, true, "tenant_roles guard trigger pinned invoker"},
		{`SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
			WHERE t.tgname='users_reenable_guard' AND NOT t.tgisinternal AND t.tgenabled='O'
			AND (t.tgtype & 1) <> 0 AND (t.tgtype & 2) <> 0 AND (t.tgtype & 16) <> 0
			AND (t.tgtype & 4) = 0 AND (t.tgtype & 8) = 0 AND NOT f.prosecdef
			AND f.proname='users_reenable_guard'
			AND EXISTS (SELECT 1 FROM pg_catalog.unnest(COALESCE(f.proconfig,'{}'::text[])) pc
				WHERE pc='search_path=pg_catalog, pg_temp'))`, true, "users re-enable guard trigger pinned invoker"},
		{`SELECT has_column_privilege('charter_records_app','tenant_roles','role','INSERT')`, true, "records INSERT(role) on tenant_roles unchanged"},
		{`SELECT has_table_privilege('charter_records_app','tenant_roles','DELETE')`, true, "records DELETE tenant_roles unchanged"},
		{`SELECT has_table_privilege('charter_records_app','tenant_roles','UPDATE')`, false, "records must not UPDATE tenant_roles"},
		{`SELECT has_column_privilege('charter_records_app','tenants','name','UPDATE')`, true, "records UPDATE(name) on tenants unchanged"},
		{`SELECT has_table_privilege('charter_records_app','identities','SELECT')`, false, "records holds no identities privilege"},
	}
	for _, c := range checks {
		var got bool
		must(db.QueryRow(ctx, c.query).Scan(&got))
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
