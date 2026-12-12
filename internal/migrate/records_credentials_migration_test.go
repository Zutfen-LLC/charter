package migrate_test

import (
	"context"
	"io/fs"
	"slices"
	"strings"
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
			(SELECT jsonb_agg(to_jsonb(r)-'authority_generation' ORDER BY id) FROM users r),
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY user_id) FROM tenant_roles r),
			(SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version < $1)
		)::text`, rc4aNext).Scan(&raw))
		return raw
	}
	before := snapshot()
	aclBefore := rc4aACLInventory(t, ctx, pool)

	applied, err = migrate.Up(ctx, pool)
	must(err)
	// I84: from the 0023 predecessor, Up now applies 0024 and 0025 in one
	// run; the nine-table ACL delta below is still exactly 0024's (0025
	// touches only tenants/users/identities/tenant_roles).
	if len(applied) != 3 || applied[0] != rc4aNext || applied[1] != "0025_privileged_identity_guard.sql" || applied[2] != "0026_inspection_grants.sql" {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if snapshot() != before {
		t.Fatal("0024 changed predecessor data or ledger")
	}
	// Full ACL delta over the nine tables (owner entries excluded: owners
	// hold implicit privileges no grant/revoke in 0024 touches): the delta
	// must equal exactly the documented 0024 grants/revokes, nothing else.
	assertRC4AACLDelta(t, aclBefore, rc4aACLInventory(t, ctx, pool))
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
	// Re-executing the migration files themselves (the documented rollback
	// recovery path) is also a no-op, in chain order: 0024 then 0025 (I84).
	sql0024, err := migrations.FS.ReadFile(rc4aNext)
	must(err)
	if _, err := pool.Exec(ctx, string(sql0024)); err != nil {
		t.Fatalf("manual 0024 re-execution: %v", err)
	}
	sql0025, err := migrations.FS.ReadFile("0025_privileged_identity_guard.sql")
	must(err)
	if _, err := pool.Exec(ctx, string(sql0025)); err != nil {
		t.Fatalf("manual 0025 re-execution: %v", err)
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

// rc4aACLInventory snapshots every non-owner table- and column-level
// privilege on the nine records tables as a set of canonical lines:
// "T|<table>|<grantee>|<privilege>|<grantable>" and
// "C|<table>.<column>|<grantee>|<privilege>|<grantable>".
// NULL relacl yields the owner's implicit default set; the owner grantee is
// then filtered out, as 0024 neither grants nor revokes owner privileges.
func rc4aACLInventory(t *testing.T, ctx context.Context, db *pgxpool.Pool) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	scan := func(query string) {
		t.Helper()
		rows, err := db.Query(ctx, query, rc4aNine)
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
	scan(`SELECT 'T|' || c.relname || '|' ||
			CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END ||
			'|' || a.privilege_type || '|' || a.is_grantable
		FROM pg_catalog.pg_class c
		CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a
		WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
			AND c.relname = ANY($1) AND a.grantee <> c.relowner`)
	scan(`SELECT 'C|' || c.relname || '.' || att.attname || '|' ||
			CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END ||
			'|' || a.privilege_type || '|' || a.is_grantable
		FROM pg_catalog.pg_class c
		JOIN pg_catalog.pg_attribute att ON att.attrelid = c.oid AND att.attnum > 0 AND NOT att.attisdropped
		CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
		WHERE c.relnamespace = pg_catalog.current_schema()::pg_catalog.regnamespace
			AND c.relname = ANY($1) AND att.attacl IS NOT NULL AND a.grantee <> c.relowner`)
	return out
}

// rc4aDocumentedGrants is the exact 0024 grant set from the records SQL
// audit (docs/runtime-protection.md): table SELECT on the nine tables,
// column INSERT/UPDATE where internal/records writes, table DELETE only
// where it deletes.
var rc4aDocumentedGrants = []struct {
	table       string
	insert, upd []string
	delete      bool
}{
	{"retention_policies", []string{"tenant_id", "retention_seconds", "grace_seconds", "set_by"}, []string{"retention_seconds", "grace_seconds", "set_by", "set_at"}, false},
	{"matter_hold_epochs", []string{"tenant_id", "matter_id", "epoch"}, []string{"epoch"}, false},
	{"holds", []string{"id", "tenant_id", "matter_id", "reason", "window_start", "window_end", "state", "epoch", "placed_by", "idempotency_key", "report"},
		[]string{"state", "effective_at", "report", "release_epoch", "released_by", "released_at", "release_reason", "window_start", "window_end", "reason", "epoch"}, false},
	{"hold_custodians", []string{"hold_id", "tenant_id", "custodian_id"}, nil, true},
	{"retention_items", []string{"tenant_id", "turn_id", "matter_id", "project_id", "custodian_id", "recorded_at", "retention_expires_at", "state"},
		[]string{"state", "observed_epoch", "pending_since", "tombstoned_at", "sweep_by", "purged_at", "purge_by"}, false},
	{"tenant_protection", []string{"tenant_id"}, []string{"fenced_at"}, false},
	{"hold_version_claims", []string{"tenant_id", "hold_id", "key", "version", "state"}, []string{"state", "verified_at"}, true},
	{"disposal_plans", []string{"tenant_id", "turn_id", "key", "version", "disposition", "plan_epoch"}, []string{"disposition"}, true},
	{"scoped_exports", []string{"id", "tenant_id", "request_key", "project_id", "matter_id", "requester_id", "request_bytes", "request_digest", "custodian_ids", "window_start", "window_end", "reason", "snapshot_bytes", "snapshot_digest", "requester_role", "requester_grant_at", "state"},
		[]string{"approver_id", "approver_role", "approved_at", "approver_grant_at", "state", "attempt_token", "lease_until", "package_bytes", "manifest_digest", "expires_at"}, false},
}

func assertRC4AACLDelta(t *testing.T, before, after map[string]bool) {
	t.Helper()
	// Sanity: the predecessor snapshot must contain the workspace writes
	// 0024 revokes, or the delta assertion below would be vacuous.
	if !before["T|holds|charter_workspace_app|INSERT|false"] {
		t.Fatal("predecessor inventory lacks workspace INSERT on holds; snapshot vacuous")
	}
	wantAdded := map[string]bool{}
	wantRemoved := map[string]bool{}
	for _, g := range rc4aDocumentedGrants {
		wantAdded["T|"+g.table+"|charter_records_app|SELECT|false"] = true
		if g.delete {
			wantAdded["T|"+g.table+"|charter_records_app|DELETE|false"] = true
		}
		for _, col := range g.insert {
			wantAdded["C|"+g.table+"."+col+"|charter_records_app|INSERT|false"] = true
		}
		for _, col := range g.upd {
			wantAdded["C|"+g.table+"."+col+"|charter_records_app|UPDATE|false"] = true
		}
	}
	for line := range before {
		f := strings.Split(line, "|")
		if len(f) != 5 || f[0] != "T" {
			continue
		}
		// 0024 revokes workspace writes (SELECT kept) and every PUBLIC
		// privilege on the nine tables; nothing else may be removed.
		switch {
		case f[2] == "charter_workspace_app" && slices.Contains([]string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"}, f[3]):
			wantRemoved[line] = true
		case f[2] == "PUBLIC":
			wantRemoved[line] = true
		}
	}
	diff := func(want, got map[string]bool, what string) {
		t.Helper()
		for line := range want {
			if !got[line] {
				t.Errorf("missing expected %s line: %s", what, line)
			}
		}
		for line := range got {
			if !want[line] {
				t.Errorf("unexpected %s line: %s", what, line)
			}
		}
	}
	added := map[string]bool{}
	for line := range after {
		if !before[line] {
			added[line] = true
		}
	}
	removed := map[string]bool{}
	for line := range before {
		if !after[line] {
			removed[line] = true
		}
	}
	diff(wantAdded, added, "added ACL")
	diff(wantRemoved, removed, "removed ACL")
}
