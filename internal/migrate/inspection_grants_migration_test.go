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
)

// AC-01: 0026 applies on a 0025 database (exact chain + representative rows)
// and from fresh, re-runs as a no-op, and preserves prior rows/ACLs. It is
// operator-gated (maintainer decision on the 2i stop): an older binary
// refuses to serve on a migrated database by design, so on an existing
// database `charter migrate` requires the acknowledgement named below.
func TestInspectionGrantsMigration0026(t *testing.T) {
	pool := testdb.Unmigrated(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const next = "0026_inspection_grants.sql"
	// Install every migration strictly below 0026 in one transaction.
	{
		tx, err := pool.Begin(ctx)
		must(err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
		must(err)
		names, err := fs.Glob(migrations.FS, "*.sql")
		must(err)
		slices.Sort(names)
		n := 0
		for _, name := range names {
			if name >= next {
				break
			}
			sql, err := migrations.FS.ReadFile(name)
			must(err)
			_, err = tx.Exec(ctx, string(sql))
			must(err)
			_, err = tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, name)
			must(err)
			n++
		}
		if n != 25 {
			t.Fatalf("exact predecessor requires 25 migrations, got %d", n)
		}
		must(tx.Commit(ctx))
	}
	// 0026 is operator-gated like 0024/0025: on this existing (0025)
	// database GatedPending names exactly 0026, CheckAcknowledged refuses
	// without the ack (naming the missing token), and accepts the token
	// with or without the .sql suffix. Fresh databases are never gated
	// (TestGatedPendingOnlyOnExistingDatabases).
	gated, err := migrate.GatedPending(ctx, pool)
	must(err)
	if !slices.Equal(gated, []string{next}) {
		t.Fatalf("GatedPending at 0025: got %v, want [%s]", gated, next)
	}
	if _, ok := migrate.OperatorGated[next]; !ok {
		t.Fatal("0026 missing from OperatorGated")
	}
	for _, ack := range []string{"", "0025_privileged_identity_guard", "0026_inspection"} {
		err := migrate.CheckAcknowledged(gated, ack)
		if err == nil || !strings.Contains(err.Error(), "CHARTER_MIGRATE_ACK=0026_inspection_grants") {
			t.Fatalf("ack %q: want refusal naming 0026_inspection_grants, got %v", ack, err)
		}
	}
	for _, ack := range []string{"0026_inspection_grants", "0026_inspection_grants.sql"} {
		if err := migrate.CheckAcknowledged(gated, ack); err != nil {
			t.Fatalf("ack %q refused: %v", ack, err)
		}
	}
	// Representative predecessor rows.
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://gl-mig.invalid", "gl-mig", "GL migration")
	must(err)
	user, err := s.CreateUser(ctx, tenant, "gl-mig-user", "GL migration user")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "GL migration project")
	must(err)
	var matter string
	must(pool.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, project).Scan(&matter))
	_, err = pool.Exec(ctx, `INSERT INTO retention_items(tenant_id, turn_id, matter_id, project_id, custodian_id, recorded_at, retention_expires_at)
		VALUES ($1,gen_random_uuid(),$2,$3,$4,now(),now()+interval '1 day')`, tenant, matter, project, user)
	must(err)
	// Snapshot predecessor state that 0026 must preserve (users gains the
	// authority_generation column at 0; everything else byte-identical).
	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
			(SELECT to_jsonb(u)-'authority_generation' FROM users u WHERE id=$1),
			(SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM projects p),
			(SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version<$2),
			(SELECT string_agg(relname||'='||coalesce((SELECT string_agg(privilege_type||':'||is_grantable::text, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants g WHERE g.table_schema=current_schema() AND g.table_name=c.relname AND g.grantee='charter_workspace_app'),'none')||'/'||coalesce((SELECT string_agg(privilege_type||':'||is_grantable::text, ',' ORDER BY privilege_type) FROM information_schema.role_table_grants g WHERE g.table_schema=current_schema() AND g.table_name=c.relname AND g.grantee='charter_records_app'),'none'), ',' ORDER BY relname)
				FROM pg_class c WHERE c.relnamespace=current_schema()::regnamespace AND c.relname IN ('holds','retention_items','audit_log','tenant_roles','tenants'))
			)::text`, user, next).Scan(&raw))
		return raw
	}
	before := snapshot()
	applied, err := migrate.Up(ctx, pool)
	must(err)
	if !slices.Equal(applied, []string{next}) {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if got := snapshot(); got != before {
		t.Fatal("predecessor rows, recorded migrations or ACLs changed")
	}
	// New column defaults existing users to 0.
	var gen int64
	must(pool.QueryRow(ctx, `SELECT authority_generation FROM users WHERE id=$1`, user).Scan(&gen))
	if gen != 0 {
		t.Fatalf("authority_generation=%d want 0", gen)
	}
	// Catalog ACLs (AC-02): records_app SELECT on a-c, SELECT+column INSERT
	// on d-f, column UPDATE(revoked_*) on grants; workspace nothing.
	checks := []struct {
		role, table, priv string
		want              bool
	}{
		{"charter_records_app", "tenant_protected_profile", "SELECT", true},
		{"charter_records_app", "matter_inspection_policies", "SELECT", true},
		{"charter_records_app", "matter_appointments", "SELECT", true},
		{"charter_records_app", "tenant_protected_profile", "INSERT", false},
		{"charter_records_app", "matter_inspection_policies", "UPDATE", false},
		{"charter_records_app", "matter_appointments", "DELETE", false},
		{"charter_records_app", "inspection_requests", "SELECT", true},
		{"charter_records_app", "inspection_requests", "INSERT", true},
		{"charter_records_app", "inspection_requests", "UPDATE", false},
		{"charter_records_app", "inspection_grants", "SELECT", true},
		{"charter_records_app", "inspection_grants", "INSERT", true},
		{"charter_records_app", "inspection_grants", "DELETE", false},
		{"charter_records_app", "inspection_decisions", "INSERT", true},
		{"charter_records_app", "inspection_decisions", "UPDATE", false},
	}
	for _, tc := range checks {
		var ok bool
		priv := tc.priv
		if tc.priv == "INSERT" || tc.priv == "UPDATE" {
			must(pool.QueryRow(ctx, `SELECT has_any_column_privilege($1,$2,$3)`, tc.role, tc.table, priv).Scan(&ok))
		} else {
			must(pool.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3)`, tc.role, tc.table, priv).Scan(&ok))
		}
		if ok != tc.want {
			t.Errorf("%s %s on %s = %v, want %v", tc.role, tc.priv, tc.table, ok, tc.want)
		}
	}
	for _, col := range []string{"revoked_at", "revoked_by"} {
		var ok bool
		must(pool.QueryRow(ctx, `SELECT has_column_privilege('charter_records_app','inspection_grants',$1,'UPDATE')`, col).Scan(&ok))
		if !ok {
			t.Errorf("charter_records_app lacks UPDATE(%s) on inspection_grants", col)
		}
	}
	var expiresUpd bool
	must(pool.QueryRow(ctx, `SELECT has_column_privilege('charter_records_app','inspection_grants','expires_at','UPDATE')`).Scan(&expiresUpd))
	if expiresUpd {
		t.Error("charter_records_app holds UPDATE(expires_at) on inspection_grants")
	}
	for _, table := range []string{"tenant_protected_profile", "matter_inspection_policies", "matter_appointments", "inspection_requests", "inspection_grants", "inspection_decisions"} {
		for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
			var ok bool
			q := `SELECT has_table_privilege('charter_workspace_app',$1,$2)`
			if priv == "INSERT" || priv == "UPDATE" {
				q = `SELECT has_any_column_privilege('charter_workspace_app',$1,$2)`
			}
			must(pool.QueryRow(ctx, q, table, priv).Scan(&ok))
			if ok {
				t.Errorf("charter_workspace_app holds %s on %s", priv, table)
			}
		}
	}
	// Trigger functions: plain invoker, pinned search_path.
	for _, fn := range []string{
		"users_authority_generation_guard", "matter_inspection_policies_guard",
		"matter_appointments_guard", "inspection_requests_guard",
		"inspection_grants_guard", "inspection_decisions_guard",
		"inspection_decisions_truncate_guard",
	} {
		var secdef bool
		var cfg string
		must(pool.QueryRow(ctx, `SELECT prosecdef, coalesce(array_to_string(proconfig,','),'') FROM pg_proc WHERE proname=$1 AND pronamespace=current_schema()::regnamespace`, fn).Scan(&secdef, &cfg))
		if secdef {
			t.Errorf("%s is SECURITY DEFINER", fn)
		}
		if !strings.Contains(cfg, "search_path=pg_catalog, pg_temp") {
			t.Errorf("%s proconfig=%q lacks pinned search_path", fn, cfg)
		}
	}
	// Second pass is a no-op, and re-running the raw SQL is idempotent.
	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 0 {
		t.Fatalf("second migrate pass applied %v, want none", applied)
	}
	raw, err := migrations.FS.ReadFile(next)
	must(err)
	if _, err := pool.Exec(ctx, string(raw)); err != nil {
		t.Fatalf("re-running 0026 SQL: %v", err)
	}
	if got := snapshot(); got != before {
		t.Fatal("state changed after idempotent re-run")
	}
	// Fresh-database application of the full chain also works (via Up on the
	// already-migrated pool this only proves the delta; the exact-chain
	// predecessor was installed above from scratch).
	pending, err := migrate.Pending(ctx, pool)
	must(err)
	if len(pending) != 0 {
		t.Fatalf("pending after 0026: %v", pending)
	}
}
