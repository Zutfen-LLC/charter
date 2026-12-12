package migrate_test

import (
	"context"
	"io/fs"
	"slices"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
)

func TestSyntheticProtectedReadsExactPredecessor(t *testing.T) {
	const next = "0017_synthetic_protected_reads.sql"
	pool := testdb.Unmigrated(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tx, err := pool.Begin(ctx)
	must(err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	must(err)
	names, err := fs.Glob(migrations.FS, "*.sql")
	must(err)
	var count int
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
		count++
	}
	if count != 16 {
		t.Fatalf("expected exact predecessor's 16 migrations, got %d", count)
	}
	must(tx.Commit(ctx))
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://reads-fixture.invalid", "predecessor", "predecessor fixture")
	must(err)
	user, err := s.CreateUser(ctx, tenant, "fixture-user", "fixture user")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "predecessor project")
	must(err)
	must(s.SeedMember(ctx, tenant, project, user))
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class)
  SELECT tenant_id,matter_id,$2,'use','deny','grant_revoked' FROM projects WHERE id=$1`, project, user)
	must(err)
	_, err = pool.Exec(ctx, `WITH policy AS (
  INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
  SELECT tenant_id,id,matter_id,ARRAY[$2::uuid],ARRAY[$2::uuid],ARRAY[]::uuid[],60 FROM projects WHERE id=$1 RETURNING *
 ) INSERT INTO synthetic_membership_documents(tenant_id,project_id,matter_id,title,body)
 SELECT tenant_id,project_id,matter_id,'unchanged title','unchanged synthetic body' FROM policy`, project, user)
	must(err)
	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
   (SELECT to_jsonb(u)-'authority_generation' FROM users u WHERE id=$1),
   (SELECT to_jsonb(p) FROM projects p WHERE id=$2),
   (SELECT to_jsonb(m) FROM project_members m WHERE project_id=$2 AND user_id=$1),
   (SELECT to_jsonb(a)-'authority_position'-'authority_digest' FROM synthetic_inspection_audit a WHERE actor_id=$1),
   (SELECT to_jsonb(d) FROM synthetic_membership_documents d WHERE project_id=$2),
   (SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM schema_migrations m WHERE version<$3),
   (SELECT jsonb_agg(jsonb_build_array(relname,`+continuityOrdinaryACL+`) ORDER BY relname) FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relname NOT LIKE 'synthetic_%' AND relname NOT IN ('users','projects','tenants','instance','retention_policies','matter_hold_epochs','holds','hold_custodians','retention_items','tenant_protection','hold_version_claims','disposal_plans','scoped_exports','tenant_protected_profile','matter_inspection_policies','matter_appointments','inspection_requests','inspection_grants','inspection_decisions') AND relname NOT LIKE 'tenant_protected_profile%' AND relname NOT LIKE 'matter_inspection_policies%' AND relname NOT LIKE 'matter_appointments%' AND relname NOT LIKE 'inspection_requests%' AND relname NOT LIKE 'inspection_grants%' AND relname NOT LIKE 'inspection_decisions%')
   )::text`, user, project, next).Scan(&raw))
		return raw
	}
	before := snapshot()
	applied, err := migrate.Up(ctx, pool)
	must(err)
	if !slices.Equal(applied, []string{next, "0018_authority_continuity.sql", "0019_release_authority_binding.sql", "0020_recovery_drain_binding.sql", "0021_governing_authority_reads.sql", "0022_guarded_epoch_writer.sql", "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if got := snapshot(); got != before {
		t.Fatal("predecessor data, migration ledger or relation ACLs changed")
	}
	assertGoverningTenantRoleReadOnly(t, pool)
	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 0 || snapshot() != before {
		t.Fatal("second runner pass was not a no-op")
	}
	var empty, ungranted bool
	must(pool.QueryRow(ctx, `SELECT
 NOT EXISTS (SELECT 1 FROM synthetic_read_requests UNION ALL SELECT 1 FROM synthetic_read_grants
 UNION ALL SELECT 1 FROM synthetic_read_policies UNION ALL SELECT 1 FROM synthetic_read_decisions),
 NOT EXISTS (SELECT 1 FROM pg_class c CROSS JOIN pg_roles r
 WHERE c.relnamespace=current_schema()::regnamespace AND c.relname LIKE 'synthetic_read_%'
 AND r.rolname IN ('charter_workspace_app','charter_evidence_app','charter_synthetic_inspection')
 AND CASE WHEN c.relkind='S' THEN has_sequence_privilege(r.oid,c.oid,'USAGE, SELECT, UPDATE')
 WHEN c.relkind IN ('r','v') THEN has_any_column_privilege(r.oid,c.oid,'SELECT, INSERT, UPDATE, REFERENCES')
 OR has_table_privilege(r.oid,c.oid,'TRUNCATE, DELETE, TRIGGER') ELSE false END)`).Scan(&empty, &ungranted))
	if !empty || !ungranted {
		t.Fatal("migration implicitly assigned protected data or credentials")
	}
}
