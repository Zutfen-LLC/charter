// SPDX-License-Identifier: Apache-2.0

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

const authorityNext = "0018_authority_continuity.sql"

func TestSyntheticAuthorityContinuityMigration(t *testing.T) {
	pool := testdb.Unmigrated(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = must

	// Install all migrations strictly below the one under test.
	{
		tx, err := pool.Begin(ctx)
		must(err)
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
		must(err)
		names, err := fs.Glob(migrations.FS, "*.sql")
		must(err)
		n := 0
		for _, name := range names {
			if name >= authorityNext {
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
		if n != 17 {
			t.Fatalf("exact predecessor requires 17 migrations, got %d", n)
		}
		must(tx.Commit(ctx))
	}

	// Real predecessor state: a tenant with a project/matter and existing
	// decision rows using the old reason classes.
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://fixture.invalid", "auth", "authority continuity fixture")
	must(err)
	user, err := s.CreateUser(ctx, tenant, "fixture-user", "fixture user")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "authority predecessor project")
	must(err)
	must(s.SeedMember(ctx, tenant, project, user))
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
  SELECT tenant_id,id,matter_id,ARRAY[$2]::uuid[],ARRAY[$2]::uuid[],'{}',3600 FROM projects WHERE id=$1`, project, user)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class)
  SELECT tenant_id,matter_id,$2,'use','deny','grant_revoked' FROM projects WHERE id=$1`, project, user)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_membership_audit(tenant_id,project_id,matter_id,actor_id,action,outcome,reason)
  SELECT tenant_id,$1,matter_id,$2,'use','deny','stale' FROM projects WHERE id=$1`, project, user)
	must(err)

	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
   (SELECT to_jsonb(u)-'protected_membership_epoch'-'authority_generation' FROM users u WHERE id=$1),
   (SELECT jsonb_agg(to_jsonb(p)-'deployment_id' ORDER BY id) FROM projects p),
   (SELECT jsonb_agg(to_jsonb(a)-'authority_position'-'authority_digest' ORDER BY audit_id) FROM synthetic_inspection_audit a WHERE actor_id=$1),
   (SELECT jsonb_agg(to_jsonb(m)-'authority_position'-'authority_digest' ORDER BY id) FROM synthetic_membership_audit m WHERE actor_id=$1),
   (SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version<$2),
   (SELECT jsonb_agg(jsonb_build_array(relname,`+continuityOrdinaryACL+`) ORDER BY relname) FROM pg_class WHERE relnamespace=current_schema()::regnamespace
     AND relname NOT LIKE 'synthetic_%' AND relname NOT IN ('instance','users','projects','tenants','retention_policies','matter_hold_epochs','holds','hold_custodians','retention_items','tenant_protection','hold_version_claims','disposal_plans','scoped_exports','tenant_protected_profile','matter_inspection_policies','matter_appointments','inspection_requests','inspection_grants','inspection_decisions') AND relname NOT LIKE 'tenant_protected_profile%' AND relname NOT LIKE 'matter_inspection_policies%' AND relname NOT LIKE 'matter_appointments%' AND relname NOT LIKE 'inspection_requests%' AND relname NOT LIKE 'inspection_grants%' AND relname NOT LIKE 'inspection_decisions%')
   )::text`, user, authorityNext).Scan(&raw))
		return raw
	}
	before := snapshot()

	applied, err := migrate.Up(ctx, pool)
	must(err)
	if !slices.Equal(applied, []string{authorityNext, "0019_release_authority_binding.sql", "0020_recovery_drain_binding.sql", "0021_governing_authority_reads.sql", "0022_guarded_epoch_writer.sql", "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if got := snapshot(); got != before {
		t.Fatal("predecessor data, recorded migrations or ordinary relation ACLs changed")
	}
	// Pin governing metadata reads. The later 0022 guarded audit INSERT and
	// sequence USAGE are normalized narrowly above and qualified separately.
	var recoveryReads string
	must(pool.QueryRow(ctx, `SELECT string_agg(relname||'='||has_table_privilege('charter_synthetic_recovery',relname,'SELECT')::text,',' ORDER BY relname)
  FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relname IN ('users','projects','tenants')`).Scan(&recoveryReads))
	if recoveryReads != "projects=true,tenants=true,users=true" {
		t.Fatalf("unexpected ordinary ACL delta: %s", recoveryReads)
	}
	assertGoverningTenantRoleReadOnly(t, pool)
	applied, err = migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 0 || snapshot() != before {
		t.Fatal("second migration pass was not a no-op")
	}

	// No backfill, no seed.
	var empty bool
	must(pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM synthetic_authority_position)
	AND NOT EXISTS (SELECT 1 FROM synthetic_authority_pending)
	AND NOT EXISTS (SELECT 1 FROM synthetic_grant_invalidations)
	AND NOT EXISTS (SELECT 1 FROM synthetic_recovery_steps)
	AND NOT EXISTS (SELECT 1 FROM synthetic_control_acknowledgments)
	AND NOT EXISTS (SELECT 1 FROM synthetic_recovery_audit)`).Scan(&empty))
	if !empty {
		t.Fatal("migration backfilled authority continuity state")
	}
	var deployed interface{}
	must(pool.QueryRow(ctx, `SELECT deployment_id FROM instance`).Scan(&deployed))
	if deployed != nil {
		t.Fatal("instance.deployment_id was seeded")
	}

	// Widened reason classes accept the new continuity rows.
	must(func() error {
		_, err := pool.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class)
  SELECT tenant_id,matter_id,$2,'use','unknown','authority_unproven' FROM projects WHERE id=$1`, project, user)
		return err
	}())
	must(func() error {
		_, err := pool.Exec(ctx, `INSERT INTO synthetic_membership_audit(tenant_id,project_id,matter_id,actor_id,action,outcome,reason)
  SELECT tenant_id,$1,matter_id,$2,'use','unknown','authority_unproven' FROM projects WHERE id=$1`, project, user)
		return err
	}())

	// The marker row advances forward only.
	digest := make([]byte, 32)
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_authority_position(tenant_id,position,acked_position,acked_digest)
	VALUES($1,0,0,$2)`, tenant, digest)
	must(err)
	_, err = pool.Exec(ctx, `UPDATE synthetic_authority_position SET position=1,acked_position=1,acked_digest=$2 WHERE tenant_id=$1`, tenant, digest)
	must(err)
	if _, err := pool.Exec(ctx, `UPDATE synthetic_authority_position SET acked_position=0 WHERE tenant_id=$1`, tenant); err == nil {
		t.Fatal("authority marker rewind accepted")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM synthetic_authority_position WHERE tenant_id=$1`, tenant); err == nil {
		t.Fatal("authority marker delete accepted")
	}

	// The recovery ledgers are append-only.
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome) VALUES($1,'admission','allow')`, tenant)
	must(err)
	if _, err := pool.Exec(ctx, `UPDATE synthetic_recovery_audit SET outcome='deny' WHERE tenant_id=$1`, tenant); err == nil {
		t.Fatal("recovery audit update accepted")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1`, tenant); err == nil {
		t.Fatal("recovery audit delete accepted")
	}

	// Fixture ACL extension: serving reads/writes its markers; the guarded
	// recovery writer owns the recovery ledgers (D-8).
	for _, check := range []struct {
		role, table, priv string
	}{
		{"charter_synthetic_inspection", "synthetic_authority_position", "SELECT"},
		{"charter_synthetic_inspection", "synthetic_authority_position", "INSERT"},
		{"charter_synthetic_inspection", "synthetic_authority_pending", "DELETE"},
		{"charter_synthetic_inspection", "synthetic_control_acknowledgments", "SELECT"},
		{"charter_synthetic_recovery", "synthetic_recovery_steps", "INSERT"},
		{"charter_synthetic_recovery", "synthetic_authority_position", "UPDATE"},
		{"charter_synthetic_recovery", "synthetic_read_grants", "SELECT"},
	} {
		var ok bool
		if check.priv == "UPDATE" {
			must(pool.QueryRow(ctx, `SELECT has_any_column_privilege($1,$2,$3)`, check.role, check.table, check.priv).Scan(&ok))
		} else {
			must(pool.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3)`, check.role, check.table, check.priv).Scan(&ok))
		}
		if !ok {
			t.Fatalf("%s lacks %s on %s", check.role, check.priv, check.table)
		}
	}
	// Ordinary serving login gains nothing on the recovery ledgers.
	var none bool
	must(pool.QueryRow(ctx, `SELECT NOT has_table_privilege('charter_synthetic_inspection','synthetic_recovery_steps','INSERT')
	AND NOT has_table_privilege('charter_synthetic_inspection','synthetic_grant_invalidations','INSERT')`).Scan(&none))
	if !none {
		t.Fatal("serving fixture login can write recovery ledgers")
	}
}
