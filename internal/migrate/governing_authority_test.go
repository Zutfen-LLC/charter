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
	"github.com/jackc/pgx/v5/pgxpool"
)

// Normalize only the accepted recovery-role tenant-role SELECT and 0022's
// audit INSERT/sequence USAGE, never another principal, privilege or grant
// option. Older predecessor tests retain the rest of every ordinary ACL.
// RC4-a (0024) additionally moves records-table writes and records-role
// grants to charter_records_app; those relations/grants are excluded from
// the predecessor snapshots and pinned by
// TestRC4ARecordsCredentialMigration instead.
const continuityOrdinaryACL = `CASE WHEN relname IN ('tenant_roles','identities','audit_log','audit_log_id_seq') THEN (
 SELECT coalesce(jsonb_agg(jsonb_build_array(a.grantor::regrole::text,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable)
 ORDER BY a.grantor,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable),'[]'::jsonb)::text
 FROM aclexplode(coalesce(relacl,acldefault(CASE WHEN relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,relowner))) a LEFT JOIN pg_roles g ON g.oid=a.grantee
 WHERE NOT ((coalesce(g.rolname,'PUBLIC')='charter_synthetic_recovery' AND NOT a.is_grantable AND (
   (relname='tenant_roles' AND a.privilege_type='SELECT') OR
   (relname='audit_log' AND a.privilege_type='INSERT') OR
   (relname='audit_log_id_seq' AND a.privilege_type='USAGE'))) OR coalesce(g.rolname,'PUBLIC')='charter_records_app' OR (coalesce(g.rolname,'PUBLIC')='charter_workspace_app' AND relname IN ('tenants','users','identities','tenant_roles') AND a.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER')))
 ) ELSE relacl::text END`

func assertGoverningTenantRoleReadOnly(t *testing.T, db *pgxpool.Pool) {
	t.Helper()
	var read, writes bool
	if err := db.QueryRow(context.Background(), `SELECT has_table_privilege('charter_synthetic_recovery','tenant_roles','SELECT'),
 has_any_column_privilege('charter_synthetic_recovery','tenant_roles','INSERT,UPDATE') OR has_table_privilege('charter_synthetic_recovery','tenant_roles','DELETE,TRUNCATE,REFERENCES,TRIGGER')`).Scan(&read, &writes); err != nil {
		t.Fatal(err)
	}
	if !read || writes {
		t.Fatalf("accepted tenant_roles delta must be guarded SELECT only: read=%t writes=%t", read, writes)
	}
}

func TestGoverningAuthorityExactPredecessorAndRerun(t *testing.T) {
	const next = "0021_governing_authority_reads.sql"
	db := testdb.Unmigrated(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.Begin(ctx)
	must(err)
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `CREATE TABLE schema_migrations(version text PRIMARY KEY,applied_at timestamptz NOT NULL DEFAULT now())`)
	must(err)
	names, err := fs.Glob(migrations.FS, "*.sql")
	must(err)
	installed := 0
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
		installed++
	}
	if installed != 20 {
		t.Fatalf("exact predecessor count=%d want20", installed)
	}
	must(tx.Commit(ctx))
	s := store.Store{DB: db}
	tenant, err := s.CreateTenant(ctx, "https://governing-migration.invalid", "predecessor", "governing predecessor")
	must(err)
	actor, err := s.CreateUser(ctx, tenant, "actor", "predecessor actor")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "predecessor project")
	must(err)
	_, err = db.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class)
 SELECT tenant_id,matter_id,$2,'use','deny','grant_revoked' FROM projects WHERE id=$1`, project, actor)
	must(err)
	_, err = db.Exec(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome) VALUES($1,'refusal','unknown')`, tenant)
	must(err)
	snapshot := func() string {
		t.Helper()
		var result string
		// All legacy data/ledger and every relation ACL are preserved. Only the
		// precisely enumerated guarded metadata SELECT grants may be added.
		must(db.QueryRow(ctx, `SELECT jsonb_build_array(
   (SELECT jsonb_agg(to_jsonb(r)-'authority_generation' ORDER BY id) FROM users r),
   (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM projects r),
   (SELECT jsonb_agg(to_jsonb(r) ORDER BY audit_id) FROM synthetic_inspection_audit r),
   (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM synthetic_recovery_audit r),
   (SELECT jsonb_agg(to_jsonb(r) ORDER BY version) FROM schema_migrations r WHERE version<$1),
   (SELECT jsonb_agg(jsonb_build_array(c.relname,c.relkind,(
    SELECT coalesce(jsonb_agg(jsonb_build_array(a.grantor::regrole::text,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable)
      ORDER BY a.grantor,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable),'[]'::jsonb)
    FROM aclexplode(coalesce(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,c.relowner))) a
    LEFT JOIN pg_roles g ON g.oid=a.grantee
    WHERE NOT(coalesce(g.rolname,'PUBLIC')='charter_records_app' OR (coalesce(g.rolname,'PUBLIC')='charter_workspace_app' AND c.relname IN ('tenants','users','identities','tenant_roles') AND a.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER')) OR (coalesce(g.rolname,'PUBLIC')='charter_synthetic_recovery' AND NOT a.is_grantable AND (
      (a.privilege_type='SELECT' AND c.relname IN ('synthetic_preserve_duties','synthetic_inspection_policy_revisions','synthetic_inspection_requests','synthetic_membership_policies','synthetic_membership_requests','synthetic_membership_grants','synthetic_read_policies','synthetic_read_requests','synthetic_read_grants','synthetic_grant_invalidations','tenant_roles')) OR
      (c.relname='audit_log' AND a.privilege_type='INSERT') OR
      (c.relname='audit_log_id_seq' AND a.privilege_type='USAGE'))))
   )) ORDER BY c.relname) FROM pg_class c WHERE c.relnamespace=current_schema()::regnamespace AND c.relkind IN ('r','S','v') AND c.relname<>'synthetic_fence_pending' AND c.relname NOT IN ('retention_policies','matter_hold_epochs','holds','hold_custodians','retention_items','tenant_protection','hold_version_claims','disposal_plans','scoped_exports','tenant_protected_profile','matter_inspection_policies','matter_appointments','inspection_requests','inspection_grants','inspection_decisions'))
  )::text`, next).Scan(&result))
		return result
	}
	before := snapshot()
	applied, err := migrate.Up(ctx, db)
	must(err)
	if !slices.Equal(applied, []string{next, "0022_guarded_epoch_writer.sql", "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("successor delta=%v", applied)
	}
	if snapshot() != before {
		t.Fatal("governing migration changed legacy data, ledger or non-authorized ACL")
	}
	for _, table := range []string{"synthetic_preserve_duties", "synthetic_inspection_policy_revisions", "synthetic_inspection_requests", "synthetic_membership_policies", "synthetic_membership_requests", "synthetic_membership_grants", "synthetic_read_policies", "synthetic_read_requests", "synthetic_read_grants", "synthetic_grant_invalidations", "tenant_roles"} {
		var allowed bool
		must(db.QueryRow(ctx, `SELECT has_table_privilege('charter_synthetic_recovery',$1,'SELECT')`, table).Scan(&allowed))
		if !allowed {
			t.Fatalf("missing exact guarded metadata SELECT on %s", table)
		}
	}
	assertGoverningTenantRoleReadOnly(t, db)
	for _, table := range []string{"synthetic_membership_documents", "evidence_events", "artifacts"} {
		var allowed bool
		must(db.QueryRow(ctx, `SELECT has_table_privilege('charter_synthetic_recovery',$1,'SELECT')`, table).Scan(&allowed))
		if allowed {
			t.Fatalf("governing migration widened guarded access to protected content %s", table)
		}
	}
	var stable, publicExec, roleExec bool
	var definition string
	must(db.QueryRow(ctx, `SELECT p.provolatile='s' AND NOT p.prosecdef AND 'TimeZone=UTC'=ANY(p.proconfig),
 EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee=0 AND a.privilege_type='EXECUTE'),
 has_function_privilege('charter_synthetic_inspection',p.oid,'EXECUTE') AND has_function_privilege('charter_synthetic_recovery',p.oid,'EXECUTE'),pg_get_functiondef(p.oid)
 FROM pg_proc p WHERE p.oid='synthetic_governing_row(anyelement)'::regprocedure`).Scan(&stable, &publicExec, &roleExec, &definition))
	if !stable || publicExec || !roleExec {
		t.Fatal("canonical helper stability/UTC/nondefiner/role ACL differs from accepted contract")
	}
	canonical := func(zone string) string {
		tx, err := db.Begin(ctx)
		must(err)
		defer tx.Rollback(ctx)
		_, err = tx.Exec(ctx, `SELECT set_config('TimeZone',$1,true)`, zone)
		must(err)
		var result string
		must(tx.QueryRow(ctx, `SELECT synthetic_governing_row(r) FROM synthetic_inspection_audit r ORDER BY audit_id LIMIT 1`).Scan(&result))
		return result
	}
	if canonical("UTC") != canonical("America/Los_Angeles") {
		t.Fatal("canonical helper changed bytes with session timezone")
	}
	applied, err = migrate.Up(ctx, db)
	must(err)
	if len(applied) != 0 || snapshot() != before {
		t.Fatal("successor rerun changed history, ACL or ledger prefix")
	}
	pending, err := migrate.Pending(ctx, db)
	must(err)
	if len(pending) != 0 {
		t.Fatalf("successor ledger incomplete after rerun: %v", pending)
	}
	var afterDefinition string
	must(db.QueryRow(ctx, `SELECT pg_get_functiondef('synthetic_governing_row(anyelement)'::regprocedure)`).Scan(&afterDefinition))
	if definition != afterDefinition {
		t.Fatal("rerun changed installed canonical function")
	}
}
