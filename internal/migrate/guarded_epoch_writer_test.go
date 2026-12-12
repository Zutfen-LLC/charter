// SPDX-License-Identifier: Apache-2.0
package migrate_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"slices"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const guardedEpochOrdinaryACL = `(
 SELECT coalesce(jsonb_agg(jsonb_build_array(a.grantor::regrole::text,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable)
 ORDER BY a.grantor,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable),'[]'::jsonb)
 FROM aclexplode(coalesce(relacl,acldefault(CASE WHEN relkind='S' THEN 'S'::"char" ELSE 'r'::"char" END,relowner))) a LEFT JOIN pg_roles g ON g.oid=a.grantee
 WHERE NOT(coalesce(g.rolname,'PUBLIC')='charter_records_app' OR (coalesce(g.rolname,'PUBLIC')='charter_workspace_app' AND relname IN ('tenants','users','identities','tenant_roles') AND a.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER')) OR (coalesce(g.rolname,'PUBLIC')='charter_synthetic_recovery' AND NOT a.is_grantable AND (
  (relname='audit_log' AND a.privilege_type='INSERT') OR
  (relname='audit_log_id_seq' AND a.privilege_type='USAGE'))))
)`

// Normalize only the three explicitly authorized recovery ACL additions;
// every other relation/column/principal/privilege/grant option remains pinned.
// RC4-a (0024) records-credential grants/relations are excluded here and
// pinned by TestRC4ARecordsCredentialMigration instead.
func guardedEpochPreservationSnapshot(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) string {
	t.Helper()
	var raw string
	err := q.QueryRow(context.Background(), `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(u)-'authority_generation' ORDER BY id) FROM users u),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM audit_log a),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM schema_migrations m WHERE version<'0022_guarded_epoch_writer.sql'),
 (SELECT jsonb_agg(jsonb_build_array(relname,`+guardedEpochOrdinaryACL+`) ORDER BY relname)
  FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relkind IN ('r','S','v') AND relname<>'synthetic_fence_pending' AND relname NOT IN ('retention_policies','matter_hold_epochs','holds','hold_custodians','retention_items','tenant_protection','hold_version_claims','disposal_plans','scoped_exports','tenant_protected_profile','matter_inspection_policies','matter_appointments','inspection_requests','inspection_grants','inspection_decisions')),
 (SELECT jsonb_agg(jsonb_build_array(c.relname,n.attname,(
   SELECT coalesce(jsonb_agg(jsonb_build_array(a.grantor::regrole::text,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable)
    ORDER BY a.grantor,coalesce(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable),'[]'::jsonb)
   FROM aclexplode(n.attacl) a LEFT JOIN pg_roles g ON g.oid=a.grantee
   WHERE NOT(coalesce(g.rolname,'PUBLIC')='charter_records_app' OR (coalesce(g.rolname,'PUBLIC')='charter_workspace_app' AND a.privilege_type='UPDATE' AND ((c.relname='users' AND n.attname='disabled_at') OR (c.relname='tenants' AND n.attname='name'))) OR (c.relname='users' AND n.attname='disabled_at' AND coalesce(g.rolname,'PUBLIC')='charter_synthetic_recovery'
    AND a.privilege_type='UPDATE' AND NOT a.is_grantable))
  )) ORDER BY c.relname,n.attnum)
  FROM pg_attribute n JOIN pg_class c ON c.oid=n.attrelid
  WHERE c.relnamespace=current_schema()::regnamespace AND c.relkind IN ('r','v') AND n.attnum>0 AND NOT (c.relname='users' AND n.attname='authority_generation') AND NOT n.attisdropped AND c.relname<>'synthetic_fence_pending' AND c.relname NOT IN ('retention_policies','matter_hold_epochs','holds','hold_custodians','retention_items','tenant_protection','hold_version_claims','disposal_plans','scoped_exports','tenant_protected_profile','matter_inspection_policies','matter_appointments','inspection_requests','inspection_grants','inspection_decisions'))
 )::text`).Scan(&raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGuardedEpochPreservationRejectsUnrelatedACLChanges(t *testing.T) {
	db := testdb.New(t)
	for _, mutation := range []string{
		`GRANT SELECT ON audit_log TO charter_synthetic_recovery`,
		`GRANT INSERT ON audit_log TO PUBLIC`,
		`GRANT INSERT ON audit_log TO charter_synthetic_recovery WITH GRANT OPTION`,
		`GRANT UPDATE(display_name) ON users TO charter_synthetic_recovery`,
		`GRANT SELECT ON audit_log_id_seq TO charter_synthetic_recovery`,
		`REVOKE SELECT ON tenant_roles FROM charter_synthetic_recovery`,
	} {
		t.Run(mutation, func(t *testing.T) {
			tx, err := db.Begin(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			before := guardedEpochPreservationSnapshot(t, tx)
			if _, err := tx.Exec(context.Background(), mutation); err != nil {
				t.Fatal(err)
			}
			if guardedEpochPreservationSnapshot(t, tx) == before {
				t.Fatal("preservation projection concealed an unauthorized ACL delta")
			}
		})
	}
}

func TestGuardedEpochWriterExactPredecessorAndRerun(t *testing.T) {
	const next = "0022_guarded_epoch_writer.sql"
	db := testdb.Unmigrated(t)
	ctx := context.Background()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `CREATE TABLE schema_migrations(version text PRIMARY KEY,applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	installed := 0
	for _, name := range names {
		if name >= next {
			break
		}
		sql, e := migrations.FS.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(ctx, string(sql)); e != nil {
			t.Fatalf("predecessor %s: %v", name, e)
		}
		if _, e = tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, name); e != nil {
			t.Fatal(e)
		}
		installed++
	}
	if installed != 21 {
		t.Fatalf("exact predecessor count=%d, want 21", installed)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	s := store.Store{DB: db}
	tenant, err := s.CreateTenant(ctx, "https://epoch.invalid", "fixture", "epoch predecessor")
	if err != nil {
		t.Fatal(err)
	}
	user, err := s.CreateUser(ctx, tenant, "epoch-user", "epoch user")
	if err != nil {
		t.Fatal(err)
	}
	var auditBefore, membershipEpoch int64
	if err := db.QueryRow(ctx, `SELECT id FROM users WHERE id=$1`, user).Scan(new(string)); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT protected_membership_epoch FROM users WHERE id=$1`, user).Scan(&membershipEpoch); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	// Bind an actual LOGIN to the recovery group before 0022; do not SET ROLE.
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	role, password := "charter_epoch_"+hex.EncodeToString(nonce[:]), hex.EncodeToString(nonce[:])
	ident := `"` + role + `"`
	if _, err := db.Exec(ctx, `CREATE ROLE `+ident+` LOGIN PASSWORD '`+password+`'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `GRANT charter_synthetic_recovery TO `+ident+`; GRANT USAGE ON SCHEMA `+`"`+db.Config().ConnConfig.RuntimeParams["search_path"]+`"`+` TO `+ident); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User, cfg.ConnConfig.Password = role, password
	cfg.ConnConfig.RuntimeParams["search_path"] = db.Config().ConnConfig.RuntimeParams["search_path"]
	recovery, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		recovery.Close()
		_, _ = db.Exec(context.Background(), `DROP OWNED BY `+ident)
		_, _ = db.Exec(context.Background(), `DROP ROLE `+ident)
	})
	if _, err := recovery.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, tenant, user); err == nil {
		t.Fatal("pre-0022 authenticated recovery login unexpectedly changed disabled_at")
	} else if pgErr, ok := err.(*pgconn.PgError); !ok || pgErr.Code != "42501" {
		t.Fatalf("pre-0022 denial was not 42501: %T", err)
	}
	preservationBefore := guardedEpochPreservationSnapshot(t, db)
	applied, err := migrate.Up(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(applied, []string{next, "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("migration delta=%v", applied)
	}
	if guardedEpochPreservationSnapshot(t, db) != preservationBefore {
		t.Fatal("0022 changed legacy bytes, ledger or an unauthorized relation/column ACL")
	}
	tx2, err := recovery.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx2.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, tenant, user); err != nil {
		_ = tx2.Rollback(ctx)
		t.Fatalf("post-0022 authenticated recovery write: %v", err)
	}
	if err := tx2.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var changedEpoch int64
	var auditAfter int64
	if err := db.QueryRow(ctx, `SELECT protected_membership_epoch FROM users WHERE id=$1`, user).Scan(&changedEpoch); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM audit_log`).Scan(&auditAfter); err != nil {
		t.Fatal(err)
	}
	if membershipEpoch != changedEpoch || auditBefore != auditAfter {
		t.Fatal("migration changed predecessor user or audit data")
	}
	var recoveryDisabled, servingDisabled, recoveryAuditInsert, recoveryAuditRead, recoveryAuditUpdate, recoveryAuditDelete bool
	if err := db.QueryRow(ctx, `SELECT has_column_privilege('charter_synthetic_recovery','users','disabled_at','UPDATE'),has_column_privilege('charter_synthetic_inspection','users','disabled_at','UPDATE'),has_table_privilege('charter_synthetic_recovery','audit_log','INSERT'),has_table_privilege('charter_synthetic_recovery','audit_log','SELECT'),has_table_privilege('charter_synthetic_recovery','audit_log','UPDATE'),has_table_privilege('charter_synthetic_recovery','audit_log','DELETE')`).Scan(&recoveryDisabled, &servingDisabled, &recoveryAuditInsert, &recoveryAuditRead, &recoveryAuditUpdate, &recoveryAuditDelete); err != nil {
		t.Fatal(err)
	}
	if !recoveryDisabled || servingDisabled || !recoveryAuditInsert || recoveryAuditRead || recoveryAuditUpdate || recoveryAuditDelete {
		t.Fatalf("unexpected ACL delta recovery_disabled=%t serving_disabled=%t audit_insert=%t audit_read=%t audit_update=%t audit_delete=%t", recoveryDisabled, servingDisabled, recoveryAuditInsert, recoveryAuditRead, recoveryAuditUpdate, recoveryAuditDelete)
	}
	applied, err = migrate.Up(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 {
		t.Fatalf("rerun applied migrations: %v", applied)
	}
	if guardedEpochPreservationSnapshot(t, db) != preservationBefore {
		t.Fatal("0022 rerun changed preserved bytes or ACLs")
	}
}
