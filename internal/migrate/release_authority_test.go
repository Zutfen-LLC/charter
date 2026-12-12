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

func TestReleaseAuthorityExactPredecessorAndRerun(t *testing.T) {
	const next = "0019_release_authority_binding.sql"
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
	if installed != 18 {
		t.Fatalf("predecessor count=%d want18", installed)
	}
	must(tx.Commit(ctx))
	s := store.Store{DB: db}
	tenant, err := s.CreateTenant(ctx, "https://tuple.invalid", "fixture", "tuple predecessor")
	must(err)
	actor, err := s.CreateUser(ctx, tenant, "actor", "actor")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "project")
	must(err)
	var audit int64
	must(db.QueryRow(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome) SELECT tenant_id,matter_id,$2,'use','allow' FROM projects WHERE id=$1 RETURNING audit_id`, project, actor).Scan(&audit))
	var before string
	must(db.QueryRow(ctx, `SELECT to_jsonb(a)::text FROM synthetic_inspection_audit a WHERE audit_id=$1`, audit).Scan(&before))
	applied, err := migrate.Up(ctx, db)
	must(err)
	if !slices.Equal(applied, []string{next, "0020_recovery_drain_binding.sql", "0021_governing_authority_reads.sql", "0022_guarded_epoch_writer.sql", "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("delta=%v", applied)
	}
	var preserved string
	var unbound bool
	must(db.QueryRow(ctx, `SELECT (to_jsonb(a)-'authority_position'-'authority_digest')::text,authority_position IS NULL AND authority_digest IS NULL FROM synthetic_inspection_audit a WHERE audit_id=$1`, audit).Scan(&preserved, &unbound))
	if preserved != before || !unbound {
		t.Fatal("legacy audit rewritten or retroactively bound")
	}
	applied, err = migrate.Up(ctx, db)
	must(err)
	if len(applied) != 0 {
		t.Fatal("rerun not empty")
	}
	_, err = db.Exec(ctx, `INSERT INTO synthetic_authority_position(tenant_id,position,acked_position,acked_digest) VALUES($1,7,7,decode(repeat('ab',32),'hex'))`, tenant)
	must(err)
	var exact bool
	must(db.QueryRow(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,authority_position,authority_digest) SELECT tenant_id,matter_id,$2,'use','allow',999,decode(repeat('cd',32),'hex') FROM projects WHERE id=$1 RETURNING authority_position=7 AND authority_digest=decode(repeat('ab',32),'hex')`, project, actor).Scan(&exact))
	if !exact {
		t.Fatal("allow did not bind actual markers; supplied tuple accepted")
	}
	if _, err = db.Exec(ctx, `UPDATE synthetic_inspection_audit SET authority_position=999 WHERE audit_id=$1`, audit); err == nil {
		t.Fatal("authority tuple audit mutable")
	}
}
