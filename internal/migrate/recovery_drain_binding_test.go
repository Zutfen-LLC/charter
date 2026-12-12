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

func TestRecoveryDrainBindingExactPredecessorAndRerun(t *testing.T) {
	const next = "0020_recovery_drain_binding.sql"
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
	if installed != 19 {
		t.Fatalf("exact predecessor count=%d want19", installed)
	}
	must(tx.Commit(ctx))
	tenant, err := (&store.Store{DB: db}).CreateTenant(ctx, "https://drain-migration.invalid", "predecessor", "drain predecessor")
	must(err)
	var id int64
	must(db.QueryRow(ctx, `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome) VALUES($1,'drain','allow') RETURNING id`, tenant).Scan(&id))
	var before, ledgerBefore, aclBefore string
	must(db.QueryRow(ctx, `SELECT to_jsonb(a)::text FROM synthetic_recovery_audit a WHERE id=$1`, id).Scan(&before))
	must(db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM schema_migrations m WHERE version<$1`, next).Scan(&ledgerBefore))
	must(db.QueryRow(ctx, `SELECT relacl::text FROM pg_class WHERE oid='synthetic_recovery_audit'::regclass`).Scan(&aclBefore))
	applied, err := migrate.Up(ctx, db)
	must(err)
	if !slices.Equal(applied, []string{next, "0021_governing_authority_reads.sql", "0022_guarded_epoch_writer.sql", "0023_fence_append_pending.sql", "0024_records_credentials.sql", "0025_privileged_identity_guard.sql", "0026_inspection_grants.sql"}) {
		t.Fatalf("unexpected drain successor delta=%v", applied)
	}
	verify := func() {
		var after, ledgerAfter, aclAfter string
		var unbound bool
		must(db.QueryRow(ctx, `SELECT (to_jsonb(a)-'recovery_id'-'generation'-'evidence_payload')::text,recovery_id IS NULL AND generation IS NULL AND evidence_payload IS NULL FROM synthetic_recovery_audit a WHERE id=$1`, id).Scan(&after, &unbound))
		must(db.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(m) ORDER BY version)::text FROM schema_migrations m WHERE version<$1`, next).Scan(&ledgerAfter))
		must(db.QueryRow(ctx, `SELECT relacl::text FROM pg_class WHERE oid='synthetic_recovery_audit'::regclass`).Scan(&aclAfter))
		if before != after || ledgerBefore != ledgerAfter || aclBefore != aclAfter || !unbound {
			t.Fatal("drain migration rewrote legacy history/ACL/ledger or retroactively bound an old proof")
		}
	}
	verify()
	var columns []string
	var predicate string
	var valid bool
	must(db.QueryRow(ctx, `SELECT array_agg(a.attname::text ORDER BY k.ordinality),pg_get_expr(i.indpred,i.indrelid),i.indisvalid
 FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum,ordinality)
 JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum
 WHERE i.indexrelid='synthetic_recovery_drain_proof_lookup'::regclass GROUP BY pg_get_expr(i.indpred,i.indrelid),i.indisvalid`).Scan(&columns, &predicate, &valid))
	if !valid || !slices.Equal(columns, []string{"tenant_id", "recovery_id", "generation", "id"}) || predicate != "((action = 'drain'::text) AND (outcome = 'allow'::text))" {
		t.Fatalf("drain lookup identity/predicate changed: columns=%v predicate=%q valid=%t", columns, predicate, valid)
	}
	applied, err = migrate.Up(ctx, db)
	must(err)
	if len(applied) != 0 {
		t.Fatalf("drain successor rerun applied %v", applied)
	}
	verify()
}
