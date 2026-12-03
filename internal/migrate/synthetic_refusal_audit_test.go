package migrate_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSyntheticRefusalAuditMigrationPreservesHistory(t *testing.T) {
	const migration = "0015_synthetic_refusal_audit.sql"
	pool := testdb.New(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Rewind only the audit column, its dependent constraint, and the
	// migration marker to reproduce the 0014 shape on this disposable schema.
	_, err := pool.Exec(ctx, `ALTER TABLE synthetic_inspection_audit DROP COLUMN IF EXISTS reason_class;
		DELETE FROM schema_migrations WHERE version='0015_synthetic_refusal_audit.sql'`)
	must(err)
	st := store.Store{DB: pool}
	tenant, err := st.CreateTenant(ctx, "https://synthetic.invalid", "0015", "fixture")
	must(err)
	actor, err := st.CreateUser(ctx, tenant, "reviewer", "fixture actor")
	must(err)
	const history = `SELECT string_agg(row_to_json(a)::jsonb::text,'|' ORDER BY audit_id) FROM (SELECT
		audit_id,tenant_id,matter_id,actor_id,action,request_id,grant_id,prior_revision,policy_revision,selection_digest,outcome,created_at
		FROM synthetic_inspection_audit WHERE audit_id<=2) a`
	_, err = pool.Exec(ctx, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,policy_revision)
		VALUES ($1,gen_random_uuid(),$2,'request','deny',1), ($1,gen_random_uuid(),$2,'policy_edit','allow',2)`, tenant, actor)
	must(err)
	var before, after string
	must(pool.QueryRow(ctx, history).Scan(&before))
	applied, err := migrate.Up(ctx, pool)
	if err != nil || len(applied) != 1 || applied[0] != migration {
		t.Fatalf("expected only the refusal audit migration: %v (%v)", applied, err)
	}
	if again, err := migrate.Up(ctx, pool); err != nil || len(again) != 0 {
		t.Fatalf("migration was not idempotent: %v (%v)", again, err)
	}
	must(pool.QueryRow(ctx, history).Scan(&after))
	if before != after {
		t.Fatal("historical decision bytes changed")
	}
	const insert = `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class)
		VALUES ($1,gen_random_uuid(),$2,'request',$3,$4)`
	for _, tc := range []struct {
		outcome string
		reason  any
	}{{"deny", nil}, {"deny", "not allowlisted"}, {"unknown", "grant_expired"}, {"allow", "grant_expired"}} {
		_, err := pool.Exec(ctx, insert, tenant, actor, tc.outcome, tc.reason)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "synthetic_inspection_audit_reason" {
			t.Fatalf("invalid reason for %s was not rejected by the reason constraint: %v", tc.outcome, err)
		}
	}
	_, err = pool.Exec(ctx, insert, tenant, actor, "deny", "approver_unavailable")
	must(err)
}
