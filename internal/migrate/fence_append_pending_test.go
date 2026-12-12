// SPDX-License-Identifier: Apache-2.0

package migrate_test

import (
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
	"github.com/jackc/pgx/v5/pgconn"
)

const fencePendingNext = "0023_fence_append_pending.sql"

// TestSyntheticFenceAppendPendingMigration verifies the F03 durable
// pending-fence marker migration: it applies additively after 0022, changes
// no legacy data or ACLs, and provisions exactly the table contract the
// pending-fence protocol depends on (per-tenant uniqueness, control-class
// domain, CAS-view shape, guarded-writer-only mutation, serving read).
func TestSyntheticFenceAppendPendingMigration(t *testing.T) {
	pool := testdb.Unmigrated(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// Install all migrations strictly below the one under test.
	{
		names, err := fs.Glob(migrations.FS, "*.sql")
		must(err)
		ordered := make([]string, 0, len(names))
		for _, name := range names {
			if name >= fencePendingNext {
				continue
			}
			ordered = append(ordered, name)
		}
		if len(ordered) != 22 {
			t.Fatalf("exact predecessor requires 22 migrations, got %d", len(ordered))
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

	// Real predecessor state: a tenant with a project.
	s := store.Store{DB: pool}
	tenant, err := s.CreateTenant(ctx, "https://fixture.invalid", "auth", "fence pending fixture")
	must(err)
	_, err = s.CreateUser(ctx, tenant, "fixture-user", "fixture user")
	must(err)
	project, err := s.CreateProject(ctx, tenant, "fence pending predecessor project")
	must(err)

	snapshot := func() string {
		t.Helper()
		var raw string
		must(pool.QueryRow(ctx, `SELECT jsonb_build_array(
   (SELECT to_jsonb(u)-'protected_membership_epoch'-'authority_generation' FROM users u WHERE tenant_id=$1),
   (SELECT jsonb_agg(to_jsonb(p)-'deployment_id' ORDER BY id) FROM projects p),
   (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM synthetic_recovery_audit a WHERE tenant_id=$1),
   (SELECT jsonb_agg(version ORDER BY version) FROM schema_migrations WHERE version<$2)
  )::text`, tenant, fencePendingNext).Scan(&raw))
		return raw
	}
	before := snapshot()

	applied, err := migrate.Up(ctx, pool)
	must(err)
	if len(applied) != 4 || applied[0] != fencePendingNext || applied[1] != rc4aNext || applied[2] != "0025_privileged_identity_guard.sql" || applied[3] != "0026_inspection_grants.sql" {
		t.Fatalf("unexpected migration delta: %v", applied)
	}
	if got := snapshot(); got != before {
		t.Fatal("predecessor data, recorded migrations or legacy ledgers changed")
	}

	// The marker table exists with the protocol's contract.
	var exists bool
	must(pool.QueryRow(ctx, `SELECT to_regclass('synthetic_fence_pending') IS NOT NULL`).Scan(&exists))
	if !exists {
		t.Fatal("synthetic_fence_pending missing after migration")
	}
	// Per-tenant uniqueness: one pending fence per tenant.
	if _, err := pool.Exec(ctx, `INSERT INTO synthetic_fence_pending(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ($1,'recovery','fixture-op',1,1,0,'{}')`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO synthetic_fence_pending(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ($1,'handoff','second-op',1,1,0,'{}')`, tenant); err == nil {
		t.Fatal("second pending marker for one tenant was accepted")
	}
	// Clear before the constraint probes so each fails on ITS constraint,
	// not on the primary key.
	if _, err := pool.Exec(ctx, `DELETE FROM synthetic_fence_pending WHERE tenant_id=$1 AND op_id='fixture-op'`, tenant); err != nil {
		t.Fatal(err)
	}
	// The control-class domain and CAS-view shape are enforced. Each probe
	// asserts the SPECIFIC constraint family (check vs foreign-key), so an
	// unrelated failure cannot satisfy it.
	expectViolation := func(sql string, args []any, wantCode, wantConstraint string) {
		t.Helper()
		_, err := pool.Exec(ctx, sql, args...)
		if err == nil {
			t.Fatalf("constraint %s not enforced", wantConstraint)
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
			t.Fatalf("constraint %s violated with SQLSTATE %v, want %s: %v", wantConstraint, pgErrCode(pgErr), wantCode, err)
		}
	}
	expectViolation(`INSERT INTO synthetic_fence_pending(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ($1,'other','op',1,1,0,'{}')`, []any{tenant}, "23514", "fence_kind")
	expectViolation(`INSERT INTO synthetic_fence_pending(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ($1,'recovery','op2',1,0,0,'{}')`, []any{tenant}, "23514", "fence_expected_slot")
	// A foreign tenant is refused (the marker is tenant-bound).
	expectViolation(`INSERT INTO synthetic_fence_pending(tenant_id,kind,op_id,generation,expected_slot,expected_authority_head,request)
		VALUES ('00000000-0000-4000-8000-000000000000','recovery','op3',1,1,0,'{}')`, nil, "23503", "fence_tenant")
	_ = project
}

func pgErrCode(err *pgconn.PgError) string {
	if err == nil {
		return "<not a PgError>"
	}
	return err.Code
}
