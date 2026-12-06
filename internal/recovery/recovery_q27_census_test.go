// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// guardedRecoveryWriterPool provisions the production-posture recovery
// writer login: a distinct role that is a member of
// charter_synthetic_recovery only. The drain census must hold with the
// service running under this login while the serving pools run under the
// fixture owner login (a different role). The writer pool connects to the
// same database as the fixture pool (dsn; the shared CI database for the
// cross-role census fixtures, the fixture-owned database for the strict
// fixtures that assert exclusive database state).
func guardedRecoveryWriterPool(t *testing.T, pool *pgxpool.Pool, dsn string) *pgxpool.Pool {
	t.Helper()
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		t.Fatal("fixture schema unavailable")
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	login := "charter_syn_rcv_" + hex.EncodeToString(b[:])
	password := "guard-" + hex.EncodeToString(b[:])
	if _, err := pool.Exec(context.Background(), "CREATE ROLE "+pgx.Identifier{login}.Sanitize()+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatalf("guarded recovery writer role: %v", err)
	}
	// The role is cluster-wide state: it outlives the per-test schema, so
	// it must be dropped explicitly. Registered immediately after creation
	// (before the grants, so a failed grant still cleans the role up) and
	// before the pool's Close, so LIFO cleanup closes the guarded pool
	// first, while the fixture owner pool (which performs the drop) is
	// still open and before the schema teardown. A cleanup failure fails
	// the test: a leaked role must never pass silently.
	t.Cleanup(func() {
		// Attempt every cleanup step and report each failure: a failed
		// REVOKE must not skip the DROP ROLE attempt.
		for _, q := range []string{
			"REVOKE USAGE ON SCHEMA " + pgx.Identifier{schema}.Sanitize() + " FROM " + pgx.Identifier{login}.Sanitize(),
			"REVOKE charter_synthetic_recovery FROM " + pgx.Identifier{login}.Sanitize(),
			"DROP ROLE " + pgx.Identifier{login}.Sanitize(),
		} {
			if _, err := pool.Exec(context.Background(), q); err != nil {
				t.Errorf("guarded recovery writer role cleanup step (%s): %v", q, err)
			}
		}
	})
	if _, err := pool.Exec(context.Background(), "GRANT charter_synthetic_recovery TO "+pgx.Identifier{login}.Sanitize()); err != nil {
		t.Fatalf("guarded recovery writer membership: %v", err)
	}
	if _, err := pool.Exec(context.Background(), "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+pgx.Identifier{login}.Sanitize()); err != nil {
		t.Fatalf("guarded recovery writer schema usage: %v", err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_guarded_recovery"
	cfg.ConnConfig.User = login
	cfg.ConnConfig.Password = password
	out, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(out.Close)
	return out
}

// TestDrainCensusCountsForeignRoleOpenTransactions reproduces the D-15
// idle-in-transaction census defect under privilege separation:
// pg_stat_activity.state is masked to NULL for sessions owned by other
// roles (no pg_read_all_stats), so a state-based census executed by the
// recovery writer login is structurally blind to the fixture owner's
// old-serving backends. The drain must therefore observe open
// transactions through pg_locks (visible to every role) joined to the
// unmasked application_name for the harness exclusion, and must refuse
// while any non-excluded backend holds an open transaction.
func TestDrainCensusCountsForeignRoleOpenTransactions(t *testing.T) {
	// Harness pools carry a charter_test_<schema> application name; the
	// drain's census excludes them explicitly (production excludes
	// nothing — see DrainIdleExcludePrefix).
	DrainIdleExcludePrefix = "charter_test_"
	t.Cleanup(func() { DrainIdleExcludePrefix = "" })
	ctx := context.Background()
	pool := testdb.New(t)
	tenant, err := (&store.Store{DB: pool}).CreateTenant(ctx, "https://fixture.invalid", "recovery-q27-census", "cross-role census fixture")
	if err != nil {
		t.Fatal(err)
	}
	operator, _, lineage := startRecoveryAC(t, tenant)
	guarded := guardedRecoveryWriterPool(t, pool, os.Getenv("CHARTER_TEST_DATABASE_URL"))
	svc, err := NewService(operator, guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	opts := DrainOptions{
		OldLineageDigest:    lineage,
		EngineTerminated:    true,
		TerminationVerified: true,
		Evidence:            json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}

	// An ordinary old-serving backend under the fixture owner login (a
	// different role than the recovery writer) is left idle inside an
	// open transaction.
	schema := pool.Config().ConnConfig.RuntimeParams["search_path"]
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = "recovery-q27-old-serving"
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("old-serving backend: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}

	if _, err := svc.Drain(ctx, tenant, id, opts); err == nil {
		t.Fatal("Q-27/D-15: drain accepted while an old-serving backend of another role held an open transaction")
	}
	var denied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2`, tenant, id).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied != 0 {
		t.Fatalf("refused census persisted a drain allow row: rows=%d", denied)
	}

	// The harness-only charter_test_ exclusion must keep working: the
	// census ignores harness-named pools while the foreign-role backend
	// remains outstanding only after it ends its transaction.
	if _, err := conn.Exec(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	receipt, err := svc.Drain(ctx, tenant, id, opts)
	if err != nil {
		t.Fatalf("drain refused after every non-excluded transaction ended: %v", err)
	}
	var proof drainEvidence
	if err := json.Unmarshal(receipt, &proof); err != nil {
		t.Fatal(err)
	}
	if proof.Prepared != 0 || proof.IdleInTransaction != 0 {
		t.Fatalf("drain receipt census not empty: prepared=%d idle=%d", proof.Prepared, proof.IdleInTransaction)
	}
}
