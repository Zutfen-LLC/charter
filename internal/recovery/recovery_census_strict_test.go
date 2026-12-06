// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type strictFixture struct {
	dsn        string
	pool       *pgxpool.Pool
	svc        *Service
	ac         *authority.Client
	tenant, id string
	generation uint64
	opts       DrainOptions
}

func newStrictFixture(t *testing.T) strictFixture {
	t.Helper()
	if DrainIdleExcludePrefix != "" {
		t.Fatal("production prefix must be unset")
	}
	dsn := strictDatabaseDSN(t)
	pool := strictPool(t, dsn)
	ctx := context.Background()
	tenant, err := (&store.Store{DB: pool}).CreateTenant(ctx, "https://fixture.invalid", "strict-census", "strict census")
	if err != nil {
		t.Fatal(err)
	}
	return makeStrictBoundFixture(t, pool, dsn, tenant)
}

// strictDatabaseDSN provisions a database dedicated to this fixture. The
// strict census is database-scoped by production design, so clean-state
// assertions (no outstanding transactions, revocable catalog privileges)
// are only meaningful on a database no other concurrently executing
// package shares: `go test ./...` runs packages in parallel against the
// single CI database. The schema-per-test mechanism does not isolate
// pg_stat_activity or database-wide PUBLIC privileges, so the fixture
// owns a whole database instead.
func strictDatabaseDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("CHARTER_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("CHARTER_TEST_DATABASE_URL not set; skipping DB test")
	}
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	dbname := "charter_strict_" + hex.EncodeToString(b[:])
	admin, err := pgx.Connect(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err := admin.Exec(context.Background(), "CREATE DATABASE "+pgx.Identifier{dbname}.Sanitize()); err != nil {
		t.Fatalf("strict fixture database: %v", err)
	}
	// Registered before any fixture pool exists (LIFO: runs after every
	// pool in this test has closed). WITH (FORCE) terminates any
	// connection a failed assertion path left behind, so teardown cannot
	// wedge on it; a drop failure fails the test.
	t.Cleanup(func() {
		cleanup, err := pgx.Connect(context.Background(), base)
		if err != nil {
			t.Errorf("strict fixture database cleanup connect: %v", err)
			return
		}
		defer cleanup.Close(context.Background())
		if _, err := cleanup.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{dbname}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Errorf("strict fixture database cleanup: %v", err)
		}
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbname
	return u.String()
}

// strictPool is testdb.New's schema-per-test construction parameterized
// by DSN, so it can target the fixture's dedicated database.
func strictPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	schema := "charter_test_" + hex.EncodeToString(b[:])
	adminCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	adminCfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_admin"
	admin, err := pgxpool.NewWithConfig(ctx, adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("strict fixture schema teardown: %v", err)
		}
		admin.Close()
	})
	if _, err := migrate.Up(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}
func makeStrictBoundFixture(t *testing.T, pool *pgxpool.Pool, dsn string, tenant string) strictFixture {
	t.Helper()
	ctx := context.Background()
	// Use the protocol fixture's construction without setting its prefix seam.
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Provision(dir, "strict-census", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sock := dir + "/ac.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	ac := authority.NewClient("http://ac/", genesis.DeploymentID, genesis.GenesisDigest, vk, authority.UnixTransport(sock)).WithOperator(op)
	key, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := handoff.NewService(ac, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err = bootstrap.Bootstrap(ctx, tenant, key.Digest()); err != nil {
		t.Fatal(err)
	}
	guarded := guardedRecoveryWriterPool(t, pool, dsn)
	svc, err := NewService(ac, guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return strictFixture{dsn: dsn, pool: pool, svc: svc, ac: ac, tenant: tenant, id: id, generation: generation, opts: DrainOptions{OldLineageDigest: key.Digest(), EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"custody":"verified"}`)}}
}
func strictConn(t *testing.T, f strictFixture, name string) *pgx.Conn {
	t.Helper()
	cfg, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = f.pool.Config().ConnConfig.RuntimeParams["search_path"]
	cfg.RuntimeParams["application_name"] = name
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	var owner, writer string
	if err = conn.QueryRow(context.Background(), "select current_user").Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if err = f.svc.PG.QueryRow(context.Background(), "select current_user").Scan(&writer); err != nil {
		t.Fatal(err)
	}
	if owner == writer {
		t.Fatal("roles are not distinct")
	}
	return conn
}
func strictExec(t *testing.T, c *pgx.Conn, q string) {
	t.Helper()
	if _, err := c.Exec(context.Background(), q); err != nil {
		t.Fatal(err)
	}
}
func allowCount(t *testing.T, f strictFixture) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2`, f.tenant, f.id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func TestStrictDrainDashRefusal(t *testing.T) {
	f := newStrictFixture(t)
	c := strictConn(t, f, "-")
	strictExec(t, c, "BEGIN")
	strictExec(t, c, "SELECT 1")
	_, err := f.svc.Drain(context.Background(), f.tenant, f.id, f.opts)
	if err == nil {
		t.Error("drain wrongly accepted dash open transaction")
	}
	if n := allowCount(t, f); n != 0 {
		t.Errorf("refused drain persisted allow rows=%d", n)
	}
	// The refusal is durable on the continuity ledger: the census denial
	// writes the drain deny audit row (the audit effect, not just the
	// returned error).
	var denied int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='deny'`, f.tenant).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied < 1 {
		t.Error("refused drain wrote no drain deny audit row")
	}
}
func TestStrictCaptureDashRefusal(t *testing.T) {
	f := newStrictFixture(t)
	ctx := context.Background()
	if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err != nil {
		t.Fatalf("clean drain: %v", err)
	}
	before, err := f.ac.Head(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chainBefore, err := f.ac.Chain(ctx, f.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := strictConn(t, f, "-")
	strictExec(t, c, "BEGIN")
	strictExec(t, c, "SELECT 1")
	_, err = f.svc.CaptureAndFence(ctx, f.tenant, f.id, f.generation)
	if err == nil {
		t.Error("capture wrongly proceeded with dash transaction")
	}
	after, err := f.ac.Head(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chainAfter, err := f.ac.Chain(ctx, f.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(chainBefore, chainAfter) {
		t.Error("capture changed authority head or chain on refusal")
	}
	for _, r := range chainAfter {
		if r.Kind == authority.KindRecoveryFence {
			t.Error("capture appended recovery fence on refusal")
		}
	}
	if err = c.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = f.svc.Drain(ctx, f.tenant, f.id, f.opts); err != nil {
		t.Fatalf("drain after termination: %v", err)
	}
	cap, err := f.svc.CaptureAndFence(ctx, f.tenant, f.id, f.generation)
	if err != nil {
		t.Fatalf("capture after termination: %v", err)
	}
	if cap.FenceID == "" {
		t.Error("missing fence id")
	}
	chainFinal, err := f.ac.Chain(ctx, f.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range chainFinal {
		if r.Kind == authority.KindRecoveryFence {
			found = true
		}
	}
	if !found {
		t.Error("successful capture did not append a recovery fence")
	}
}
func TestStrictCensusMatrix(t *testing.T) {
	f := newStrictFixture(t)
	ctx := context.Background()
	for _, tc := range []struct{ name, app, begin, query string }{
		{"empty", "", "BEGIN", "SELECT 1"}, {"dash", "-", "BEGIN", "SELECT 1"}, {"ordinary", "ordinary", "BEGIN", "SELECT 1"}, {"fixture", "charter_test_x", "BEGIN", "SELECT 1"}, {"percent", "%", "BEGIN", "SELECT 1"}, {"underscore", "_", "BEGIN", "SELECT 1"}, {"embedded_percent", "a%b", "BEGIN", "SELECT 1"}, {"read_only", "read-only", "BEGIN READ ONLY", "SELECT 1"}, {"write", "writer", "BEGIN", "CREATE TEMP TABLE strict_write (id int)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := strictConn(t, f, tc.app)
			strictExec(t, c, tc.begin)
			strictExec(t, c, tc.query)
			_, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts)
			if err == nil {
				t.Errorf("drain accepted open transaction app=%q", tc.app)
			}
			if err = c.Close(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("active_write", func(t *testing.T) {
		// A deterministically parked WRITE: the insert blocks on a
		// test-held advisory lock through a BEFORE trigger, so the
		// transaction is actively inside a write when the census runs —
		// no timing reliance.
		exec := func(q string) {
			t.Helper()
			if _, err := f.pool.Exec(ctx, q); err != nil {
				t.Fatalf("active-write fixture setup (%s): %v", q, err)
			}
		}
		exec(`CREATE TABLE strict_active_write(id int)`)
		t.Cleanup(func() { _, _ = f.pool.Exec(ctx, `DROP TABLE strict_active_write`) })
		exec(`CREATE OR REPLACE FUNCTION strict_park_write() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(743402, 918273);
  RETURN NEW;
END $$`)
		t.Cleanup(func() { _, _ = f.pool.Exec(ctx, `DROP FUNCTION strict_park_write()`) })
		exec(`CREATE TRIGGER strict_park_write BEFORE INSERT ON strict_active_write FOR EACH ROW EXECUTE FUNCTION strict_park_write()`)
		blocker, err := f.pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := blocker.Exec(ctx, "SELECT pg_advisory_xact_lock(743402, 918273)"); err != nil {
			t.Fatal(err)
		}
		var unblocked bool
		unblock := func() {
			if unblocked {
				return
			}
			unblocked = true
			_, _ = blocker.Exec(ctx, "COMMIT")
			blocker.Release()
		}
		t.Cleanup(unblock)
		c := strictConn(t, f, "active-writer")
		strictExec(t, c, "BEGIN")
		inserted := make(chan error, 1)
		go func() {
			_, err := c.Exec(ctx, "INSERT INTO strict_active_write VALUES (1)")
			inserted <- err
		}()
		deadline := time.Now().Add(5 * time.Second)
		parked := false
		for time.Now().Before(deadline) {
			err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND state='active' AND wait_event_type='Lock' AND wait_event='advisory')`, c.PgConn().PID()).Scan(&parked)
			if err != nil {
				t.Fatal(err)
			}
			if parked {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !parked {
			t.Fatal("active write insert never parked on the test-held advisory lock")
		}
		if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err == nil {
			t.Error("active write transaction accepted")
		}
		unblock()
		if err := <-inserted; err != nil {
			t.Fatalf("parked insert did not complete: %v", err)
		}
		strictExec(t, c, "COMMIT")
	})
	t.Run("idle_no_transaction", func(t *testing.T) {
		c := strictConn(t, f, "idle")
		if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err != nil {
			t.Fatalf("idle connection refused: %v", err)
		}
		_ = c.Close(ctx)
	})
	t.Run("prepared", func(t *testing.T) {
		// PREPARE TRANSACTION requires max_prepared_transactions > 0.
		// The shared CI service container runs with it disabled, where
		// pg_prepared_xacts is always empty and the subtest fixture
		// cannot be constructed; the prepared-census refusal is
		// exercised on prepared-capable substrates (the dual-tagged
		// suite and the drill's D-15 rows on dedicated PostgreSQL).
		var maxPrepared int
		if err := f.pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer`).Scan(&maxPrepared); err != nil {
			t.Fatal(err)
		}
		if maxPrepared == 0 {
			t.Skip("prepared transactions disabled on this substrate (max_prepared_transactions=0); prepared-census refusal exercised on prepared-capable substrates")
		}
		c := strictConn(t, f, "prepared")
		strictExec(t, c, "BEGIN")
		strictExec(t, c, "SELECT 1")
		var gidb [6]byte
		if _, err := rand.Read(gidb[:]); err != nil {
			t.Fatal(err)
		}
		gid := "charter_f01_strict_prepared_" + hex.EncodeToString(gidb[:])
		strictExec(t, c, "PREPARE TRANSACTION '"+gid+"'")
		t.Cleanup(func() { _, _ = f.pool.Exec(ctx, "ROLLBACK PREPARED '"+gid+"'") })
		_, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts)
		if err == nil || !strings.Contains(err.Error(), "outstanding transaction") {
			t.Errorf("prepared transaction not refused: %v", err)
		}
		strictExec(t, c, "ROLLBACK PREPARED '"+gid+"'")
		_ = c.Close(ctx)
	})
}
func TestStrictCensusFixturePrefix(t *testing.T) {
	f := newStrictFixture(t)
	ctx := context.Background()
	DrainIdleExcludePrefix = "charter_test_"
	t.Cleanup(func() { DrainIdleExcludePrefix = "" })
	c := strictConn(t, f, "charter_test_x")
	strictExec(t, c, "BEGIN")
	strictExec(t, c, "SELECT 1")
	if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err != nil {
		t.Fatalf("prefixed transaction refused: %v", err)
	}
	other := strictConn(t, f, "foreign")
	strictExec(t, other, "BEGIN")
	strictExec(t, other, "SELECT 1")
	if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err == nil {
		t.Error("non-prefixed transaction accepted")
	}
}

// TestStrictCensusQueryFailureDeny injects a real permission error into each
// census query (the lock census and the prepared-transaction census) and
// proves both census sites fail closed: Drain refuses with the drain deny
// audit row written, and CaptureAndFence returns the error before fencing
// with no authority effect.
func TestStrictCensusQueryFailureDeny(t *testing.T) {
	for _, tc := range []struct{ name, view, short string }{
		{"lock_census", "pg_catalog.pg_locks", "pg_locks"},
		{"prepared_census", "pg_catalog.pg_prepared_xacts", "pg_prepared_xacts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStrictFixture(t)
			ctx := context.Background()
			// Legitimate drain evidence first, so the fence path reaches
			// its live census rather than the missing-proof refusal.
			if _, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts); err != nil {
				t.Fatalf("clean drain: %v", err)
			}
			var writer string
			if err := f.svc.PG.QueryRow(ctx, "select current_user").Scan(&writer); err != nil {
				t.Fatal(err)
			}
			if writer == "charter" {
				t.Fatal("recovery writer is the fixture superuser; injection would not bind")
			}
			// The fixture database is exclusively owned by this serial
			// package run: no concurrent suite executes against it while
			// the database-wide PUBLIC privilege is revoked here.
			var publicHadSelect bool
			if err := f.pool.QueryRow(ctx, "SELECT has_table_privilege('public', $1, 'SELECT')", tc.view).Scan(&publicHadSelect); err != nil {
				t.Fatal(err)
			}
			if !publicHadSelect {
				t.Fatalf("%s is not publicly readable in the fixture posture; the injection would not bind", tc.view)
			}
			exec := func(q string) {
				t.Helper()
				if _, err := f.pool.Exec(ctx, q); err != nil {
					t.Fatalf("census failure fixture (%s): %v", q, err)
				}
			}
			exec("REVOKE SELECT ON " + tc.view + " FROM PUBLIC")
			t.Cleanup(func() {
				// Restore the captured prior privilege state exactly
				// (conditional, so an initially-revoked state is never
				// granted) and verify the restoration.
				restore := "REVOKE SELECT ON " + tc.view + " FROM PUBLIC"
				if publicHadSelect {
					restore = "GRANT SELECT ON " + tc.view + " TO PUBLIC"
				}
				if _, err := f.pool.Exec(ctx, restore); err != nil {
					t.Errorf("census failure restore (%s): %v", tc.view, err)
				}
				var restored bool
				if err := f.pool.QueryRow(ctx, "SELECT has_table_privilege('public', $1, 'SELECT')", tc.view).Scan(&restored); err != nil {
					t.Errorf("census failure restore check (%s): %v", tc.view, err)
				} else if restored != publicHadSelect {
					t.Errorf("census failure restore (%s): public select=%v want=%v", tc.view, restored, publicHadSelect)
				}
			})
			requireCensusPermissionError := func(stage string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s succeeded with the %s query unreadable", stage, tc.name)
				}
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
					t.Fatalf("%s error is not the injected census permission failure: %v", stage, err)
				}
				if !strings.Contains(pgErr.Message, tc.short) {
					t.Fatalf("%s permission error names neither the target catalog view (%s): %v", stage, tc.view, pgErr.Message)
				}
			}
			_, err := f.svc.Drain(ctx, f.tenant, f.id, f.opts)
			requireCensusPermissionError("drain", err)
			var denied int
			if derr := f.pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='deny'`, f.tenant).Scan(&denied); derr != nil {
				t.Fatal(derr)
			}
			if denied < 1 {
				t.Error("census failure wrote no drain deny audit row")
			}
			before, herr := f.ac.Head(ctx, f.tenant)
			if herr != nil {
				t.Fatal(herr)
			}
			chainBefore, cerr := f.ac.Chain(ctx, f.tenant, 0)
			if cerr != nil {
				t.Fatal(cerr)
			}
			_, ferr := f.svc.CaptureAndFence(ctx, f.tenant, f.id, f.generation)
			requireCensusPermissionError("capture", ferr)
			after, aerr := f.ac.Head(ctx, f.tenant)
			if aerr != nil {
				t.Fatal(aerr)
			}
			chainAfter, cherr := f.ac.Chain(ctx, f.tenant, 0)
			if cherr != nil {
				t.Fatal(cherr)
			}
			if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(chainBefore, chainAfter) {
				t.Error("census failure changed authority state")
			}
			for _, r := range chainAfter {
				if r.Kind == authority.KindRecoveryFence {
					t.Error("census failure appended a recovery fence")
				}
			}
		})
	}
}
