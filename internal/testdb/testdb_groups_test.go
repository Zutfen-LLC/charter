package testdb_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
)

// RC4-a correction: Runtime's group-missing skip is allowed ONLY for
// charter_records_app (created by 0024, absent on predecessor-only
// schemas). Any other missing serving group must fail loudly instead of
// silently returning an unprivileged login. The records-only skip is
// exercised end-to-end here on an exact-0023 schema via a child test
// binary; the fail-fast decision is pinned by
// TestMissingGroupToleratedRecordsOnly (cluster-wide groups cannot be
// made absent on a shared test cluster).
func TestRuntimeGroupGuards(t *testing.T) {
	if os.Getenv("CHARTER_TEST_DATABASE_URL") == "" {
		t.Skip("CHARTER_TEST_DATABASE_URL not set; skipping DB test")
	}
	runProbe := func(mode string) (string, bool) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run", "^TestRuntimeHelperProbe$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), "RC4_HELPER_PROBE="+mode)
		out, err := cmd.CombinedOutput()
		return string(out), err == nil
	}
	out, ok := runProbe("missing-records")
	if !ok || !strings.Contains(out, "RC4_PROBE_OK") {
		t.Fatalf("records-group-missing schema (pre-0024): probe exit ok=%v, want success with RC4_PROBE_OK\n%s", ok, out)
	}
	// The fail-fast half (workspace/evidence absence) is pinned by the pure
	// decision test TestMissingGroupToleratedRecordsOnly: serving groups are
	// cluster-wide, so their absence cannot be staged on a shared test
	// cluster (an earlier probe mode proved exactly that - the groups exist
	// cluster-wide once any schema migrated past 0005).
}

// TestRuntimeHelperProbe runs only as the child of TestRuntimeGroupGuards.
func TestRuntimeHelperProbe(t *testing.T) {
	mode := os.Getenv("RC4_HELPER_PROBE")
	if mode == "" {
		t.Skip("probe child only")
	}
	bound := map[string]string{
		"missing-records": "0024_records_credentials.sql", // installs 0001-0023: records group absent
	}[mode]
	pool := testdb.Unmigrated(t)
	ctx := context.Background()
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	ordered := []string{}
	for _, name := range names {
		if name < bound {
			ordered = append(ordered, name)
		}
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7264001); CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range ordered {
		sql, err := migrations.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES($1)`, name); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	c := testdb.Runtime(t, pool)
	_ = c.Records.Config()
	fmt.Println("RC4_PROBE_OK mode=" + mode)
}
