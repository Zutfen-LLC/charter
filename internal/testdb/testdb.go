// Package testdb gives tests an isolated, migrated schema in the database named
// by CHARTER_TEST_DATABASE_URL. It only ever creates and drops its own
// uniquely named charter_test_* schema.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/jackc/pgx/v5/pgxpool"
)

// New returns a pool bound to a fresh migrated schema, or skips the test when
// no test database is configured.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := Unmigrated(t)
	if _, err := migrate.Up(context.Background(), pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

// Unmigrated creates only the test namespace, for upgrade tests that must
// install a real predecessor rather than approximate it by reversing DDL.
func Unmigrated(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("CHARTER_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("CHARTER_TEST_DATABASE_URL not set; skipping DB test")
	}
	ctx := context.Background()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	schema := "charter_test_" + hex.EncodeToString(b[:])
	adminCfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	// Harness housekeeping: the admin pool carries the drain census's
	// test-only exclusion prefix on every pooled connection.
	adminCfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_admin"
	admin, err := pgxpool.NewWithConfig(ctx, adminCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	// The schema name itself carries the charter_test_ prefix, so this
	// pool's application_name (used to count a test's OWN lock waiters
	// without seeing those of other tests running in parallel in the same
	// database) also matches the drain census's test-only exclusion prefix.
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("cleanup of schema %s failed: %v", schema, err)
		}
		admin.Close()
	})

	return pool
}

// Clone opens another pool onto the same database and schema as pool, so a test
// can make the authorization pool and the evidence pool fail independently.
func Clone(t *testing.T, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	p, err := pgxpool.NewWithConfig(context.Background(), pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// Creds are REAL login credentials for the two serving roles, as a deployment
// would provision them: the workspace login is a member of charter_workspace_app
// only, the evidence login a member of charter_evidence_app only. Tests that
// claim anything about runtime protection must use these, not SET ROLE from an
// owner connection.
type Creds struct {
	WorkspaceRole, EvidenceRole, RecordsRole string
	WorkspaceURL, EvidenceURL, RecordsURL    string
	// OwnerURL authenticates as the schema owner (a superuser in tests) on the
	// same schema: the credential the server must refuse to serve with.
	OwnerURL            string
	Workspace, Evidence *pgxpool.Pool
	Records             *pgxpool.Pool
}

// Runtime creates the three login roles (random names, cluster-wide) for the
// schema behind owner, connects as them, and drops everything on cleanup.
func Runtime(t *testing.T, owner *pgxpool.Pool) Creds {
	t.Helper()
	base := os.Getenv("CHARTER_TEST_DATABASE_URL")
	u, err := url.Parse(base)
	if err != nil || base == "" {
		t.Fatalf("bad CHARTER_TEST_DATABASE_URL: %v", err)
	}
	schema := owner.Config().ConnConfig.RuntimeParams["search_path"]
	ctx := context.Background()
	var b [5]byte
	_, _ = rand.Read(b[:])
	sfx := hex.EncodeToString(b[:])
	c := Creds{WorkspaceRole: "charter_rt_ws_" + sfx, EvidenceRole: "charter_rt_ev_" + sfx, RecordsRole: "charter_rt_rec_" + sfx}
	pw := "pw-" + sfx
	groups := map[string]string{c.WorkspaceRole: "charter_workspace_app", c.EvidenceRole: "charter_evidence_app", c.RecordsRole: "charter_records_app"}
	// Preflight every serving group BEFORE creating any login, and register
	// cleanup before the loop: a fatal below must not leak roles created
	// earlier in the loop (their passwords are derivable from the role
	// names). Only the records group may be absent: it is created by
	// migration 0024, and predecessor-only schemas (exact-0023 upgrade
	// tests) legitimately lack it. Any other missing group means the schema
	// is not migrated far enough for Runtime; fail loudly instead of
	// returning a login with no membership (RC4-a correction,
	// TestRuntimeGroupGuards). Existence is snapshotted here and reused in
	// the loop (groups cannot vanish mid-test in practice).
	created := []string{}
	t.Cleanup(func() {
		if c.Workspace != nil {
			c.Workspace.Close()
		}
		if c.Evidence != nil {
			c.Evidence.Close()
		}
		if c.Records != nil {
			c.Records.Close()
		}
		for _, r := range created {
			_, _ = owner.Exec(context.Background(), `DROP OWNED BY `+r)
			if _, err := owner.Exec(context.Background(), `DROP ROLE `+r); err != nil {
				t.Errorf("cleanup of role %s failed: %v", r, err)
			}
		}
	})
	grpExists := map[string]bool{}
	for _, member := range []string{"charter_workspace_app", "charter_evidence_app", "charter_records_app"} {
		var exists bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1)`, member).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		grpExists[member] = exists
		if !exists && !missingGroupTolerated(member) {
			t.Fatalf("serving group %s does not exist: schema is not migrated far enough for testdb.Runtime", member)
		}
	}
	for role, member := range groups {
		if _, err := owner.Exec(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD '`+pw+`'`); err != nil {
			t.Fatal(err)
		}
		created = append(created, role)
		if !grpExists[member] {
			continue // records group on a predecessor-only schema (preflight above)
		}
		if _, err := owner.Exec(ctx, `GRANT `+member+` TO `+role); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(role string) (string, *pgxpool.Pool) {
		v := *u
		v.User = url.UserPassword(role, pw)
		q := v.Query()
		q.Set("search_path", schema)
		v.RawQuery = q.Encode()
		p, err := pgxpool.New(ctx, v.String())
		if err != nil {
			t.Fatal(err)
		}
		return v.String(), p
	}
	ov := *u
	oq := ov.Query()
	oq.Set("search_path", schema)
	ov.RawQuery = oq.Encode()
	c.OwnerURL = ov.String()
	c.WorkspaceURL, c.Workspace = mk(c.WorkspaceRole)
	c.EvidenceURL, c.Evidence = mk(c.EvidenceRole)
	c.RecordsURL, c.Records = mk(c.RecordsRole)
	return c
}

// missingGroupTolerated reports whether Runtime may skip adding a login to
// a serving group that does not exist in this cluster. Only the records
// group (created by migration 0024) qualifies; workspace and evidence
// groups (0005/0003) must exist before Runtime is usable. Kept pure so the
// decision is unit-testable: the groups are cluster-wide, so their absence
// cannot be staged against a shared test cluster (predecessor schemas on
// the same cluster still see groups created by other schemas).
func missingGroupTolerated(group string) bool {
	return group == "charter_records_app"
}
