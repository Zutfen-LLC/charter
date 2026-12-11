package migrate_test

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/Zutfen-LLC/charter/migrations"
)

// Every operator-gated migration exists and has its own UPGRADING.md section,
// so the refusal message always points at real instructions.
func TestOperatorGatedMigrationsAreDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../UPGRADING.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, next := range migrate.OperatorGated {
		if _, err := fs.Stat(migrations.FS, name); err != nil {
			t.Errorf("gated migration %s is not embedded: %v", name, err)
		}
		heading := "### " + strings.TrimSuffix(name, ".sql")
		if !strings.Contains(string(doc), "\n"+heading+"\n") {
			t.Errorf("UPGRADING.md has no %q section", heading)
		}
		if strings.TrimSpace(next) == "" {
			t.Errorf("gated migration %s has no follow-up text", name)
		}
	}
}

func TestCheckAcknowledged(t *testing.T) {
	gated := []string{"0024_records_credentials.sql"}
	if err := migrate.CheckAcknowledged(nil, ""); err != nil {
		t.Fatalf("nothing gated must pass: %v", err)
	}
	for _, ack := range []string{"", "0023_fence_append_pending", "0024_records", " , "} {
		err := migrate.CheckAcknowledged(gated, ack)
		if err == nil || !strings.Contains(err.Error(), "CHARTER_MIGRATE_ACK=0024_records_credentials") {
			t.Fatalf("ack %q: want refusal naming the migration, got %v", ack, err)
		}
	}
	for _, ack := range []string{"0024_records_credentials", "0024_records_credentials.sql", "0099_x, 0024_records_credentials "} {
		if err := migrate.CheckAcknowledged(gated, ack); err != nil {
			t.Fatalf("ack %q: %v", ack, err)
		}
	}
}

// A fresh database is never gated; an existing database below a gated
// migration is, until that migration is applied.
func TestGatedPendingOnlyOnExistingDatabases(t *testing.T) {
	ctx := context.Background()
	pool := testdb.Unmigrated(t)
	got, err := migrate.GatedPending(ctx, pool)
	if err != nil || got != nil {
		t.Fatalf("fresh database: got %v, %v; want nil", got, err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations(version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	if got, err = migrate.GatedPending(ctx, pool); err != nil || got != nil {
		t.Fatalf("empty schema_migrations: got %v, %v; want nil", got, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ('0001_init.sql')`); err != nil {
		t.Fatal(err)
	}
	got, err = migrate.GatedPending(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range got {
		found = found || n == "0024_records_credentials.sql"
	}
	if !found {
		t.Fatalf("existing database below 0024: got %v, want 0024_records_credentials.sql", got)
	}

	migrated := testdb.New(t)
	if got, err = migrate.GatedPending(ctx, migrated); err != nil || got != nil {
		t.Fatalf("fully migrated: got %v, %v; want nil", got, err)
	}
}
