package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SyntheticRuntime provisions separated real PostgreSQL logins in owner's
// uniquely named test schema. Credentials are never included in diagnostics.
func SyntheticRuntime(t *testing.T, owner *pgxpool.Pool) (recordsDB, identityDB *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(b[:])
	recordsLogin, identityLogin := "charter_syn_rec_"+suffix, "charter_syn_id_"+suffix
	password := "fixture-" + suffix
	id := func(s string) string { return pgx.Identifier{s}.Sanitize() }
	schema := owner.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		t.Fatal("fixture owner has no isolated search_path")
	}
	exec := func(q string) {
		t.Helper()
		if _, err := owner.Exec(ctx, q); err != nil {
			t.Fatalf("synthetic fixture setup failed: %v", err)
		}
	}
	exec("UPDATE instance SET deployment_mode='pp10-synthetic-inspection'")
	// This isolated schema does not serve the ordinary workspace or evidence
	// applications. Strip their inherited privileges on this schema's data.
	exec("REVOKE ALL ON ALL TABLES IN SCHEMA " + id(schema) + " FROM charter_workspace_app, charter_evidence_app")
	exec("REVOKE ALL ON ALL SEQUENCES IN SCHEMA " + id(schema) + " FROM charter_workspace_app, charter_evidence_app")
	// Namespace access is per login, not inherited from the shared group.
	// Independently running synthetic fixture schemas in the same cluster
	// must never authorize cross-fixture access.
	exec("CREATE ROLE " + id(recordsLogin) + " LOGIN PASSWORD '" + password + "'")
	exec("GRANT USAGE ON SCHEMA " + id(schema) + " TO " + id(recordsLogin))
	exec("GRANT SELECT ON instance, schema_migrations, tenants, users, tenant_roles, projects, holds, hold_custodians, matter_hold_epochs, retention_items, retention_policies, tenant_protection, hold_version_claims, disposal_plans TO charter_synthetic_inspection")
	exec("GRANT INSERT ON holds, hold_custodians, matter_hold_epochs, retention_items, tenant_protection, hold_version_claims, audit_log TO charter_synthetic_inspection")
	exec("GRANT UPDATE(name) ON tenants TO charter_synthetic_inspection")
	exec("GRANT UPDATE(state,effective_at,report) ON holds TO charter_synthetic_inspection")
	exec("GRANT UPDATE(epoch) ON matter_hold_epochs TO charter_synthetic_inspection")
	exec("GRANT UPDATE(state,observed_epoch,pending_since,tombstoned_at) ON retention_items TO charter_synthetic_inspection")
	exec("GRANT UPDATE(fenced_at) ON tenant_protection TO charter_synthetic_inspection")
	exec("GRANT UPDATE(state,verified_at) ON hold_version_claims TO charter_synthetic_inspection")
	exec("GRANT USAGE ON SEQUENCE audit_log_id_seq TO charter_synthetic_inspection")
	exec("CREATE ROLE " + id(identityLogin) + " LOGIN PASSWORD '" + password + "'")
	exec("GRANT charter_synthetic_inspection TO " + id(recordsLogin))
	exec("GRANT USAGE ON SCHEMA " + id(schema) + " TO " + id(identityLogin))
	exec("GRANT SELECT ON tenants, users, identities, tenant_roles TO " + id(identityLogin))
	t.Cleanup(func() {
		if recordsDB != nil {
			recordsDB.Close()
		}
		if identityDB != nil {
			identityDB.Close()
		}
		for _, role := range []string{recordsLogin, identityLogin} {
			_, _ = owner.Exec(context.Background(), "DROP OWNED BY "+id(role))
			if _, err := owner.Exec(context.Background(), "DROP ROLE "+id(role)); err != nil {
				t.Errorf("synthetic fixture role cleanup failed: %v", err)
			}
		}
	})
	connect := func(role string) *pgxpool.Pool {
		u, err := url.Parse(os.Getenv("CHARTER_TEST_DATABASE_URL"))
		if err != nil || u == nil {
			t.Fatalf("test database URL unavailable: %v", err)
		}
		u.User = url.UserPassword(role, password)
		cfg, err := pgxpool.ParseConfig(u.String())
		if err != nil {
			t.Fatalf("synthetic fixture login configuration failed: %v", err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		// Harness housekeeping for this fixture's role login: the
		// application name carries the drain census's test-only exclusion
		// prefix (unique per role) so a concurrently-running package's
		// drain never counts this fixture's own sessions as outstanding
		// production transaction state.
		cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_role_" + role
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("synthetic fixture login connection failed: %v", err)
		}
		return pool
	}
	recordsDB, identityDB = connect(recordsLogin), connect(identityLogin)
	return recordsDB, identityDB
}
