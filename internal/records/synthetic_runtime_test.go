package records_test

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

func TestCheckSyntheticRuntimeAcceptsSeparatedRealLogins(t *testing.T) {
	owner := testdb.New(t)
	recordsDB, identityDB := testdb.SyntheticRuntime(t, owner)
	if err := records.CheckSyntheticRuntime(context.Background(), recordsDB, identityDB); err != nil {
		t.Fatalf("separated fixture credentials rejected: %v", err)
	}
}

func TestCheckSyntheticRuntimeRejectsSamePool(t *testing.T) {
	owner := testdb.New(t)
	recordsDB, _ := testdb.SyntheticRuntime(t, owner)
	if err := records.CheckSyntheticRuntime(context.Background(), recordsDB, recordsDB); err == nil {
		t.Fatal("same credential supplied for records and identity")
	}
}

func TestCheckSyntheticRuntimeRejectsOwnerCredential(t *testing.T) {
	owner := testdb.New(t)
	_, identityDB := testdb.SyntheticRuntime(t, owner)
	if err := records.CheckSyntheticRuntime(context.Background(), testdb.Clone(t, owner), identityDB); err == nil {
		t.Fatal("schema owner credential accepted as records runtime")
	}
}

func TestCheckSyntheticRuntimeRejectsOrdinaryWorkspaceLogin(t *testing.T) {
	owner := testdb.New(t)
	_, identityDB := testdb.SyntheticRuntime(t, owner)
	ordinary := testdb.Runtime(t, owner)
	if err := records.CheckSyntheticRuntime(context.Background(), ordinary.Workspace, identityDB); err == nil {
		t.Fatal("ordinary workspace login accepted for synthetic records")
	}
}

func TestCheckSyntheticRuntimeRejectsMissingIdentityGrant(t *testing.T) {
	owner := testdb.New(t)
	recordsDB, identityDB := testdb.SyntheticRuntime(t, owner)
	if _, err := owner.Exec(context.Background(), "REVOKE SELECT ON identities FROM "+identityDB.Config().ConnConfig.User); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(context.Background(), recordsDB, identityDB); err == nil {
		t.Fatal("identity login without the store.Resolve table grant was accepted")
	}
}

func TestCheckSyntheticRuntimeRejectsMissingRefusalAuditMigration(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("isolated baseline: %v", err)
	}
	if _, err := owner.Exec(ctx, `ALTER TABLE synthetic_inspection_audit DROP COLUMN IF EXISTS reason_class;
		DELETE FROM schema_migrations WHERE version='0015_synthetic_refusal_audit.sql'`); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil {
		t.Fatal("startup accepted a schema without the refusal audit migration")
	}
}

func TestCheckSyntheticRuntimeRejectsExtraColumnGrant(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	if err := records.CheckSyntheticRuntime(ctx, r, i); err != nil {
		t.Fatalf("isolated baseline: %v", err)
	}
	if _, err := owner.Exec(ctx, `GRANT UPDATE(disabled_at) ON users TO charter_synthetic_inspection`); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil {
		t.Fatal("startup accepted identity mutation authority on the records credential")
	}
}

func TestCheckSyntheticRuntimeRejectsLegacySchemaPermissions(t *testing.T) {
	owner := testdb.New(t)
	r, i := testdb.SyntheticRuntime(t, owner)
	ctx := context.Background()
	ordinary := testdb.Runtime(t, owner)
	if _, err := ordinary.Workspace.Exec(ctx, `UPDATE holds SET state='released' WHERE false`); err == nil {
		t.Fatal("ordinary login still has hold-write permission in the isolated schema")
	}
	if _, err := owner.Exec(ctx, `GRANT UPDATE(state) ON holds TO charter_workspace_app`); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckSyntheticRuntime(ctx, r, i); err == nil {
		t.Fatal("startup accepted legacy hold mutation authority alongside synthetic authority")
	}
}
