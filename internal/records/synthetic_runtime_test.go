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
