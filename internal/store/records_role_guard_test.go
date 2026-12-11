package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
)

// RC4-a (#33 AC-04): records-role grants/revokes keep their existing rules
// (no self-grant; an active tenant_admin actor is re-verified under the
// tenant lock) while executing on the records credential; ordinary roles
// still run on the workspace credential. Real logins, real PostgreSQL.
func TestRC4ARecordsRoleGrantPathKeepsDuties(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	seed := &store.Store{DB: owner}
	ws := &store.Store{DB: c.Workspace, RecordsDB: c.Records}

	tenant, err := seed.CreateTenant(ctx, "https://rc4a-store.invalid", "rc4a-store", "RC4A store")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string) string {
		id, err := seed.CreateUser(ctx, tenant, name, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	admin1, admin2, target, plain := mk("admin1"), mk("admin2"), mk("target"), mk("plain")
	for _, a := range []string{admin1, admin2} {
		if err := seed.SeedRole(ctx, tenant, a, store.RoleTenantAdmin); err != nil {
			t.Fatal(err)
		}
	}
	admin := store.Principal{UserID: admin1, TenantID: tenant}
	adminP := store.Principal{UserID: admin2, TenantID: tenant}
	plainP := store.Principal{UserID: plain, TenantID: tenant}

	count := func(user, role string) int {
		var n int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, user, role).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Records roles grant and revoke through the records credential.
	if err := ws.GrantRole(ctx, admin, target, store.RoleRecordsOfficer); err != nil {
		t.Fatalf("grant records_officer via records path: %v", err)
	}
	if err := ws.GrantRole(ctx, adminP, target, store.RoleExportReviewer); err != nil {
		t.Fatalf("grant export_reviewer via records path: %v", err)
	}
	if count(target, store.RoleRecordsOfficer) != 1 || count(target, store.RoleExportReviewer) != 1 {
		t.Fatal("records roles not recorded")
	}
	// No self-grant, even through the records path.
	if err := ws.GrantRole(ctx, admin, admin1, store.RoleRecordsOfficer); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("self-grant records_officer: %v, want ErrForbidden", err)
	}
	if err := ws.GrantRole(ctx, admin, admin1, store.RoleExportReviewer); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("self-grant export_reviewer: %v, want ErrForbidden", err)
	}
	// A second active tenant_admin is required as actor: a non-admin
	// actor is refused inside the tenant lock on the records pool.
	if err := ws.GrantRole(ctx, plainP, target, store.RoleRecordsOfficer); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("non-admin grant records_officer: %v, want ErrForbidden", err)
	}
	// The workspace credential alone cannot write records roles: the
	// database guard refuses even when the application asks it to.
	wsOnly := &store.Store{DB: c.Workspace}
	err = wsOnly.GrantRole(ctx, admin, plain, store.RoleRecordsOfficer)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("workspace-only grant records_officer: %v, want 42501", err)
	}
	if count(plain, store.RoleRecordsOfficer) != 0 {
		t.Fatal("workspace-only grant recorded a records role")
	}
	// Ordinary roles still work through the workspace path.
	if err := ws.GrantRole(ctx, admin, target, store.RoleOperator); err != nil {
		t.Fatalf("grant operator via workspace path: %v", err)
	}
	if count(target, store.RoleOperator) != 1 {
		t.Fatal("operator role not recorded")
	}
	if err := ws.RevokeRole(ctx, admin, target, store.RoleOperator); err != nil {
		t.Fatalf("revoke operator via workspace path: %v", err)
	}
	// Revoke records roles through the records path.
	if err := ws.RevokeRole(ctx, admin, target, store.RoleRecordsOfficer); err != nil {
		t.Fatalf("revoke records_officer via records path: %v", err)
	}
	if err := ws.RevokeRole(ctx, admin, target, store.RoleExportReviewer); err != nil {
		t.Fatalf("revoke export_reviewer via records path: %v", err)
	}
	if count(target, store.RoleRecordsOfficer) != 0 || count(target, store.RoleExportReviewer) != 0 {
		t.Fatal("records roles remain after revoke")
	}
}
