package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
)

// I84 (#84): the workspace login must not be able to reach privileged
// authority (tenant_admin / records_officer / export_reviewer) indirectly:
// R1 tenant_admin rows, R2 identities/users writes, R3 re-enabling a disabled
// user, R4 tenants rewrites. Real logins, real PostgreSQL (testdb.Runtime).
func TestI84WorkspaceCannotReachPrivilegedAuthority(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	seed := &store.Store{DB: owner}
	ws := &store.Store{DB: c.Workspace, RecordsDB: c.Records}
	wsOnly := &store.Store{DB: c.Workspace}

	tenant, err := seed.CreateTenant(ctx, "https://i84-store.invalid", "i84-store", "I84 store")
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string) string {
		t.Helper()
		id, err := seed.CreateUser(ctx, tenant, name, name)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	admin1, admin2, target, plain := mk("i84-admin1"), mk("i84-admin2"), mk("i84-target"), mk("i84-plain")
	victim := mk("i84-victim")
	for _, a := range []string{admin1, admin2} {
		if err := seed.SeedRole(ctx, tenant, a, store.RoleTenantAdmin); err != nil {
			t.Fatal(err)
		}
	}
	admin := store.Principal{UserID: admin1, TenantID: tenant}
	adminP := store.Principal{UserID: admin2, TenantID: tenant}

	denied := func(err error) bool {
		var pgErr *pgconn.PgError
		return errors.As(err, &pgErr) && pgErr.Code == "42501"
	}
	roleCount := func(user, role string) int {
		t.Helper()
		var n int
		if err := owner.QueryRow(ctx, `SELECT count(*) FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, user, role).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	execWS := func(sql string, args ...any) error {
		_, err := c.Workspace.Exec(ctx, sql, args...)
		return err
	}

	// --- R1 (AC-03): direct workspace writes of tenant_admin rows refused.
	t.Run("R1-direct-tenant_admin-writes", func(t *testing.T) {
		u1 := mk("i84-r1-ins")
		if err := execWS(`INSERT INTO tenant_roles(tenant_id,user_id,role,granted_by) VALUES ($1,$2,'tenant_admin',$3)`, tenant, u1, admin1); !denied(err) {
			t.Errorf("workspace INSERT tenant_admin row: err=%v, want 42501", err)
		}
		if roleCount(u1, store.RoleTenantAdmin) != 0 {
			t.Error("workspace INSERT recorded a tenant_admin row")
		}
		u2 := mk("i84-r1-upd")
		if err := seed.SeedRole(ctx, tenant, u2, store.RoleOperator); err != nil {
			t.Fatal(err)
		}
		if err := execWS(`UPDATE tenant_roles SET role='tenant_admin' WHERE user_id=$1 AND tenant_id=$2`, u2, tenant); !denied(err) {
			t.Errorf("workspace UPDATE to tenant_admin row: err=%v, want 42501", err)
		}
		if roleCount(u2, store.RoleTenantAdmin) != 0 || roleCount(u2, store.RoleOperator) != 1 {
			t.Error("workspace UPDATE retargeted a role row to tenant_admin")
		}
		u3 := mk("i84-r1-del")
		if err := seed.SeedRole(ctx, tenant, u3, store.RoleTenantAdmin); err != nil {
			t.Fatal(err)
		}
		if err := execWS(`DELETE FROM tenant_roles WHERE user_id=$1 AND tenant_id=$2 AND role='tenant_admin'`, u3, tenant); !denied(err) {
			t.Errorf("workspace DELETE tenant_admin row: err=%v, want 42501", err)
		}
		if roleCount(u3, store.RoleTenantAdmin) != 1 {
			t.Error("workspace DELETE removed a tenant_admin row")
		}
		// Workspace-only store (no records pool) cannot grant tenant_admin:
		// the guard trigger refuses even when the application asks.
		u4 := mk("i84-r1-api")
		err := wsOnly.GrantRole(ctx, admin, u4, store.RoleTenantAdmin)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("workspace-only grant tenant_admin: err=%v, want 42501", err)
		}
	})

	// --- AC-03 positive API path on the records pool + preserved rules.
	t.Run("API-tenant_admin-on-records-pool", func(t *testing.T) {
		if err := ws.GrantRole(ctx, admin, target, store.RoleTenantAdmin); err != nil {
			t.Fatalf("grant tenant_admin via records path: %v", err)
		}
		if roleCount(target, store.RoleTenantAdmin) != 1 {
			t.Fatal("tenant_admin grant via records path not recorded")
		}
		if err := ws.RevokeRole(ctx, admin, target, store.RoleTenantAdmin); err != nil {
			t.Fatalf("revoke tenant_admin via records path: %v", err)
		}
		if roleCount(target, store.RoleTenantAdmin) != 0 {
			t.Fatal("tenant_admin revoke via records path not recorded")
		}
		// Operator grants still run on the workspace pool.
		if err := ws.GrantRole(ctx, admin, target, store.RoleOperator); err != nil {
			t.Fatalf("grant operator via workspace path: %v", err)
		}
		if err := ws.RevokeRole(ctx, admin, target, store.RoleOperator); err != nil {
			t.Fatalf("revoke operator via workspace path: %v", err)
		}
		// Self-grant of records roles still refused.
		if err := ws.GrantRole(ctx, admin, admin1, store.RoleRecordsOfficer); !errors.Is(err, store.ErrForbidden) {
			t.Errorf("self-grant records_officer: %v, want ErrForbidden", err)
		}
		if err := ws.GrantRole(ctx, admin, admin1, store.RoleExportReviewer); !errors.Is(err, store.ErrForbidden) {
			t.Errorf("self-grant export_reviewer: %v, want ErrForbidden", err)
		}
		// Last-active-admin rule on revoke and disable (sole admin tenant).
		tenant2, err := seed.CreateTenant(ctx, "https://i84-sole.invalid", "i84-sole", "I84 sole")
		if err != nil {
			t.Fatal(err)
		}
		sole, err := seed.CreateUser(ctx, tenant2, "i84-sole-admin", "sole admin")
		if err != nil {
			t.Fatal(err)
		}
		if err := seed.SeedRole(ctx, tenant2, sole, store.RoleTenantAdmin); err != nil {
			t.Fatal(err)
		}
		soleP := store.Principal{UserID: sole, TenantID: tenant2}
		if err := ws.RevokeRole(ctx, soleP, sole, store.RoleTenantAdmin); !errors.Is(err, store.ErrForbidden) {
			t.Errorf("revoke last active admin: %v, want ErrForbidden", err)
		}
		if err := ws.DisableUser(ctx, soleP, sole); !errors.Is(err, store.ErrForbidden) {
			t.Errorf("disable last active admin: %v, want ErrForbidden", err)
		}
		_ = adminP
	})

	// --- R2 (AC-04): workspace cannot write identities or users rows.
	t.Run("R2-identities-and-users-writes", func(t *testing.T) {
		if err := execWS(`INSERT INTO identities(tenant_id,subject,user_id) VALUES ($1,'i84-planted',$2)`, tenant, victim); !denied(err) {
			t.Errorf("workspace INSERT identities: err=%v, want 42501", err)
		}
		if err := execWS(`UPDATE identities SET subject='i84-retargeted' WHERE user_id=$1 AND tenant_id=$2`, victim, tenant); !denied(err) {
			t.Errorf("workspace UPDATE identities: err=%v, want 42501", err)
		}
		if err := execWS(`DELETE FROM identities WHERE user_id=$1 AND tenant_id=$2`, victim, tenant); !denied(err) {
			t.Errorf("workspace DELETE identities: err=%v, want 42501", err)
		}
		var subj string
		if err := owner.QueryRow(ctx, `SELECT subject FROM identities WHERE user_id=$1 AND tenant_id=$2`, victim, tenant).Scan(&subj); err != nil {
			t.Fatalf("seeded identity missing after workspace write attempts: %v", err)
		}
		if subj != "i84-victim" {
			t.Errorf("identity subject changed to %q", subj)
		}
		if err := execWS(`INSERT INTO users(tenant_id,display_name) VALUES ($1,'i84-planted-user')`, tenant); !denied(err) {
			t.Errorf("workspace INSERT users: err=%v, want 42501", err)
		}
		if err := execWS(`DELETE FROM users WHERE id=$1 AND tenant_id=$2`, victim, tenant); !denied(err) {
			t.Errorf("workspace DELETE users: err=%v, want 42501", err)
		}
	})

	// --- R3 (AC-05): workspace cannot re-enable; disable still works.
	t.Run("R3-reenable-guard", func(t *testing.T) {
		disabled := mk("i84-r3-disabled")
		if _, err := owner.Exec(ctx, `UPDATE users SET disabled_at=now() WHERE id=$1`, disabled); err != nil {
			t.Fatal(err)
		}
		if err := execWS(`UPDATE users SET disabled_at=NULL WHERE id=$1 AND tenant_id=$2`, disabled, tenant); !denied(err) {
			t.Errorf("workspace clear disabled_at: err=%v, want 42501", err)
		}
		var stillDisabled bool
		if err := owner.QueryRow(ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE id=$1`, disabled).Scan(&stillDisabled); err != nil || !stillDisabled {
			t.Errorf("disabled_at cleared by workspace write: scan err=%v stillDisabled=%v", err, stillDisabled)
		}
		// Setting disabled_at (disable) still succeeds on the workspace login.
		if err := execWS(`UPDATE users SET disabled_at=now() WHERE id=$1 AND tenant_id=$2 AND disabled_at IS NULL`, plain, tenant); err != nil {
			t.Errorf("workspace set disabled_at (disable): %v", err)
		}
		if _, err := owner.Exec(ctx, `UPDATE users SET disabled_at=NULL WHERE id=$1`, plain); err != nil {
			t.Fatalf("owner re-enable (exempt): %v", err)
		}
		// API disable path works and audits (last-admin rule covered above).
		if err := ws.DisableUser(ctx, admin, plain); err != nil {
			t.Fatalf("API DisableUser: %v", err)
		}
		var disabledAt *string
		if err := owner.QueryRow(ctx, `SELECT disabled_at::text FROM users WHERE id=$1`, plain).Scan(&disabledAt); err != nil || disabledAt == nil {
			t.Errorf("API DisableUser did not disable: err=%v disabled_at=%v", err, disabledAt)
		}
		if _, err := owner.Exec(ctx, `UPDATE users SET disabled_at=NULL WHERE id=$1`, plain); err != nil {
			t.Fatal(err)
		}
	})

	// --- R4 (AC-06): workspace cannot rewrite tenants; row lock still works.
	t.Run("R4-tenants-writes", func(t *testing.T) {
		if err := execWS(`INSERT INTO tenants(issuer,idp_tenant_id,name) VALUES ('https://i84-evil.invalid','i84-evil','evil')`); !denied(err) {
			t.Errorf("workspace INSERT tenants: err=%v, want 42501", err)
		}
		if err := execWS(`DELETE FROM tenants WHERE id=$1`, tenant); !denied(err) {
			t.Errorf("workspace DELETE tenants: err=%v, want 42501", err)
		}
		if err := execWS(`UPDATE tenants SET issuer='https://i84-evil.invalid' WHERE id=$1`, tenant); !denied(err) {
			t.Errorf("workspace UPDATE tenants.issuer: err=%v, want 42501", err)
		}
		if err := execWS(`UPDATE tenants SET idp_tenant_id='evil' WHERE id=$1`, tenant); !denied(err) {
			t.Errorf("workspace UPDATE tenants.idp_tenant_id: err=%v, want 42501", err)
		}
		if err := execWS(`UPDATE tenants SET name=name WHERE id=$1`, tenant); err != nil {
			t.Errorf("workspace UPDATE tenants.name (lock-enabling): %v", err)
		}
		conn, err := c.Workspace.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var locked bool
		if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil || !locked {
			t.Errorf("tenant row lock FOR NO KEY UPDATE on workspace login: err=%v locked=%v", err, locked)
		}
	})

	// --- AC-08: temp-schema shadows do not change guard decisions, and a
	// rolled-back shadow attempt leaves the catalog pinned (checked in the
	// migration test). Exercised on one acquired connection.
	t.Run("AC08-search-path-shadow", func(t *testing.T) {
		conn, err := c.Workspace.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		u := mk("i84-shadow")
		stmts := []string{
			`CREATE TEMP TABLE pg_roles(rolname text, rolsuper boolean)`,
			`CREATE TEMP TABLE pg_class(oid oid, relowner oid, relname name)`,
			`CREATE FUNCTION pg_temp.pg_has_role(text,text,text) RETURNS boolean LANGUAGE sql AS $$ SELECT true $$`,
		}
		for _, s := range stmts {
			if _, err := conn.Exec(ctx, s); err != nil {
				t.Fatalf("shadow setup %q: %v", s, err)
			}
		}
		_, err = conn.Exec(ctx, `INSERT INTO tenant_roles(tenant_id,user_id,role,granted_by) VALUES ($1,$2,'tenant_admin',$3)`, tenant, u, admin1)
		if !denied(err) {
			t.Errorf("tenant_admin insert under shadow: err=%v, want 42501", err)
		}
		// Re-enable guard under shadow: clear disabled_at still refused.
		d := mk("i84-shadow-disabled")
		if _, err := owner.Exec(ctx, `UPDATE users SET disabled_at=now() WHERE id=$1`, d); err != nil {
			t.Fatal(err)
		}
		_, err = conn.Exec(ctx, `UPDATE users SET disabled_at=NULL WHERE id=$1`, d)
		if !denied(err) {
			t.Errorf("clear disabled_at under shadow: err=%v, want 42501", err)
		}
	})
}
