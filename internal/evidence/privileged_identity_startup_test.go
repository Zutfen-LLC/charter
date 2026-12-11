package evidence_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

// I84 (#84 AC-07): CheckWorkspaceRuntime refuses, with a secret-free error
// naming the problem, each weakened identity catalog state: workspace
// INSERT on identities, UPDATE on a non-disabled_at users column, INSERT on
// tenants, a tenant_roles guard that does not cover tenant_admin (probe),
// a missing/disabled users re-enable guard, and either guard function
// without the pinned search_path or as SECURITY DEFINER.
func TestI84CheckWorkspaceRuntimeRefusesPrivilegedIdentityWrites(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	ws := c.WorkspaceRole
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("baseline workspace login rejected: %v", err)
	}
	refused := func(what, mutate, restore, want string) {
		t.Helper()
		// Each case restores even on failure so later cases see the baseline.
		defer func() {
			if _, err := owner.Exec(ctx, restore); err != nil {
				t.Errorf("%s: restore failed: %v", what, err)
			}
		}()
		if _, err := owner.Exec(ctx, mutate); err != nil {
			t.Fatalf("%s: mutate failed: %v", what, err)
		}
		err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err=%v, want refusal containing %q", what, err, want)
		}
		if err != nil && (strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "postgres://")) {
			t.Errorf("%s: refusal leaked a secret: %v", what, err)
		}
	}

	refused("INSERT on identities",
		`GRANT INSERT ON identities TO `+ws,
		`REVOKE INSERT ON identities FROM `+ws,
		"identities")
	refused("UPDATE(display_name) on users",
		`GRANT UPDATE(display_name) ON users TO `+ws,
		`REVOKE UPDATE(display_name) ON users FROM `+ws,
		"display_name")
	refused("INSERT on tenants",
		`GRANT INSERT ON tenants TO `+ws,
		`REVOKE INSERT ON tenants FROM `+ws,
		"tenants")
	refused("UPDATE(issuer) on tenants",
		`GRANT UPDATE(issuer) ON tenants TO `+ws,
		`REVOKE UPDATE(issuer) ON tenants FROM `+ws,
		"issuer")
	refused("UPDATE on tenant_roles",
		`GRANT UPDATE ON tenant_roles TO `+ws,
		`REVOKE UPDATE ON tenant_roles FROM `+ws,
		"tenant_roles")

	// Guard without tenant_admin coverage: the catalog trigger check still
	// passes (enabled, invoker, pinned search_path), so only the rolled-back
	// tenant_admin probe can refuse startup. The function body below is the
	// 0024 records-only guard with the pinned search_path added.
	oldGuard := `CREATE OR REPLACE FUNCTION tenant_roles_records_guard() RETURNS trigger
		LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $func$
	DECLARE is_super boolean; table_owner text;
	BEGIN
		SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
		SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
			FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
		IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW;
		END IF;
		IF pg_catalog.pg_has_role(current_user, 'charter_records_app', 'MEMBER') THEN
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW;
		END IF;
		IF TG_OP = 'DELETE' THEN
			IF OLD.role IN ('records_officer', 'export_reviewer') THEN
				RAISE EXCEPTION 'records role rows may only be written by the records credential' USING ERRCODE = '42501';
			END IF; RETURN OLD;
		END IF;
		IF NEW.role IN ('records_officer', 'export_reviewer') THEN
			RAISE EXCEPTION 'records role rows may only be written by the records credential' USING ERRCODE = '42501';
		END IF;
		IF TG_OP = 'UPDATE' AND OLD.role IN ('records_officer', 'export_reviewer') THEN
			RAISE EXCEPTION 'records role rows may only be written by the records credential' USING ERRCODE = '42501';
		END IF;
		RETURN NEW;
	END $func$`
	const newGuardRestore = `CREATE OR REPLACE FUNCTION tenant_roles_records_guard() RETURNS trigger
		LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $func$
	DECLARE is_super boolean; table_owner text;
	BEGIN
		SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
		SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
			FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
		IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW;
		END IF;
		IF pg_catalog.pg_has_role(current_user, 'charter_records_app', 'MEMBER') THEN
			IF TG_OP = 'DELETE' THEN RETURN OLD; END IF; RETURN NEW;
		END IF;
		IF TG_OP = 'DELETE' THEN
			IF OLD.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
				RAISE EXCEPTION 'privileged role rows may only be written by the records credential' USING ERRCODE = '42501';
			END IF; RETURN OLD;
		END IF;
		IF NEW.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
			RAISE EXCEPTION 'privileged role rows may only be written by the records credential' USING ERRCODE = '42501';
		END IF;
		IF TG_OP = 'UPDATE' AND OLD.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
			RAISE EXCEPTION 'privileged role rows may only be written by the records credential' USING ERRCODE = '42501';
		END IF;
		RETURN NEW;
	END $func$`
	refused("tenant_roles guard without tenant_admin coverage (probe)",
		oldGuard, newGuardRestore, "privileged roles")

	refused("users re-enable guard missing",
		`DROP TRIGGER users_reenable_guard ON users`,
		`CREATE TRIGGER users_reenable_guard BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION users_reenable_guard()`,
		"re-enable")
	refused("users re-enable guard disabled",
		`ALTER TABLE users DISABLE TRIGGER users_reenable_guard`,
		`ALTER TABLE users ENABLE TRIGGER users_reenable_guard`,
		"re-enable")
	refused("tenant_roles guard function without pinned search_path",
		`ALTER FUNCTION tenant_roles_records_guard() RESET search_path`,
		`ALTER FUNCTION tenant_roles_records_guard() SET search_path = pg_catalog, pg_temp`,
		"search_path")
	refused("users guard function without pinned search_path",
		`ALTER FUNCTION users_reenable_guard() SET search_path TO public`,
		`ALTER FUNCTION users_reenable_guard() SET search_path = pg_catalog, pg_temp`,
		"search_path")
	refused("tenant_roles guard function SECURITY DEFINER",
		`ALTER FUNCTION tenant_roles_records_guard() SECURITY DEFINER`,
		`ALTER FUNCTION tenant_roles_records_guard() SECURITY INVOKER`,
		"security-definer")
	refused("users guard function SECURITY DEFINER",
		`ALTER FUNCTION users_reenable_guard() SECURITY DEFINER`,
		`ALTER FUNCTION users_reenable_guard() SECURITY INVOKER`,
		"security-definer")

	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("workspace login rejected after all restores: %v", err)
	}
}
