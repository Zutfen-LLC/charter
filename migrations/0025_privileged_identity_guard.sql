-- I84 (#84): close indirect routes to records authority via the workspace
-- credential.
--
-- Before this migration the workspace serving login could write tenants,
-- users, identities and tenant_roles rows (migration 0005). That reached
-- records authority without touching records-role rows: insert a
-- tenant_admin row for yourself (the records login trusts it via the normal
-- API), bind an IdP subject to a privileged user (identities), clear
-- users.disabled_at on a disabled privileged user, or rewrite tenants
-- issuer/idp_tenant_id (decisions D-84-1..5, 2026-12-11).
--
-- This migration (additive, idempotent, safe to re-run):
--   * revokes INSERT/UPDATE/DELETE/TRUNCATE (and REFERENCES/TRIGGER) on
--     identities from charter_workspace_app, leaving SELECT;
--   * revokes INSERT/UPDATE/DELETE/TRUNCATE (and REFERENCES/TRIGGER) on
--     users, then grants only UPDATE (disabled_at) — the API disable path;
--   * revokes INSERT/UPDATE/DELETE/TRUNCATE (and REFERENCES/TRIGGER) on
--     tenants, then grants only UPDATE (name) — lock-enabling for
--     SELECT ... FOR NO KEY UPDATE, no statement sets the column;
--   * revokes UPDATE/TRUNCATE (and REFERENCES/TRIGGER) on tenant_roles,
--     keeping SELECT, INSERT, DELETE for ordinary (operator) rows, which
--     the guard trigger below limits to non-privileged roles;
--   * widens tenant_roles_records_guard() so tenant_admin joins
--     records_officer / export_reviewer as a privileged role row: only the
--     records login (or schema owner / superuser) may create, remove or
--     retarget such rows (D-84-1). The API grant/revoke of tenant_admin
--     runs on the records pool; operator stays on the workspace login.
--     No new login is provisioned.
--   * adds users_reenable_guard(): clearing users.disabled_at
--     (non-NULL -> NULL) is refused (42501) when the current user is a
--     member of charter_workspace_app (D-84-3). Synthetic logins, the
--     schema owner and superusers are unaffected.
--   * pins search_path = pg_catalog, pg_temp on both guard functions
--     (D-84-5). Both are plain SECURITY INVOKER functions referencing only
--     NEW/OLD/TG_* and pg_catalog objects.
--
-- Provisioning tenants, users, identities and a tenant's first tenant_admin
-- is now an out-of-band action with the schema-owner credential (D-84-2);
-- exact SQL is in docs/runtime-protection.md. The charter_records_app ACL
-- is unchanged: the 0024 audit already grants it everything the widened
-- records path needs (INSERT (tenant_id, user_id, role, granted_by) and
-- DELETE on tenant_roles, UPDATE (name) on tenants, audit INSERT).
--
-- Rollback (docs/runtime-protection.md): re-grant the workspace writes,
-- drop the re-enable trigger, restore the 0024 guard function body.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_workspace_app') THEN
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON identities FROM charter_workspace_app';
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON users FROM charter_workspace_app';
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON tenants FROM charter_workspace_app';
        EXECUTE 'REVOKE UPDATE, TRUNCATE, REFERENCES, TRIGGER ON tenant_roles FROM charter_workspace_app';
        -- The only workspace writes that remain on these tables: disabling
        -- a user, and the lock-enabling UPDATE(name) on tenants.
        GRANT UPDATE (disabled_at) ON users TO charter_workspace_app;
        GRANT UPDATE (name) ON tenants TO charter_workspace_app;
    END IF;
END $$;

-- Privileged-role guard on tenant_roles (D-84-1): a base-table trigger, not
-- a SECURITY DEFINER function, view, foreign table or rule. Only a member of
-- charter_records_app (or the schema owner / a superuser administering the
-- schema) may create, remove or retarget tenant_admin, records_officer or
-- export_reviewer rows. Ordinary roles (operator) are unaffected. The
-- grant/revoke application rules (no self-grant of records roles, active
-- tenant_admin actor, last-active-admin invariant) stay in internal/store.
-- Exemption logic is exactly as migration 0024 wrote it.
CREATE OR REPLACE FUNCTION tenant_roles_records_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    -- TG_RELID is the real table even if the caller shadows the name with a
    -- pg_temp table; an unqualified 'tenant_roles'::regclass would resolve
    -- through the caller's search_path and exempt the temp table's owner.
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF pg_catalog.pg_has_role(current_user, 'charter_records_app', 'MEMBER') THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        IF OLD.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
            RAISE EXCEPTION 'privileged role rows may only be written by the records credential'
                USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
        RAISE EXCEPTION 'privileged role rows may only be written by the records credential'
            USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.role IN ('tenant_admin', 'records_officer', 'export_reviewer') THEN
        RAISE EXCEPTION 'privileged role rows may only be written by the records credential'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

ALTER FUNCTION tenant_roles_records_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS tenant_roles_records_guard ON tenant_roles;
CREATE TRIGGER tenant_roles_records_guard
    BEFORE INSERT OR UPDATE OR DELETE ON tenant_roles
    FOR EACH ROW EXECUTE FUNCTION tenant_roles_records_guard();

-- Re-enable guard on users (D-84-3): the workspace login keeps
-- UPDATE (disabled_at) for the disable path, but may never clear it.
-- Everything else passes; synthetic logins, the schema owner and
-- superusers are unaffected (they are not members of
-- charter_workspace_app, and the ACL already denies the workspace login
-- every other users write; this trigger also covers a workspace login
-- that somehow held a broader UPDATE grant).
CREATE OR REPLACE FUNCTION users_reenable_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
    SELECT pg_catalog.pg_get_userbyid(c.relowner) INTO table_owner
        FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID;
    IF COALESCE(is_super, false) OR current_user::text = table_owner THEN
        RETURN NEW;
    END IF;
    IF OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL
       AND pg_catalog.pg_has_role(current_user, 'charter_workspace_app', 'MEMBER') THEN
        RAISE EXCEPTION 're-enabling a disabled user may only be done with the schema-owner credential'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

ALTER FUNCTION users_reenable_guard() SET search_path = pg_catalog, pg_temp;

DROP TRIGGER IF EXISTS users_reenable_guard ON users;
CREATE TRIGGER users_reenable_guard
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION users_reenable_guard();
