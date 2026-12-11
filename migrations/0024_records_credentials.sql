-- RC4-a (#33): least-privilege records credential.
--
-- Before this migration the workspace serving login could write every
-- records table and could create/remove the records_officer and
-- export_reviewer role rows that authorize records transitions. This
-- migration adds a dedicated NOLOGIN group, charter_records_app, with
-- exactly the privileges internal/records uses (derived by auditing every
-- non-test SQL statement in that package; see the RC4-a PR audit table),
-- revokes records-table writes from charter_workspace_app (its SELECT is
-- kept, D-RC4-3), and guards tenant_roles records-role rows with a
-- base-table trigger so only the records credential can create or remove
-- them (D-RC4-2). Additive and idempotent; safe to re-run. Running it on a
-- database at 0023 and on a fresh database converge to the same catalog.
--
-- Rollback (docs/runtime-protection.md): re-grant the workspace writes and
-- drop the guard trigger; older binaries do not need charter_records_app.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_records_app') THEN
        BEGIN
            CREATE ROLE charter_records_app NOLOGIN;
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            RAISE NOTICE 'could not create role charter_records_app';
        END;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_records_app') THEN
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO charter_records_app', current_schema());
        REVOKE ALL ON retention_policies, matter_hold_epochs, holds, hold_custodians,
                       retention_items, tenant_protection, hold_version_claims,
                       disposal_plans, scoped_exports, tenant_roles, audit_log,
                       tenants, users, projects FROM PUBLIC;

        -- Reads: every records table, plus the identity/project/audit rows
        -- the lifecycle transactions lock and verify.
        GRANT SELECT ON retention_policies, matter_hold_epochs, holds, hold_custodians,
                        retention_items, tenant_protection, hold_version_claims,
                        disposal_plans, scoped_exports, tenant_roles, audit_log,
                        tenants, users, projects TO charter_records_app;

        -- Writes, column-level, exactly where internal/records writes.
        GRANT INSERT (tenant_id, retention_seconds, grace_seconds, set_by)
            ON retention_policies TO charter_records_app;
        GRANT UPDATE (retention_seconds, grace_seconds, set_by, set_at)
            ON retention_policies TO charter_records_app;

        GRANT INSERT (tenant_id, matter_id, epoch)
            ON matter_hold_epochs TO charter_records_app;
        GRANT UPDATE (epoch) ON matter_hold_epochs TO charter_records_app;

        GRANT INSERT (id, tenant_id, matter_id, reason, window_start, window_end,
                      state, epoch, placed_by, idempotency_key, report)
            ON holds TO charter_records_app;
        GRANT UPDATE (state, effective_at, report, release_epoch, released_by,
                      released_at, release_reason, window_start, window_end,
                      reason, epoch)
            ON holds TO charter_records_app;

        GRANT INSERT (hold_id, tenant_id, custodian_id)
            ON hold_custodians TO charter_records_app;
        GRANT DELETE ON hold_custodians TO charter_records_app;

        GRANT INSERT (tenant_id, turn_id, matter_id, project_id, custodian_id,
                      recorded_at, retention_expires_at, state)
            ON retention_items TO charter_records_app;
        GRANT UPDATE (state, observed_epoch, pending_since, tombstoned_at,
                      sweep_by, purged_at, purge_by)
            ON retention_items TO charter_records_app;

        GRANT INSERT (tenant_id) ON tenant_protection TO charter_records_app;
        -- Lock-enabling only: SELECT ... FOR UPDATE requires an UPDATE
        -- privilege; no standard-profile statement SETs this column
        -- (synthetic precedent: synthetic_runtime.go grants the same).
        GRANT UPDATE (fenced_at) ON tenant_protection TO charter_records_app;

        GRANT INSERT (tenant_id, hold_id, key, version, state)
            ON hold_version_claims TO charter_records_app;
        GRANT UPDATE (state, verified_at) ON hold_version_claims TO charter_records_app;
        GRANT DELETE ON hold_version_claims TO charter_records_app;

        GRANT INSERT (tenant_id, turn_id, key, version, disposition, plan_epoch)
            ON disposal_plans TO charter_records_app;
        GRANT UPDATE (disposition) ON disposal_plans TO charter_records_app;
        GRANT DELETE ON disposal_plans TO charter_records_app;

        GRANT INSERT (id, tenant_id, request_key, project_id, matter_id,
                      requester_id, request_bytes, request_digest, custodian_ids,
                      window_start, window_end, reason, snapshot_bytes,
                      snapshot_digest, requester_role, requester_grant_at, state)
            ON scoped_exports TO charter_records_app;
        GRANT UPDATE (approver_id, approver_role, approved_at, approver_grant_at,
                      state, attempt_token, lease_until, package_bytes,
                      manifest_digest, expires_at)
            ON scoped_exports TO charter_records_app;

        -- Records-role grant/revoke path (D-RC4-2) and audit appends.
        GRANT INSERT (tenant_id, user_id, role, granted_by)
            ON tenant_roles TO charter_records_app;
        GRANT DELETE ON tenant_roles TO charter_records_app;
        GRANT INSERT (tenant_id, actor_id, action, detail)
            ON audit_log TO charter_records_app;
        GRANT USAGE ON SEQUENCE audit_log_id_seq TO charter_records_app;

        -- Lock-enabling only: tenant row locks (FOR NO KEY UPDATE) in every
        -- lifecycle/admin transaction require an UPDATE privilege; no
        -- records statement SETs tenants.name (synthetic precedent alike).
        GRANT UPDATE (name) ON tenants TO charter_records_app;
    END IF;

    -- The workspace login keeps SELECT on the nine tables (D-RC4-3) and
    -- loses every write privilege on them.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'charter_workspace_app') THEN
        EXECUTE 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON retention_policies, matter_hold_epochs, holds, hold_custodians, retention_items, tenant_protection, hold_version_claims, disposal_plans, scoped_exports FROM charter_workspace_app';
    END IF;
END $$;

-- Records-role guard on tenant_roles (D-RC4-2): a base-table trigger, not a
-- SECURITY DEFINER function, view, foreign table or rule. Only a member of
-- charter_records_app (or the schema owner / a superuser administering the
-- schema) may create, remove or retarget records_officer / export_reviewer
-- rows. Ordinary roles are unaffected. The grant/revoke application rules
-- (no self-grant, active tenant_admin actor) stay in internal/store.
CREATE OR REPLACE FUNCTION tenant_roles_records_guard() RETURNS trigger
    LANGUAGE plpgsql AS $$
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
        IF OLD.role IN ('records_officer', 'export_reviewer') THEN
            RAISE EXCEPTION 'records role rows may only be written by the records credential'
                USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.role IN ('records_officer', 'export_reviewer') THEN
        RAISE EXCEPTION 'records role rows may only be written by the records credential'
            USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.role IN ('records_officer', 'export_reviewer') THEN
        RAISE EXCEPTION 'records role rows may only be written by the records credential'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS tenant_roles_records_guard ON tenant_roles;
CREATE TRIGGER tenant_roles_records_guard
    BEFORE INSERT OR UPDATE OR DELETE ON tenant_roles
    FOR EACH ROW EXECUTE FUNCTION tenant_roles_records_guard();
