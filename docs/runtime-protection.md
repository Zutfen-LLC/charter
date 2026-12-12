# PostgreSQL serving credential boundary

Provision distinct authenticated `LOGIN INHERIT` roles with `scripts/provision-runtime-roles.sql`. Each is a direct member of exactly one designated application role (`charter_workspace_app`, `charter_evidence_app`, `charter_budget_app` or `charter_records_app`), with inherited permissions and no admin option. Application groups are `NOLOGIN` leaf roles with no memberships. Any other membership is rejected, even if it currently grants no inherited privileges or cannot currently be assumed. Granting the intended leaf role with `SET` allowed is safe only because the login inherits all its relevant ACLs and the leaf's own privileged attributes and DDL authorities are checked. The workspace, evidence, budget and records logins must be pairwise distinct: startup refuses any pair that authenticates as the same PostgreSQL login.

Startup verifies each expected authenticated login against both `session_user` and `current_user`, on one PostgreSQL connection and authorization snapshot. A startup option or pool hook must not switch role or session authorization. Runtime roles may not own the evidence database, evidence schema, or evidence relations, or be members of their owners; they may not create schemas in the evidence database or objects in the evidence schema. The application profile is base-table-only: do not grant application `SECURITY DEFINER` execution, views, foreign tables, or rule-backed relations to serving roles. These paths can bypass a direct table-ACL check. The evidence writer has table-wide `SELECT` and `INSERT` on evidence and no grant options; separate workspace tables are inaccessible to it. The workspace credential gets no evidence table or column privileges. PostgreSQL administrator and migration credentials are kept out of the serving process.

## Records credential (RC4-a)

Every records transition — holds, retention, disposal, scoped exports, the recorder's hold guard, and creating or removing `records_officer` / `export_reviewer` rows in `tenant_roles` — runs on the records login (member of `charter_records_app`, migration 0024), in the same server process as the other serving pools (D-RC4-1). The workspace login cannot write records state: it keeps `SELECT` on the nine records tables (`retention_policies`, `matter_hold_epochs`, `holds`, `hold_custodians`, `retention_items`, `tenant_protection`, `hold_version_claims`, `disposal_plans`, `scoped_exports`; D-RC4-3) and holds no `INSERT`, `UPDATE`, `DELETE` or `TRUNCATE` on them. `charter_records_app` holds exactly the documented set derived from the records SQL audit: `SELECT` on the nine tables plus `tenants`, `users`, `tenant_roles`, `projects`, `audit_log`; column-level `INSERT`/`UPDATE` and table `DELETE` only where `internal/records` writes; `INSERT` on `audit_log` and `USAGE` on `audit_log_id_seq`; lock-enabling `UPDATE(name)` on `tenants` and `UPDATE(fenced_at)` on `tenant_protection` (no code path sets those columns). No `TRUNCATE`, `REFERENCES`, `TRIGGER`, `CREATE`, ownership or grant options, and no privileges on evidence tables. `CheckRecordsRuntime` enforces that set exactly at startup; `CheckWorkspaceRuntime` additionally refuses any records-table write and probes that the workspace login cannot write records roles.

Records-role rows in `tenant_roles` are guarded by the base-table trigger `tenant_roles_records_guard` (migration 0024): only a member of `charter_records_app` (or the schema owner / superuser administering the schema) may create, remove or retarget a `records_officer` or `export_reviewer` row (D-RC4-2). Ordinary roles (`operator`) and project membership are unaffected and still run on the workspace credential; `tenant_admin` joins the records roles on the records credential in migration 0025 (see Privileged identity guard below). The application rules are unchanged and run inside the same transaction on the records credential: no self-grant of a records role, an active `tenant_admin` actor re-verified under the tenant lock, and the last-active-admin invariant.

## Privileged identity guard (I84)

Migration 0025 widens the same trigger so `tenant_admin` is also a privileged role row (D-84-1): only the records login (or the schema owner / a superuser) may create, remove or retarget a `tenant_admin`, `records_officer` or `export_reviewer` row. The API grant/revoke of `tenant_admin` therefore runs on the records pool, in the same transaction shape as records roles (tenant lock, active-admin re-verification, last-active-admin invariant, no self-grant of records roles); `operator` stays on the workspace credential. No new login is provisioned, and the `charter_records_app` ACL is unchanged from 0024 (it already held `INSERT (tenant_id, user_id, role, granted_by)` and `DELETE` on `tenant_roles`).

The workspace login also loses every write on identity state except two column grants (D-84-2, D-84-3): `SELECT` on `tenants`, `users`, `identities`, `tenant_roles`; `UPDATE (disabled_at)` on `users` (the API disable path only); lock-enabling `UPDATE (name)` on `tenants` (no statement sets the column; it exists so `SELECT ... FOR NO KEY UPDATE` tenant locks work); and `SELECT, INSERT, DELETE` on `tenant_roles` for ordinary (`operator`) rows, which the guard trigger limits. Provisioning a tenant, a user, an identity binding, or a tenant's first `tenant_admin` is an out-of-band action with the schema-owner credential, for example:

```sql
-- New tenant + user + identity binding (schema owner):
INSERT INTO tenants(issuer, idp_tenant_id, name)
VALUES ('https://login.example.invalid/<tenant-id>/v2.0', '<idp-tenant-id>', 'Example tenant')
RETURNING id;  -- note the tenant id
INSERT INTO users(tenant_id, display_name) VALUES ('<tenant-id>', 'Example User')
RETURNING id;  -- note the user id
INSERT INTO identities(tenant_id, subject, user_id)
VALUES ('<tenant-id>', '<idp-subject>', '<user-id>');
-- That tenant's first tenant_admin (schema owner; the guard exempts the owner):
INSERT INTO tenant_roles(tenant_id, user_id, role, granted_by)
VALUES ('<tenant-id>', '<user-id>', 'tenant_admin', '<user-id>');
-- Re-enable a disabled user (schema owner; the workspace login is refused):
UPDATE users SET disabled_at = NULL WHERE id = '<user-id>';
```

A second base-table trigger, `users_reenable_guard` (BEFORE UPDATE on `users`), refuses clearing `users.disabled_at` (non-NULL → NULL) with 42501 when the current user is a member of `charter_workspace_app`; synthetic logins, the schema owner and superusers are unaffected, so the synthetic PP10 re-enable paths keep working. Both guard functions are plain `SECURITY INVOKER` functions with a pinned `search_path = pg_catalog, pg_temp` (D-84-5), and `CheckWorkspaceRuntime` refuses startup if the workspace login holds any revoked privilege (including `UPDATE` on any other `users`/`tenants` column), if either trigger is missing, disabled, mis-typed, `SECURITY DEFINER` or unpinned, or if its rolled-back probe can write a `records_officer` or `tenant_admin` row.

With the authenticated API enabled on the standard profile, a missing or unsafe records login (`CHARTER_RECORDS_DATABASE_URL` unset, aliased to another serving login, or failing its checks) refuses startup. There is no records-disabled mode (D-RC4-4); error messages name roles and privileges only, never passwords or connection strings. The synthetic retained lab profile and the no-auth health-only composition are the only fallbacks (see Upgrade), and both fail closed at the ACL layer on a migrated database.

## Upgrade from a pre-0024 database

The general procedure and the acknowledgement that enforces this order are in [UPGRADING.md](../UPGRADING.md#0024_records_credentials).

1. Run `CHARTER_MIGRATE_ACK=0024_records_credentials,0025_privileged_identity_guard,0026_inspection_grants charter migrate` (applies 0024: creates `charter_records_app`, grants the records ACL, revokes workspace records writes, installs the `tenant_roles` guard; 0025: widens that guard to `tenant_admin`, revokes workspace identity writes, installs the re-enable guard — see [UPGRADING.md](../UPGRADING.md#0025_privileged_identity_guard); and 0026: adds the evidence inspection grant tables and grants them to `charter_records_app` — see [UPGRADING.md](../UPGRADING.md#0026_inspection_grants)). On a database already at 0024, acknowledge 0025 (and 0026 when applying it) alone.
2. Provision the records login with `scripts/provision-runtime-roles.sql` (`rec_user` / `rec_password`, or your own login name) and set `CHARTER_RECORDS_DATABASE_URL`.
3. Deploy the new binary.

Between step 1 and step 3 the old binary starts normally (its startup checks predate this boundary) but its records writes fail closed with permission denied, so keep the window short or use a maintenance window. The synthetic retained lab profile is explicitly exempt from the records-login requirement: it is confined to a loopback synthetic IdP on a disposable database and serves through its own inspection logins; on a migrated database its fallback records writes are likewise denied by the ACLs below.

## Rollback to a pre-I84 binary

Older binaries run `tenant_admin` grants/revokes on the workspace login and provision users/identities/tenants through it, so they need the 0025 revokes reversed, the re-enable trigger dropped, and the 0024 guard function restored. Run this SQL as the schema owner (documentation only, not a migration), then deploy the older binary:

```sql
DROP TRIGGER IF EXISTS users_reenable_guard ON users;
DROP FUNCTION IF EXISTS users_reenable_guard();
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, users, identities TO charter_workspace_app;
GRANT UPDATE ON tenant_roles TO charter_workspace_app;
CREATE OR REPLACE FUNCTION tenant_roles_records_guard() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    is_super boolean;
    table_owner text;
BEGIN
    SELECT rolsuper INTO is_super FROM pg_catalog.pg_roles WHERE rolname = current_user;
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
```

Note the restored function above is the 0024 body plus the pinned `search_path` from 0025; dropping the pin (`ALTER FUNCTION tenant_roles_records_guard() RESET search_path;`) reproduces 0024 exactly. Re-upgrading is `charter migrate` again (0025 is already recorded; to re-apply its effects after a rollback, apply the migration file manually, restore from backup, or re-run the grants/revokes in `migrations/0025_privileged_identity_guard.sql`).

## Rollback to a pre-RC4-a binary

Older binaries run records transitions on the workspace login, so they need the 0024 revokes reversed. Run this SQL as the schema owner (documentation only, not a migration), then deploy the older binary:

```sql
DROP TRIGGER IF EXISTS tenant_roles_records_guard ON tenant_roles;
DROP FUNCTION IF EXISTS tenant_roles_records_guard();
GRANT SELECT, INSERT, UPDATE, DELETE ON retention_policies, matter_hold_epochs, holds,
  hold_custodians, retention_items, tenant_protection, hold_version_claims,
  disposal_plans TO charter_workspace_app;
GRANT SELECT, INSERT, UPDATE ON scoped_exports TO charter_workspace_app;
```

`charter_records_app` and its grants may remain; older binaries ignore them. Re-upgrading is `charter migrate` again (0024 is already recorded; to re-apply its effects after a rollback, apply the migration file manually or record it fresh — simplest is to restore from backup or re-run the grants/revokes in `migrations/0024_records_credentials.sql`).

This is a startup configuration check, not a defense against a trusted PostgreSQL administrator changing privileges or binaries during service. Restart and recheck before using changed credential, ACL, schema, or group configurations. PostgreSQL append-only permissions and trigger guards are not a retention/WORM boundary for an owner or administrator.

## Inspection-grant tables (GL-a, migration 0026)

Migration 0026 adds `tenant_protected_profile`, `matter_inspection_policies`,
`matter_appointments`, `inspection_requests`, `inspection_grants` and
`inspection_decisions`, plus `users.authority_generation` (default 0,
incremented by a plain invoker trigger on the disable transition). The
records login (`charter_records_app`) holds exactly: `SELECT` on the
profile/policy/appointment tables; `SELECT` plus column-level `INSERT` on
requests, grants and decisions (only the columns the service writes);
`UPDATE (revoked_at, revoked_by)` on grants and nothing else. It holds no
write on policies or appointments (schema-owner provisioning only) and no
`DELETE`/`TRUNCATE` anywhere in the set. The workspace login holds **no
privilege at all** on the six tables. No other role gains anything; there
are no new logins, views, foreign tables, rules or SECURITY DEFINER
functions. Append-only guard triggers on policies/appointments/requests/
grants/decisions (and the users generation trigger) are plain invoker
functions with `search_path = pg_catalog, pg_temp`.
`CheckRecordsRuntime` enforces the exact records ACL and refuses any
missing/disabled/SECURITY DEFINER/unpinned 0026 trigger;
`CheckWorkspaceRuntime` refuses any workspace privilege on the six tables.
Provisioning and profile rollback SQL are in
[pp10-inspection-grants.md](pp10-inspection-grants.md).
