# PostgreSQL serving credential boundary

Provision distinct authenticated `LOGIN INHERIT` roles with `scripts/provision-runtime-roles.sql`. Each is a direct member of exactly one designated application role (`charter_workspace_app`, `charter_evidence_app`, `charter_budget_app` or `charter_records_app`), with inherited permissions and no admin option. Application groups are `NOLOGIN` leaf roles with no memberships. Any other membership is rejected, even if it currently grants no inherited privileges or cannot currently be assumed. Granting the intended leaf role with `SET` allowed is safe only because the login inherits all its relevant ACLs and the leaf's own privileged attributes and DDL authorities are checked. The workspace, evidence, budget and records logins must be pairwise distinct: startup refuses any pair that authenticates as the same PostgreSQL login.

Startup verifies each expected authenticated login against both `session_user` and `current_user`, on one PostgreSQL connection and authorization snapshot. A startup option or pool hook must not switch role or session authorization. Runtime roles may not own the evidence database, evidence schema, or evidence relations, or be members of their owners; they may not create schemas in the evidence database or objects in the evidence schema. The application profile is base-table-only: do not grant application `SECURITY DEFINER` execution, views, foreign tables, or rule-backed relations to serving roles. These paths can bypass a direct table-ACL check. The evidence writer has table-wide `SELECT` and `INSERT` on evidence and no grant options; separate workspace tables are inaccessible to it. The workspace credential gets no evidence table or column privileges. PostgreSQL administrator and migration credentials are kept out of the serving process.

## Records credential (RC4-a)

Every records transition — holds, retention, disposal, scoped exports, the recorder's hold guard, and creating or removing `records_officer` / `export_reviewer` rows in `tenant_roles` — runs on the records login (member of `charter_records_app`, migration 0024), in the same server process as the other serving pools (D-RC4-1). The workspace login cannot write records state: it keeps `SELECT` on the nine records tables (`retention_policies`, `matter_hold_epochs`, `holds`, `hold_custodians`, `retention_items`, `tenant_protection`, `hold_version_claims`, `disposal_plans`, `scoped_exports`; D-RC4-3) and holds no `INSERT`, `UPDATE`, `DELETE` or `TRUNCATE` on them. `charter_records_app` holds exactly the documented set derived from the records SQL audit: `SELECT` on the nine tables plus `tenants`, `users`, `tenant_roles`, `projects`, `audit_log`; column-level `INSERT`/`UPDATE` and table `DELETE` only where `internal/records` writes; `INSERT` on `audit_log` and `USAGE` on `audit_log_id_seq`; lock-enabling `UPDATE(name)` on `tenants` and `UPDATE(fenced_at)` on `tenant_protection` (no code path sets those columns). No `TRUNCATE`, `REFERENCES`, `TRIGGER`, `CREATE`, ownership or grant options, and no privileges on evidence tables. `CheckRecordsRuntime` enforces that set exactly at startup; `CheckWorkspaceRuntime` additionally refuses any records-table write and probes that the workspace login cannot write records roles.

Records-role rows in `tenant_roles` are guarded by the base-table trigger `tenant_roles_records_guard` (migration 0024): only a member of `charter_records_app` (or the schema owner / superuser administering the schema) may create, remove or retarget a `records_officer` or `export_reviewer` row (D-RC4-2). Ordinary roles (`tenant_admin`, `operator`) and project membership are unaffected and still run on the workspace credential. The application rules are unchanged and run inside the same transaction on the records credential: no self-grant of a records role, an active `tenant_admin` actor re-verified under the tenant lock, and the last-active-admin invariant.

With the authenticated API enabled on the standard profile, a missing or unsafe records login (`CHARTER_RECORDS_DATABASE_URL` unset, aliased to another serving login, or failing its checks) refuses startup. There is no records-disabled mode (D-RC4-4); error messages name roles and privileges only, never passwords or connection strings. The synthetic retained lab profile and the no-auth health-only composition are the only fallbacks (see Upgrade), and both fail closed at the ACL layer on a migrated database.

## Upgrade from a pre-0024 database

The general procedure and the acknowledgement that enforces this order are in [UPGRADING.md](../UPGRADING.md#0024_records_credentials).

1. Run `CHARTER_MIGRATE_ACK=0024_records_credentials charter migrate` (applies 0024: creates `charter_records_app`, grants the records ACL, revokes workspace records writes, installs the `tenant_roles` guard).
2. Provision the records login with `scripts/provision-runtime-roles.sql` (`rec_user` / `rec_password`, or your own login name) and set `CHARTER_RECORDS_DATABASE_URL`.
3. Deploy the new binary.

Between step 1 and step 3 the old binary starts normally (its startup checks predate this boundary) but its records writes fail closed with permission denied, so keep the window short or use a maintenance window. The synthetic retained lab profile is explicitly exempt from the records-login requirement: it is confined to a loopback synthetic IdP on a disposable database and serves through its own inspection logins; on a migrated database its fallback records writes are likewise denied by the ACLs below.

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
