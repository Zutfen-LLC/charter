# Upgrading an existing Charter database

Charter has no supported distribution (see [release readiness](docs/release-readiness.md)). This runbook applies to any existing database you move to a newer revision: the local stack, a synthetic lab, or a pilot environment. A fresh database needs none of it; follow [local development](docs/local-development.md) instead.

## Every upgrade

1. Read the section below for each migration between the database's current version (`SELECT max(version) FROM schema_migrations`) and the target revision. Most migrations have no section and need nothing extra.
2. Take a backup or snapshot of the database.
3. Run `charter migrate` with the schema-owner credential (`CHARTER_MIGRATE_DATABASE_URL`).
4. Complete the post-migrate steps for each section in step 1, in the order listed.
5. Deploy the new binary and confirm `/readyz` returns 200. `charter serve` refuses to start against a partly migrated database or an unsafe credential profile, so a refusal here names what is missing.

## Enforced order

Migrations listed below change what an already running binary or an unprovisioned login may do. On an existing database, `charter migrate` refuses to apply them until you name each one in `CHARTER_MIGRATE_ACK` (comma-separated, `.sql` optional):

```sh
CHARTER_MIGRATE_ACK=0024_records_credentials charter migrate
```

The refusal names the migrations and points here. Setting the acknowledgement means you have read the section and will finish its steps before deploying. After it applies them, `charter migrate` logs a `NEXT STEPS` line for each one. A fresh database (no applied migrations) is never gated. [`scripts/dev.sh up`](scripts/dev.sh) passes the acknowledgement because it performs the steps itself.

## Migration-specific steps

### 0024_records_credentials

Added by RC4-a ([#83](https://github.com/Zutfen-LLC/charter/pull/83), part of [#33](https://github.com/Zutfen-LLC/charter/issues/33)). Moves records writes to a separate `charter_records_app` login and revokes them from the workspace login.

1. `CHARTER_MIGRATE_ACK=0024_records_credentials charter migrate`. This creates `charter_records_app`, which must exist before the login can join it, so provisioning cannot come first.
2. Provision the records login: run [`scripts/provision-runtime-roles.sql`](scripts/provision-runtime-roles.sql) with `rec_user` / `rec_password` (or put your own login in `charter_records_app` only). Set `CHARTER_RECORDS_DATABASE_URL` for the serving process.
3. Deploy the new binary.

Between steps 1 and 3 the old binary keeps serving, but its records writes fail with permission denied. Keep that window short or use a maintenance window. Rollback SQL and the lab-profile exemption are in [runtime protection](docs/runtime-protection.md#upgrade-from-a-pre-0024-database).

### 0025_privileged_identity_guard

Added by I84 ([#84](https://github.com/Zutfen-LLC/charter/issues/84), follow-up of RC4-a ([#33](https://github.com/Zutfen-LLC/charter/issues/33) / [#83](https://github.com/Zutfen-LLC/charter/pull/83))). Closes the indirect routes from the workspace credential to records authority: `tenant_admin` rows join the privileged-role guard, and the workspace login loses writes on `tenants`, `users` and `identities` (keeping only `UPDATE (disabled_at)` on users and lock-enabling `UPDATE (name)` on tenants). No new login is provisioned.

1. `CHARTER_MIGRATE_ACK=0025_privileged_identity_guard charter migrate`. A database still before 0024 applies both migrations in one run and needs both names: `CHARTER_MIGRATE_ACK=0024_records_credentials,0025_privileged_identity_guard charter migrate` (in that case complete the 0024 steps above as well).
2. Deploy the new binary. Until it runs, `tenant_admin` grants and revokes from the old binary fail with permission denied (the old binary runs them on the workspace login, which the widened guard trigger now refuses); `operator` grants/revokes and user disabling through the old binary keep working. Keep the window short or use a maintenance window.
3. Provisioning changes: tenants, users, identities and a tenant's first `tenant_admin` are now provisioned out of band with the schema-owner credential. Exact SQL is in [runtime protection](docs/runtime-protection.md#privileged-identity-guard-i84).

Rollback SQL (re-grants, drop trigger, restore the 0024 guard function) is in [runtime protection](docs/runtime-protection.md#rollback-to-a-pre-i84-binary); it is documentation only, not a migration.

### 0026_inspection_grants

Added by GL-a ([#33](https://github.com/Zutfen-LLC/charter/issues/33), part 1: evidence inspection grants). Adds `tenant_protected_profile`, `matter_inspection_policies`, `matter_appointments`, `inspection_requests`, `inspection_grants` and `inspection_decisions`, plus `users.authority_generation`. Grants on the new tables go only to `charter_records_app`; the workspace login receives nothing. The protected profile stays off until a schema owner inserts a profile row; see [evidence inspection grants](docs/pp10-inspection-grants.md) for provisioning and the rollback that turns the profile off.

This migration is operator-gated because an older binary refuses to serve on a migrated database by design: its exact-ACL startup audit expects no records-login privilege on relations outside its documented set, and 0026 grants `charter_records_app` privileges on the six new tables. The refusal is fail-closed and names the problem; there is no window where the old binary silently serves with different authority. (The old migrator does tolerate the applied 0026 row, but do not rely on it.)

1. `CHARTER_MIGRATE_ACK=0026_inspection_grants charter migrate`. A database still before 0024 applies 0024, 0025 and 0026 in one run and needs all three names: `CHARTER_MIGRATE_ACK=0024_records_credentials,0025_privileged_identity_guard,0026_inspection_grants charter migrate` (in that case complete the 0024 and 0025 steps above as well). A database already at 0025 acknowledges 0026 alone.
2. Deploy the new binary immediately, before returning the service to use. Keep the migrate-to-deploy gap short or use a maintenance window: until the new binary runs, an older binary will not start against the migrated database.

A fresh database (no applied migrations) is never gated.

## Adding a migration that needs operator steps

If a migration changes grants, roles, required configuration or anything an older running binary depends on:

1. Add it to `OperatorGated` in [`internal/migrate/operator.go`](internal/migrate/operator.go) with its one-line follow-up.
2. Add a `### <migration name without .sql>` section above, with numbered steps and the failure window. `TestOperatorGatedMigrationsAreDocumented` fails without it.
3. Make `scripts/dev.sh up` perform the steps and add the name to its `CHARTER_MIGRATE_ACK`.
4. Note the migration and its section in the PR description.
