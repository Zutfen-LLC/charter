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

## Adding a migration that needs operator steps

If a migration changes grants, roles, required configuration or anything an older running binary depends on:

1. Add it to `OperatorGated` in [`internal/migrate/operator.go`](internal/migrate/operator.go) with its one-line follow-up.
2. Add a `### <migration name without .sql>` section above, with numbered steps and the failure window. `TestOperatorGatedMigrationsAreDocumented` fails without it.
3. Make `scripts/dev.sh up` perform the steps and add the name to its `CHARTER_MIGRATE_ACK`.
4. Note the migration and its section in the PR description.
