package migrate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// OperatorGated lists migrations that cannot be applied to an existing
// database on their own: they change what an already running binary or an
// unprovisioned login may do, so the operator has to complete further steps
// in a fixed order. The value is the follow-up printed after the migration
// applies. Every entry must have a section of the same name in UPGRADING.md
// (enforced by TestOperatorGatedMigrationsAreDocumented).
var OperatorGated = map[string]string{
	"0024_records_credentials.sql": "provision a login in charter_records_app " +
		"(scripts/provision-runtime-roles.sql with rec_user/rec_password), set " +
		"CHARTER_RECORDS_DATABASE_URL, then deploy the new binary. Until the new " +
		"binary is running, records writes from the old binary fail with permission denied.",
	"0025_privileged_identity_guard.sql": "deploy the new binary. Until it runs, " +
		"tenant_admin grants and revokes from the old binary fail with permission denied. " +
		"Users, identities and tenants are now provisioned with the schema-owner credential.",
	"0026_inspection_grants.sql": "deploy the new binary immediately. Until it runs, " +
		"an older binary refuses to serve on the migrated database: its exact-ACL " +
		"startup audit rejects the 0026 grants to charter_records_app. Keep the " +
		"migrate-to-deploy gap short (maintenance window).",
}

// GatedPending returns the operator-gated migrations that Up would apply to
// an existing database, in order. A fresh database (no schema_migrations
// table, or an empty one) returns nil: nothing can be serving from it yet, so
// there is no window for the steps to be missed.
func GatedPending(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	var existing bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&existing); err != nil {
		return nil, err
	}
	if !existing {
		return nil, nil
	}
	var applied int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&applied); err != nil {
		return nil, err
	}
	if applied == 0 {
		return nil, nil
	}
	pending, err := Pending(ctx, pool)
	if err != nil {
		return nil, err
	}
	var gated []string
	for _, name := range pending {
		if _, ok := OperatorGated[name]; ok {
			gated = append(gated, name)
		}
	}
	return gated, nil
}

// CheckAcknowledged refuses unless every gated migration is named in ack, a
// comma-separated list (the CHARTER_MIGRATE_ACK value). Names may omit the
// .sql suffix.
func CheckAcknowledged(gated []string, ack string) error {
	have := map[string]bool{}
	for _, a := range strings.Split(ack, ",") {
		a = strings.TrimSuffix(strings.TrimSpace(a), ".sql")
		if a != "" {
			have[a] = true
		}
	}
	var missing []string
	for _, name := range gated {
		if !have[strings.TrimSuffix(name, ".sql")] {
			missing = append(missing, strings.TrimSuffix(name, ".sql"))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("refusing to migrate an existing database: migration(s) %s need operator steps "+
		"in a fixed order (see UPGRADING.md). Read those sections, then re-run with "+
		"CHARTER_MIGRATE_ACK=%s", strings.Join(missing, ", "), strings.Join(missing, ","))
}
