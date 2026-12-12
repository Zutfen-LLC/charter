package evidence

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The authorization snapshot is checked on one authenticated physical session.
// Serving credentials may inherit only their designated leaf application role.
const (
	evidenceGroup  = "charter_evidence_app"
	workspaceGroup = "charter_workspace_app"
	budgetGroup    = "charter_budget_app"
)

var evidenceTables = []string{"evidence_turns", "evidence_events", "evidence_objects"}

type roleInfo struct {
	user                                                string
	super, createRole, createDB, bypassRLS, replication bool
}

func inspectRole(ctx context.Context, db pgx.Tx, user string) (roleInfo, error) {
	var r roleInfo
	err := db.QueryRow(ctx, `SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication
		FROM pg_catalog.pg_roles WHERE rolname = $1`, user).Scan(&r.user, &r.super, &r.createRole, &r.createDB, &r.bypassRLS, &r.replication)
	return r, err
}

func (r roleInfo) problems() []string {
	var p []string
	for name, on := range map[string]bool{"SUPERUSER": r.super, "CREATEROLE": r.createRole, "CREATEDB": r.createDB,
		"BYPASSRLS": r.bypassRLS, "REPLICATION": r.replication} {
		if on {
			p = append(p, "role has "+name)
		}
	}
	return p
}

// ownerProblems: the credential must not own, or be able to become the owner
// of, the evidence tables (SET ROLE works for any role it is a member of).
func ownerProblems(ctx context.Context, db pgx.Tx, tables []string) ([]string, error) {
	var p []string
	for _, t := range tables {
		var owner string
		var isOwner, isMember bool
		err := db.QueryRow(ctx, `SELECT pg_catalog.pg_get_userbyid(c.relowner), pg_catalog.pg_get_userbyid(c.relowner) = current_user,
			pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER')
			FROM pg_catalog.pg_class c WHERE c.oid = pg_catalog.to_regclass($1)`, t).Scan(&owner, &isOwner, &isMember)
		if err != nil {
			return nil, fmt.Errorf("table %s not found (is the database migrated?): %w", t, err)
		}
		switch {
		case isOwner:
			p = append(p, "role owns "+t)
		case isMember:
			p = append(p, "role is a member of the owner role "+owner+" of "+t+" and can assume it")
		}
	}
	return p, nil
}

func hasPriv(ctx context.Context, db pgx.Tx, table, priv string, includeColumns bool) (bool, error) {
	var ok bool
	err := db.QueryRow(ctx, `SELECT pg_catalog.has_table_privilege(current_user, $1, $2)
  OR CASE WHEN $3::boolean AND $2 IN ('SELECT','INSERT','UPDATE','REFERENCES','SELECT WITH GRANT OPTION','INSERT WITH GRANT OPTION')
    THEN pg_catalog.has_any_column_privilege(current_user, $1, $2) ELSE false END`, table, priv, includeColumns).Scan(&ok)
	return ok, err
}

// workspaceTables are all other tables in the current schema.
func workspaceTables(ctx context.Context, db pgx.Tx) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname = pg_catalog.current_schema() AND c.relkind IN ('r','p','v','m','f')
  AND c.relname NOT LIKE 'evidence\_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CheckEvidenceRuntime verifies the evidence-writer credential: not a
// superuser/owner/owner-member, INSERT and SELECT on the evidence tables and
// nothing destructive, no CREATE in the schema and no access to workspace data.
func CheckEvidenceRuntime(ctx context.Context, db *pgxpool.Pool) error {
	return checkRuntime(ctx, db, "evidence", evidenceGroup)
}

// CheckWorkspaceRuntime verifies that neither the authenticated login nor its
// sole assumable group has any evidence privilege.
func CheckWorkspaceRuntime(ctx context.Context, db *pgxpool.Pool) error {
	return checkRuntime(ctx, db, "workspace", workspaceGroup)
}

// CheckBudgetRuntime requires a distinct, restricted accounting login.
func CheckBudgetRuntime(ctx context.Context, db *pgxpool.Pool) error {
	return checkRuntime(ctx, db, "budget", budgetGroup)
}

func checkRuntime(ctx context.Context, pool *pgxpool.Pool, kind, group string) error {
	// The records-role probe runs before the read-only snapshot transaction
	// so a single-connection pool cannot deadlock against it (RC4-a F3).
	var probeGuarded bool
	if kind == "workspace" {
		guarded, perr := workspaceRecordsRoleGuarded(ctx, pool)
		if perr != nil {
			return fmt.Errorf("%s credential: %w", kind, perr)
		}
		probeGuarded = guarded
	}
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("%s credential: %w", kind, err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	user := pool.Config().ConnConfig.User
	p, err := runtimeTopology(ctx, tx, user, group)
	if err != nil {
		return unsafe(kind, user, []string{err.Error()})
	}
	ep, version, err := runtimeEvidenceTables(ctx, tx)
	if err != nil {
		return fmt.Errorf("%s credential: %w", kind, err)
	}
	owners, err := ownerProblems(ctx, tx, ep)
	if err != nil {
		return fmt.Errorf("%s credential: %w", kind, err)
	}
	p = append(p, owners...)
	privs := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
	if version >= 170000 {
		privs = append(privs, "MAINTAIN")
	}
	for _, t := range ep {
		for _, priv := range privs {
			budgetTable := strings.HasSuffix(t, ".evidence_budget_policy") || strings.HasSuffix(t, ".evidence_budget_reservations") || strings.HasSuffix(t, `."evidence_budget_policy"`) || strings.HasSuffix(t, `."evidence_budget_reservations"`)
			want := (kind == "evidence" && !budgetTable && (priv == "SELECT" || priv == "INSERT")) || (kind == "budget" && budgetTable && priv == "SELECT")
			ok, err := hasPriv(ctx, tx, t, priv, !want)
			if err != nil {
				return fmt.Errorf("%s credential: %w", kind, err)
			}
			if want && !ok {
				p = append(p, "role lacks "+priv+" on "+t)
			}
			if !want && ok {
				p = append(p, "role holds "+priv+" on "+t)
			}
			if want {
				ok, err := hasPriv(ctx, tx, t, priv+" WITH GRANT OPTION", true)
				if err != nil {
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				if ok {
					p = append(p, "role holds "+priv+" WITH GRANT OPTION on "+t)
				}
			}
		}
	}
	if kind != "workspace" {
		ws, err := workspaceTables(ctx, tx)
		if err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		for _, t := range ws {
			for _, priv := range privs {
				ok, err := hasPriv(ctx, tx, pgx.Identifier{t}.Sanitize(), priv, true)
				if err != nil {
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				if ok {
					p = append(p, "role holds "+priv+" on workspace table "+t)
				}
			}
		}
	} else {
		ok, err := hasPriv(ctx, tx, "users", "SELECT", false)
		if err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if !ok {
			p = append(p, "role cannot read workspace tables")
		}
		// RC4-a: the workspace login must not write records state (its
		// SELECT is kept, D-RC4-3) and must not create or remove
		// records_officer / export_reviewer rows (D-RC4-2).
		for _, t := range recordsTables {
			recPrivs := []string{"INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
			if version >= 170000 {
				recPrivs = append(recPrivs, "MAINTAIN")
			}
			for _, priv := range recPrivs {
				ok, err := hasPriv(ctx, tx, t, priv, true)
				if err != nil {
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				if ok {
					p = append(p, "role holds "+priv+" on records table "+t)
				}
			}
		}
		// GL-a (0026): the workspace login must hold NO privilege at all on
		// the inspection-grant tables (not even SELECT).
		for _, t := range inspectionTables {
			inspPrivs := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
			if version >= 170000 {
				inspPrivs = append(inspPrivs, "MAINTAIN")
			}
			for _, priv := range inspPrivs {
				ok, err := hasPriv(ctx, tx, t, priv, true)
				if err != nil {
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				if ok {
					p = append(p, "role holds "+priv+" on inspection table "+t)
				}
			}
		}
		var guardOK bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_trigger t
			JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_catalog.pg_proc f ON f.oid = t.tgfoid
			WHERE n.nspname = pg_catalog.current_schema() AND c.relname = 'tenant_roles'
			AND t.tgname = 'tenant_roles_records_guard' AND NOT t.tgisinternal
			AND t.tgenabled = 'O'
			AND (t.tgtype & 1) <> 0 AND (t.tgtype & 2) <> 0
			AND (t.tgtype & 4) <> 0 AND (t.tgtype & 8) <> 0 AND (t.tgtype & 16) <> 0
			AND NOT f.prosecdef AND f.proname = 'tenant_roles_records_guard'
			AND EXISTS (SELECT 1 FROM pg_catalog.unnest(COALESCE(f.proconfig, '{}'::text[])) pc
				WHERE pc = 'search_path=pg_catalog, pg_temp'))`).Scan(&guardOK); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if !guardOK {
			p = append(p, "tenant_roles privileged-role guard trigger is missing, disabled, mis-typed, security-definer, or lacks the pinned search_path")
		}
		var reenableOK bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_trigger t
			JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_catalog.pg_proc f ON f.oid = t.tgfoid
			WHERE n.nspname = pg_catalog.current_schema() AND c.relname = 'users'
			AND t.tgname = 'users_reenable_guard' AND NOT t.tgisinternal
			AND t.tgenabled = 'O'
			AND (t.tgtype & 1) <> 0 AND (t.tgtype & 2) <> 0 AND (t.tgtype & 16) <> 0
			AND (t.tgtype & 4) = 0 AND (t.tgtype & 8) = 0
			AND NOT f.prosecdef AND f.proname = 'users_reenable_guard'
			AND EXISTS (SELECT 1 FROM pg_catalog.unnest(COALESCE(f.proconfig, '{}'::text[])) pc
				WHERE pc = 'search_path=pg_catalog, pg_temp'))`).Scan(&reenableOK); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if !reenableOK {
			p = append(p, "users re-enable guard trigger is missing, disabled, mis-typed, security-definer, or lacks the pinned search_path")
		}
		// I84: the workspace login must not write identity state that feeds
		// privileged authority. SELECT stays everywhere; the only writes
		// permitted are UPDATE(users.disabled_at), UPDATE(tenants.name)
		// (lock-enabling) and INSERT/DELETE on tenant_roles for ordinary
		// (operator) rows, which the guard trigger limits further.
		identityPrivs := func(table string, privs []string) error {
			for _, priv := range privs {
				ok, err := hasPriv(ctx, tx, table, priv, true)
				if err != nil {
					return err
				}
				if ok {
					p = append(p, "role holds "+priv+" on identity table "+table)
				}
			}
			return nil
		}
		extraPrivs := []string{"REFERENCES", "TRIGGER"}
		if version >= 170000 {
			extraPrivs = append(extraPrivs, "MAINTAIN")
		}
		if err := identityPrivs("identities", append([]string{"INSERT", "UPDATE", "DELETE", "TRUNCATE"}, extraPrivs...)); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if err := identityPrivs("users", append([]string{"INSERT", "DELETE", "TRUNCATE"}, extraPrivs...)); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if err := identityPrivs("tenants", append([]string{"INSERT", "DELETE", "TRUNCATE"}, extraPrivs...)); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		if err := identityPrivs("tenant_roles", append([]string{"UPDATE", "TRUNCATE"}, extraPrivs...)); err != nil {
			return fmt.Errorf("%s credential: %w", kind, err)
		}
		// Table-level UPDATE on users/tenants is refused outright (only the
		// single permitted UPDATE columns below may be held); any other
		// UPDATE column privilege is refused by name.
		for _, spec := range []struct{ table, allowed string }{
			{"users", "disabled_at"},
			{"tenants", "name"},
		} {
			ok, err := hasPriv(ctx, tx, spec.table, "UPDATE", false)
			if err != nil {
				return fmt.Errorf("%s credential: %w", kind, err)
			}
			if ok {
				p = append(p, "role holds table-level UPDATE on "+spec.table+" (only UPDATE("+spec.allowed+") is permitted)")
			}
			cols, err := tx.Query(ctx, `SELECT a.attname FROM pg_catalog.pg_attribute a
				WHERE a.attrelid = pg_catalog.to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped AND a.attname <> $2`, spec.table, spec.allowed)
			if err != nil {
				return fmt.Errorf("%s credential: %w", kind, err)
			}
			var names []string
			for cols.Next() {
				var name string
				if err := cols.Scan(&name); err != nil {
					cols.Close()
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				names = append(names, name)
			}
			if err := cols.Err(); err != nil {
				cols.Close()
				return fmt.Errorf("%s credential: %w", kind, err)
			}
			cols.Close()
			for _, col := range names {
				var colOK bool
				if err := tx.QueryRow(ctx, `SELECT pg_catalog.has_column_privilege(current_user, $1, $2, 'UPDATE')`, spec.table, col).Scan(&colOK); err != nil {
					return fmt.Errorf("%s credential: %w", kind, err)
				}
				if colOK {
					p = append(p, "role holds UPDATE("+col+") on "+spec.table+" (only UPDATE("+spec.allowed+") is permitted)")
				}
			}
		}
	}
	if kind == "workspace" {
		if !probeGuarded {
			p = append(p, "role can write privileged roles in tenant_roles (privileged-role guard not enforced)")
		}
	}
	if err := unsafe(kind, user, p); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%s credential: %w", kind, err)
	}
	return nil
}

// recordsTables are the nine lifecycle tables only the records credential
// may write (RC4-a, migration 0024).
var recordsTables = []string{
	"retention_policies", "matter_hold_epochs", "holds", "hold_custodians",
	"retention_items", "tenant_protection", "hold_version_claims",
	"disposal_plans", "scoped_exports",
}

// inspectionTables are the GL-a (0026) tables the workspace login must not
// touch at all (the records login owns them; see records_runtime.go).
var inspectionTables = []string{
	"tenant_protected_profile", "matter_inspection_policies", "matter_appointments",
	"inspection_requests", "inspection_grants", "inspection_decisions",
}

// workspaceRecordsRoleGuarded probes, in transactions that are always
// rolled back, whether this login is prevented from inserting a
// records_officer or a tenant_admin row into tenant_roles (RC4-a probe
// extended by I84). A permission-denied outcome (42501, from the guard
// trigger or from missing INSERT privilege) means guarded; a foreign-key
// outcome or success means the row would have been writable but for its
// bogus keys, so the guard is not enforced. The probe rows carry random
// ids and never commit.
func workspaceRecordsRoleGuarded(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	for _, role := range []string{"records_officer", "tenant_admin"} {
		guarded, err := workspaceRoleInsertGuarded(ctx, pool, role)
		if err != nil {
			return false, err
		}
		if !guarded {
			return false, nil
		}
	}
	return true, nil
}

func workspaceRoleInsertGuarded(ctx context.Context, pool *pgxpool.Pool, role string) (bool, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return false, err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	_, err = tx.Exec(ctx, `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,$3)`, uuid, uuid, role)
	if err == nil {
		return false, nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42501" {
		return true, nil
	}
	return false, nil
}

func unsafe(kind, user string, problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return errors.New("unsafe " + kind + " database credential (role " + user + "): " + strings.Join(problems, "; "))
}
