package records

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// CheckRecordsRuntime verifies the records serving credential on the
// standard PostgreSQL profile (RC4-a, #33): a distinct LOGIN INHERIT login
// whose only membership is charter_records_app, holding exactly the
// documented ACL derived from the internal/records SQL audit - SELECT on
// the records and identity tables it reads, column-level INSERT/UPDATE and
// table DELETE only where the records code writes, audit_log append, and
// nothing on evidence tables. It follows the exact-ACL precedent of
// synthetic_runtime.go. Errors name the login role only, never credentials.
func CheckRecordsRuntime(ctx context.Context, db *pgxpool.Pool) error {
	if db == nil {
		return errors.New("unsafe records database credential: missing records pool")
	}
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("records credential: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	user := db.Config().ConnConfig.User
	problems, err := recordsRuntimeProblems(ctx, tx, user)
	if err != nil {
		return unsafeRecords(user, []string{err.Error()})
	}
	if err := unsafeRecords(user, problems); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("records credential: %w", err)
	}
	return nil
}

func unsafeRecords(user string, problems []string) error {
	if len(problems) == 0 {
		return nil
	}
	return errors.New("unsafe records database credential (role " + user + "): " + strings.Join(problems, "; "))
}

// recordsTableACL is the documented write set per table: column-level
// INSERT/UPDATE columns and whether table DELETE is granted. SELECT is
// granted on every table listed here plus tenants/users/projects.
type recordsTableACL struct {
	insert, update []string
	del            bool
}

var recordsDocumentedACL = map[string]recordsTableACL{
	"retention_policies": {
		insert: []string{"tenant_id", "retention_seconds", "grace_seconds", "set_by"},
		update: []string{"retention_seconds", "grace_seconds", "set_by", "set_at"},
	},
	"matter_hold_epochs": {
		insert: []string{"tenant_id", "matter_id", "epoch"},
		update: []string{"epoch"},
	},
	"holds": {
		insert: []string{"id", "tenant_id", "matter_id", "reason", "window_start", "window_end", "state", "epoch", "placed_by", "idempotency_key", "report"},
		update: []string{"state", "effective_at", "report", "release_epoch", "released_by", "released_at", "release_reason", "window_start", "window_end", "reason", "epoch"},
	},
	"hold_custodians": {
		insert: []string{"hold_id", "tenant_id", "custodian_id"},
		del:    true,
	},
	"retention_items": {
		insert: []string{"tenant_id", "turn_id", "matter_id", "project_id", "custodian_id", "recorded_at", "retention_expires_at", "state"},
		update: []string{"state", "observed_epoch", "pending_since", "tombstoned_at", "sweep_by", "purged_at", "purge_by"},
	},
	"tenant_protection": {
		insert: []string{"tenant_id"},
		// Lock-enabling only (FOR UPDATE); see migration 0024.
		update: []string{"fenced_at"},
	},
	"hold_version_claims": {
		insert: []string{"tenant_id", "hold_id", "key", "version", "state"},
		update: []string{"state", "verified_at"},
		del:    true,
	},
	"disposal_plans": {
		insert: []string{"tenant_id", "turn_id", "key", "version", "disposition", "plan_epoch"},
		update: []string{"disposition"},
		del:    true,
	},
	"scoped_exports": {
		insert: []string{"id", "tenant_id", "request_key", "project_id", "matter_id", "requester_id", "request_bytes", "request_digest", "custodian_ids", "window_start", "window_end", "reason", "snapshot_bytes", "snapshot_digest", "requester_role", "requester_grant_at", "state"},
		update: []string{"approver_id", "approver_role", "approved_at", "approver_grant_at", "state", "attempt_token", "lease_until", "package_bytes", "manifest_digest", "expires_at"},
	},
	"tenant_roles": {
		insert: []string{"tenant_id", "user_id", "role", "granted_by"},
		del:    true,
	},
	// GL-a (0026): protected-profile reads and append-only grant ledger.
	// SELECT on the profile/policy/appointment tables; column INSERT on
	// requests/grants/decisions; UPDATE(revoked_at, revoked_by) only on
	// grants. No other writes (policies/appointments are owner-provisioned).
	"tenant_protected_profile":   {},
	"matter_inspection_policies": {},
	"matter_appointments":        {},
	"inspection_requests":        {insert: []string{"tenant_id", "project_id", "matter_id", "sponsor_id", "reviewer_id", "turn_ids", "purpose", "lifetime_seconds", "intent_digest", "sponsor_appointment_id", "reviewer_appointment_id", "sponsor_authority_generation", "reviewer_authority_generation", "policy_id"}},
	"inspection_grants":          {insert: []string{"request_id", "approver_id", "approver_appointment_id", "approver_authority_generation", "approved_at", "expires_at"}, update: []string{"revoked_at", "revoked_by"}},
	"inspection_decisions":       {insert: []string{"tenant_id", "actor_id", "project_id", "matter_id", "operation", "outcome", "reason_class", "request_id", "grant_id", "turn_id", "object_sha"}},
	"audit_log": {
		insert: []string{"tenant_id", "actor_id", "action", "detail"},
	},
	"tenants": {
		// Lock-enabling only (FOR NO KEY UPDATE); see migration 0024.
		update: []string{"name"},
	},
	"users":    {},
	"projects": {},
}

const recordsGroup = "charter_records_app"

func recordsRuntimeProblems(ctx context.Context, tx pgx.Tx, expected string) ([]string, error) {
	var p []string
	var loginName, session, current string
	var canLogin, inherit, super, createRole, createDB, replication, bypassRLS bool
	err := tx.QueryRow(ctx, `SELECT r.rolname, session_user::text, current_user::text,
		r.rolcanlogin, r.rolinherit, r.rolsuper, r.rolcreaterole, r.rolcreatedb,
		r.rolreplication, r.rolbypassrls
		FROM pg_catalog.pg_roles r WHERE r.rolname = session_user`).Scan(
		&loginName, &session, &current, &canLogin, &inherit, &super, &createRole, &createDB, &replication, &bypassRLS)
	if err != nil {
		return nil, fmt.Errorf("records login not found: %w", err)
	}
	if session != expected || current != expected || loginName != expected {
		p = append(p, "session_user and current_user must match the authenticated records login; role switching is not allowed")
	}
	if !canLogin || !inherit {
		p = append(p, "records login must be LOGIN INHERIT")
	}
	for name, on := range map[string]bool{"SUPERUSER": super, "CREATEROLE": createRole, "CREATEDB": createDB, "REPLICATION": replication, "BYPASSRLS": bypassRLS} {
		if on {
			p = append(p, "role has "+name)
		}
	}
	// Exactly one membership: charter_records_app, non-admin, inheriting.
	var direct, badDirect int
	var groupLogin bool
	if err := tx.QueryRow(ctx, `SELECT g.rolcanlogin,
		count(m.*) FILTER (WHERE m.member = u.oid AND m.roleid = g.oid
			AND NOT m.admin_option AND COALESCE((pg_catalog.to_jsonb(m)->>'inherit_option')::boolean, true)),
		count(m.*) FILTER (WHERE m.member IS NOT NULL AND NOT (m.member = u.oid AND m.roleid = g.oid
			AND NOT m.admin_option AND COALESCE((pg_catalog.to_jsonb(m)->>'inherit_option')::boolean, true)))
		FROM pg_catalog.pg_roles u CROSS JOIN pg_catalog.pg_roles g
		LEFT JOIN pg_catalog.pg_auth_members m ON m.member IN (u.oid, g.oid)
		WHERE u.rolname = $1 AND g.rolname = $2 GROUP BY g.rolcanlogin`, expected, recordsGroup).Scan(&groupLogin, &direct, &badDirect); err != nil {
		return nil, fmt.Errorf("required application role %s: %w", recordsGroup, err)
	}
	if groupLogin || direct != 1 || badDirect != 0 {
		p = append(p, "records login must hold exactly one non-admin INHERIT membership in "+recordsGroup)
	}
	var gSuper, gCreateRole, gCreateDB, gReplication, gBypassRLS bool
	if err := tx.QueryRow(ctx, `SELECT rolsuper, rolcreaterole, rolcreatedb, rolreplication, rolbypassrls
		FROM pg_catalog.pg_roles WHERE rolname = $1`, recordsGroup).Scan(&gSuper, &gCreateRole, &gCreateDB, &gReplication, &gBypassRLS); err != nil {
		return nil, fmt.Errorf("required application role %s: %w", recordsGroup, err)
	}
	for name, on := range map[string]bool{"SUPERUSER": gSuper, "CREATEROLE": gCreateRole, "CREATEDB": gCreateDB, "REPLICATION": gReplication, "BYPASSRLS": gBypassRLS} {
		if on {
			p = append(p, "records group has "+name)
		}
	}
	var schemaCreate, dbCreate, schemaUsage bool
	if err := tx.QueryRow(ctx, `SELECT has_schema_privilege(current_user, current_schema(), 'CREATE'),
		has_schema_privilege(current_user, current_schema(), 'USAGE'),
		has_database_privilege(current_user, current_database(), 'CREATE')`).Scan(&schemaCreate, &schemaUsage, &dbCreate); err != nil {
		return nil, err
	}
	if !schemaUsage {
		p = append(p, "records login lacks USAGE on the serving schema")
	}
	if schemaCreate {
		p = append(p, "records login can CREATE in the serving schema")
	}
	if dbCreate {
		p = append(p, "records login can CREATE schemas in the serving database")
	}
	// The tenant_roles records guard must be installed as an invoker trigger.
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
		AND NOT f.prosecdef)`).Scan(&guardOK); err != nil {
		return nil, err
	}
	if !guardOK {
		p = append(p, "tenant_roles records-role guard trigger is missing, disabled, mis-typed or security-definer")
	}
	// GL-a (0026): the inspection ledger guards and the users
	// authority-generation trigger must be installed as plain invoker
	// triggers with pinned search_path.
	for _, tc := range []struct {
		table, trigger string
		row            bool // FOR EACH ROW
		before         bool
	}{
		{"matter_inspection_policies", "matter_inspection_policies_guard", true, true},
		{"matter_appointments", "matter_appointments_guard", true, true},
		{"inspection_requests", "inspection_requests_guard", true, true},
		{"inspection_grants", "inspection_grants_guard", true, true},
		{"inspection_decisions", "inspection_decisions_guard", true, true},
		{"inspection_decisions", "inspection_decisions_truncate_guard", false, true},
		{"users", "users_authority_generation_guard", true, true},
	} {
		// tgtype bits: ROW=1, BEFORE=2, INSERT=4, DELETE=8, UPDATE=16,
		// TRUNCATE=32 (statement), INSTEAD=64 forbidden everywhere.
		var required, forbidden int
		if tc.row {
			required |= 1
		}
		if tc.before {
			required |= 2
		}
		if tc.trigger == "users_authority_generation_guard" {
			required |= 16
			forbidden |= 4 | 8 | 32
		} else if tc.trigger == "inspection_decisions_truncate_guard" {
			required |= 32
			forbidden |= 1 | 4 | 8 | 16
		} else {
			required |= 8 | 16
			forbidden |= 4 | 32
		}
		forbidden |= 64
		var okTrig bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_catalog.pg_trigger t
			JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_catalog.pg_proc f ON f.oid = t.tgfoid
			WHERE n.nspname = pg_catalog.current_schema() AND c.relname = $1
			AND t.tgname = $2 AND NOT t.tgisinternal AND t.tgenabled = 'O'
			AND (t.tgtype & $3) = $3 AND (t.tgtype & $4) = 0
			AND NOT f.prosecdef AND f.proname = $2
			AND EXISTS (SELECT 1 FROM pg_catalog.unnest(COALESCE(f.proconfig, '{}'::text[])) pc
				WHERE pc = 'search_path=pg_catalog, pg_temp'))`, tc.table, tc.trigger, required, forbidden).Scan(&okTrig); err != nil {
			return nil, err
		}
		if !okTrig {
			p = append(p, "inspection guard trigger "+tc.trigger+" on "+tc.table+" is missing, disabled, mis-typed, security-definer, or lacks the pinned search_path")
		}
	}
	// No SECURITY DEFINER function may be reachable by this login, and no
	// indirect access (views, foreign tables, rule-backed relations,
	// SECURITY DEFINER code, or CREATE) in any other schema - the
	// runtimeTopology precedent in internal/evidence. Bare USAGE and
	// plain-table grants in sibling schemas are not flagged: the shared
	// leaf groups legitimately accumulate those across coexisting test
	// schemas (one serving schema in production), and the exact sweep
	// below covers the schema this login is bound to.
	var foreign bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_namespace n
		WHERE n.nspname <> pg_catalog.current_schema() AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
		AND (has_schema_privilege(current_user, n.oid, 'CREATE')
			OR (has_schema_privilege(current_user, n.oid, 'USAGE')
				AND EXISTS (SELECT 1 FROM pg_catalog.pg_class c
					WHERE c.relnamespace = n.oid
					AND (c.relkind IN ('v','m','f')
						OR (c.relkind IN ('r','p') AND EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite rw WHERE rw.ev_class = c.oid)))
					AND (has_table_privilege(current_user, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
						OR has_any_column_privilege(current_user, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES')))))
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid = f.pronamespace
			WHERE f.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_'
			AND has_schema_privilege(current_user, n.oid, 'USAGE')
			AND has_function_privilege(current_user, f.oid, 'EXECUTE')))`).Scan(&foreign); err != nil {
		return nil, err
	}
	if foreign {
		p = append(p, "records login has access outside the serving schema or can execute SECURITY DEFINER code")
	}
	// Exact ACL on every relation in the serving schema.
	rows, err := tx.Query(ctx, `SELECT c.relname, pg_catalog.pg_get_userbyid(c.relowner)
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = pg_catalog.current_schema() AND c.relkind IN ('r','p','v','m','f') ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	var relations [][2]string
	for rows.Next() {
		var name, owner string
		if err := rows.Scan(&name, &owner); err != nil {
			rows.Close()
			return nil, err
		}
		relations = append(relations, [2]string{name, owner})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var serverVersion int
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('server_version_num')::int`).Scan(&serverVersion); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, rel := range relations {
		seen[rel[0]] = true
	}
	documentedNames := make([]string, 0, len(recordsDocumentedACL))
	for name := range recordsDocumentedACL {
		documentedNames = append(documentedNames, name)
	}
	slices.Sort(documentedNames)
	for _, name := range documentedNames {
		if !seen[name] {
			p = append(p, "documented records relation "+name+" is missing (is the database migrated?)")
		}
	}
	for _, rel := range relations {
		name, owner := rel[0], rel[1]
		var isOwner, isOwnerMember bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.pg_get_userbyid(c.relowner) = current_user::text,
			pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER')
			FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = pg_catalog.current_schema() AND c.relname = $1`, name).Scan(&isOwner, &isOwnerMember); err != nil {
			return nil, err
		}
		_ = owner
		if isOwner {
			p = append(p, "records login owns "+name)
		} else if isOwnerMember {
			p = append(p, "records login is a member of the owner role of "+name)
		}
		doc, documented := recordsDocumentedACL[name]
		qualified := pgx.Identifier{name}.Sanitize()
		privList := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
		if serverVersion >= 170000 {
			privList = append(privList, "MAINTAIN")
		}
		for _, priv := range privList {
			var tablePriv, anyCol bool
			if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user, $1, $2),
				CASE WHEN $2 IN ('SELECT','INSERT','UPDATE','REFERENCES')
					THEN has_any_column_privilege(current_user, $1, $2) ELSE false END`, qualified, priv).Scan(&tablePriv, &anyCol); err != nil {
				return nil, err
			}
			switch priv {
			case "SELECT":
				if tablePriv != documented {
					p = append(p, fmt.Sprintf("records login SELECT on %s is %v, want %v", name, tablePriv, documented))
				}
				if !documented && anyCol {
					p = append(p, "records login holds column SELECT on "+name)
				}
				if documented && tablePriv {
					var grantOpt bool
					if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user, $1, 'SELECT WITH GRANT OPTION')`, qualified).Scan(&grantOpt); err != nil {
						return nil, err
					}
					if grantOpt {
						p = append(p, "records login holds SELECT WITH GRANT OPTION on "+name)
					}
				}
			case "INSERT", "UPDATE":
				if tablePriv {
					p = append(p, "records login holds broad "+priv+" on "+name)
				}
				want := doc.insert
				if priv == "UPDATE" {
					want = doc.update
				}
				var total int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_attribute
					WHERE attrelid = $1::regclass AND attnum > 0 AND NOT attisdropped
					AND has_column_privilege(current_user, attrelid, attnum, $2)`, qualified, priv).Scan(&total); err != nil {
					return nil, err
				}
				if total != len(want) {
					p = append(p, fmt.Sprintf("records login %s column count on %s is %d, want %d", priv, name, total, len(want)))
				}
				for _, col := range want {
					var ok, grantOpt bool
					if err := tx.QueryRow(ctx, `SELECT has_column_privilege(current_user, $1, $2, $3)`, qualified, col, priv).Scan(&ok); err != nil {
						return nil, err
					}
					if !ok {
						p = append(p, "records login lacks "+priv+" ("+col+") on "+name)
					}
					if err := tx.QueryRow(ctx, `SELECT has_column_privilege(current_user, $1, $2, $3)`, qualified, col, priv+" WITH GRANT OPTION").Scan(&grantOpt); err != nil {
						return nil, err
					}
					if grantOpt {
						p = append(p, "records login holds "+priv+" WITH GRANT OPTION ("+col+") on "+name)
					}
				}
				if len(want) == 0 && anyCol {
					p = append(p, "records login holds column "+priv+" on "+name)
				}
			case "DELETE":
				if tablePriv != (documented && doc.del) {
					p = append(p, fmt.Sprintf("records login DELETE on %s is %v, want %v", name, tablePriv, documented && doc.del))
				}
				if tablePriv {
					var grantOpt bool
					if err := tx.QueryRow(ctx, `SELECT has_table_privilege(current_user, $1, 'DELETE WITH GRANT OPTION')`, qualified).Scan(&grantOpt); err != nil {
						return nil, err
					}
					if grantOpt {
						p = append(p, "records login holds DELETE WITH GRANT OPTION on "+name)
					}
				}
			default: // TRUNCATE, REFERENCES, TRIGGER, MAINTAIN (PG17+)
				if tablePriv || anyCol {
					p = append(p, "records login holds "+priv+" on "+name)
				}
			}
		}
	}
	// Sequences: USAGE on audit_log_id_seq only.
	var seqProblems int
	seqRows, err := tx.Query(ctx, `SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = pg_catalog.current_schema() AND c.relkind = 'S' ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	var seqs []string
	for seqRows.Next() {
		var s string
		if err := seqRows.Scan(&s); err != nil {
			seqRows.Close()
			return nil, err
		}
		seqs = append(seqs, s)
	}
	if err := seqRows.Err(); err != nil {
		seqRows.Close()
		return nil, err
	}
	seqRows.Close()
	for _, s := range seqs {
		qualified := pgx.Identifier{s}.Sanitize()
		var usage, selUpd bool
		if err := tx.QueryRow(ctx, `SELECT has_sequence_privilege(current_user, $1, 'USAGE'),
			has_sequence_privilege(current_user, $1, 'SELECT, UPDATE')`, qualified).Scan(&usage, &selUpd); err != nil {
			return nil, err
		}
		var usageGrant bool
		if err := tx.QueryRow(ctx, `SELECT has_sequence_privilege(current_user, $1, 'USAGE WITH GRANT OPTION')`, qualified).Scan(&usageGrant); err != nil {
			return nil, err
		}
		if usageGrant {
			seqProblems++
		}
		if s == "audit_log_id_seq" {
			if !usage || selUpd {
				seqProblems++
			}
		} else if usage || selUpd {
			seqProblems++
		}
	}
	if seqProblems != 0 {
		p = append(p, "records login sequence privileges diverge from the documented set (USAGE on audit_log_id_seq only)")
	}
	return p, nil
}
