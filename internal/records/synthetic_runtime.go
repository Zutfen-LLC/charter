package records

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const syntheticRuntimeGroup = "charter_synthetic_inspection"
const syntheticMembershipMode = "pp10-synthetic-membership"

var syntheticRecordsReads = []string{
	"instance", "schema_migrations", "tenants", "users", "tenant_roles", "projects",
	"holds", "hold_custodians", "matter_hold_epochs", "retention_items", "retention_policies",
	"tenant_protection", "hold_version_claims", "disposal_plans", "synthetic_preserve_duties",
	"synthetic_inspection_policy_revisions", "synthetic_inspection_requests",
}
var syntheticRecordsWrites = map[string]map[string][]string{
	"tenants":                               {"UPDATE": {"name"}},
	"holds":                                 {"INSERT": {"*"}, "UPDATE": {"state", "effective_at", "report"}},
	"hold_custodians":                       {"INSERT": {"*"}},
	"matter_hold_epochs":                    {"INSERT": {"*"}, "UPDATE": {"epoch"}},
	"retention_items":                       {"INSERT": {"*"}, "UPDATE": {"state", "observed_epoch", "pending_since", "tombstoned_at"}},
	"tenant_protection":                     {"INSERT": {"*"}, "UPDATE": {"fenced_at"}},
	"hold_version_claims":                   {"INSERT": {"*"}, "UPDATE": {"state", "verified_at"}},
	"audit_log":                             {"INSERT": {"*"}},
	"synthetic_inspection_policy_revisions": {"INSERT": {"*"}},
	"synthetic_inspection_requests":         {"INSERT": {"*"}, "UPDATE": {"grant_id", "approver_id", "approval_revision", "approved_at", "expires_at", "revoked_at"}},
	"synthetic_inspection_audit":            {"INSERT": {"*"}},
}
var syntheticIdentityReads = []string{"tenants", "users", "identities", "tenant_roles"}

// CheckSyntheticRuntime proves that two real, distinct logins are bound to the
// same isolated synthetic schema and have only their documented effective ACLs.
// Callers should sanitize this error before exposing it outside startup logs.
func CheckSyntheticRuntime(ctx context.Context, recordsDB, identityDB *pgxpool.Pool) error {
	_, err := CheckSyntheticComposition(ctx, recordsDB, identityDB)
	return err
}

// CheckSyntheticComposition also reports whether the isolated membership
// profile, with its own exact ACL and migration gate, is provisioned.
func CheckSyntheticComposition(ctx context.Context, recordsDB, identityDB *pgxpool.Pool) (membership bool, err error) {
	err = checkSyntheticComposition(ctx, recordsDB, identityDB, &membership, false)
	return membership && err == nil, err
}

func checkSyntheticComposition(ctx context.Context, recordsDB, identityDB *pgxpool.Pool, membership *bool, protectedReads bool) error {
	if recordsDB == nil || identityDB == nil || recordsDB == identityDB {
		return errors.New("synthetic runtime requires two distinct database pools")
	}
	rConfig, iConfig := recordsDB.Config().ConnConfig, identityDB.Config().ConnConfig
	if rConfig.Host != iConfig.Host || rConfig.Port != iConfig.Port || len(rConfig.Fallbacks) != 0 || len(iConfig.Fallbacks) != 0 {
		return errors.New("synthetic runtime pools must use the same single database endpoint")
	}
	r, err := inspectSyntheticLogin(ctx, recordsDB, "records")
	if err != nil {
		return err
	}
	i, err := inspectSyntheticLogin(ctx, identityDB, "identity")
	if err != nil {
		return err
	}
	if r.user == i.user || r.database != i.database || r.schema != i.schema {
		return errors.New("synthetic runtime credentials must be distinct and bound to the same database and schema")
	}
	if r.group != syntheticRuntimeGroup {
		return errors.New("synthetic records login lacks the required inspection group")
	}
	if i.group != "" {
		return errors.New("synthetic identity login must not inherit application roles")
	}
	*membership = r.mode == syntheticMembershipMode
	if (r.mode != "pp10-synthetic-inspection" && !*membership) || !r.migration || (*membership && !r.membershipMigration) {
		return errors.New("database is not explicitly provisioned and migrated for the requested synthetic profile")
	}
	if protectedReads {
		var installed bool
		if !*membership || recordsDB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version='0017_synthetic_protected_reads.sql')`).Scan(&installed) != nil || !installed {
			return errors.New("database is not migrated for the synthetic protected reads composition")
		}
	}
	var legacyAccess bool
	if err := recordsDB.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		CROSS JOIN pg_roles r WHERE n.nspname=$1 AND r.rolname IN ('charter_workspace_app','charter_evidence_app')
		AND CASE WHEN c.relkind='S' THEN has_sequence_privilege(r.oid,c.oid,'USAGE, SELECT, UPDATE')
		WHEN c.relkind IN ('r','p','v','m','f') THEN
		  has_table_privilege(r.oid,c.oid,'TRUNCATE, DELETE, TRIGGER') OR has_any_column_privilege(r.oid,c.oid,'SELECT, INSERT, UPDATE, REFERENCES')
		ELSE false END)`, r.schema).Scan(&legacyAccess); err != nil || legacyAccess {
		return errors.New("legacy database roles must be isolated from the synthetic schema")
	}
	if err := verifySyntheticACL(ctx, recordsDB, r.user, "records", r.schema, *membership, protectedReads); err != nil {
		return err
	}
	if err := verifySyntheticACL(ctx, identityDB, i.user, "identity", i.schema, false, false); err != nil {
		return err
	}
	return nil
}

type syntheticLogin struct {
	user, database, schema, mode, group string
	migration, membershipMigration      bool
}

func inspectSyntheticLogin(ctx context.Context, db *pgxpool.Pool, kind string) (syntheticLogin, error) {
	var s syntheticLogin
	err := db.QueryRow(ctx, `SELECT session_user::text, current_database(), current_schema()
 FROM pg_catalog.pg_roles r WHERE r.rolname=session_user`).Scan(&s.user, &s.database, &s.schema)
	if kind == "records" {
		if err == nil {
			err = db.QueryRow(ctx, `SELECT (SELECT deployment_mode FROM instance WHERE singleton),
				(SELECT count(*)=2 FROM schema_migrations WHERE version IN ('0014_synthetic_inspection.sql','0015_synthetic_refusal_audit.sql')),
				EXISTS (SELECT 1 FROM schema_migrations WHERE version='0016_synthetic_membership.sql')`).Scan(&s.mode, &s.migration, &s.membershipMigration)
		}
	}
	if err != nil {
		return s, fmt.Errorf("synthetic runtime database profile could not be verified: %w", err)
	}
	if currentPath := db.Config().ConnConfig.RuntimeParams["search_path"]; currentPath == "" || currentPath != s.schema {
		return s, errors.New("synthetic runtime must bind to a single explicit schema")
	}
	var current string
	if err := db.QueryRow(ctx, `SELECT current_user::text`).Scan(&current); err != nil || current != s.user {
		return s, errors.New("synthetic runtime role switching is not permitted")
	}
	var unsafe, schemaCreate, dbCreate bool
	if err := db.QueryRow(ctx, `SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls,
 has_schema_privilege(current_user,current_schema(),'CREATE'), has_database_privilege(current_user,current_database(),'CREATE')
 FROM pg_roles r WHERE r.rolname=current_user`).Scan(&unsafe, &schemaCreate, &dbCreate); err != nil || unsafe || schemaCreate || dbCreate {
		return s, fmt.Errorf("synthetic %s credential has privileged role or namespace capabilities", kind)
	}
	rows, err := db.Query(ctx, `WITH RECURSIVE inherited(roleid) AS (
 SELECT roleid FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=session_user)
 UNION
 SELECT m.roleid FROM pg_auth_members m JOIN inherited i ON m.member=i.roleid
) SELECT r.rolname FROM inherited i JOIN pg_roles r ON r.oid=i.roleid ORDER BY r.rolname`)
	if err != nil {
		return s, errors.New("synthetic runtime memberships could not be verified")
	}
	defer rows.Close()
	var groups []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return s, err
		}
		groups = append(groups, role)
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	if kind == "records" {
		if len(groups) != 1 || groups[0] != syntheticRuntimeGroup {
			return s, errors.New("synthetic records login has unexpected role memberships")
		}
		s.group = groups[0]
	} else if len(groups) > 0 {
		s.group = strings.Join(groups, ",")
	}
	return s, nil
}

func verifySyntheticACL(ctx context.Context, db *pgxpool.Pool, user, kind, schema string, membership, protectedReads bool) error {
	// search_path is not an access control: qualified names can reach any
	// usable namespace. Ignore standard system schemas and allow default
	// public USAGE only when it confers no application data access.
	var foreign bool
	if err := db.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_namespace n WHERE n.nspname<>$2 AND n.nspname<>'information_schema' AND n.nspname !~ '^pg_'
		AND (has_schema_privilege($1,n.oid,'CREATE') OR (has_schema_privilege($1,n.oid,'USAGE')
		AND (n.nspname<>'public' OR EXISTS (SELECT 1 FROM pg_class c WHERE c.relnamespace=n.oid
		    AND CASE WHEN c.relkind='S' THEN has_sequence_privilege($1,c.oid,'USAGE, SELECT, UPDATE')
		    WHEN c.relkind IN ('r','p','v','m','f') THEN has_table_privilege($1,c.oid,'DELETE, TRUNCATE, TRIGGER')
		      OR has_any_column_privilege($1,c.oid,'SELECT, INSERT, UPDATE, REFERENCES') ELSE false END)))))
		OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE n.nspname<>'information_schema' AND n.nspname !~ '^pg_' AND p.prosecdef
		AND has_schema_privilege($1,n.oid,'USAGE') AND has_function_privilege($1,p.oid,'EXECUTE'))`, user, schema).Scan(&foreign); err != nil || foreign {
		return errors.New("synthetic credential has access outside its admitted relations")
	}
	allowed := map[string]map[string]bool{}
	reads, writes := syntheticRecordsReads, syntheticRecordsWrites
	sequences := []string{"audit_log_id_seq", "synthetic_inspection_audit_audit_id_seq"}
	// Authority continuity (0018): the serving login reads the markers and
	// ledgers, drives the pending-fence protocol and appends the gate's
	// refusal ledger; the recovery ledgers stay guarded-writer-only.
	reads = slices.Concat(reads, []string{
		"synthetic_authority_position", "synthetic_authority_pending", "synthetic_grant_invalidations",
		"synthetic_recovery_steps", "synthetic_control_acknowledgments", "synthetic_recovery_audit",
		"synthetic_fence_pending",
	})
	writes = maps.Clone(writes)
	writes["synthetic_authority_position"] = map[string][]string{"INSERT": {"*"}, "UPDATE": {"position", "acked_position", "acked_digest", "completion_root"}}
	writes["synthetic_authority_pending"] = map[string][]string{"INSERT": {"*"}, "DELETE": {"*"}}
	writes["synthetic_recovery_audit"] = map[string][]string{"INSERT": {"*"}}
	sequences = append(sequences, "synthetic_recovery_audit_id_seq")
	if membership {
		reads = slices.Concat(reads, []string{"synthetic_membership_policies", "synthetic_membership_documents", "synthetic_membership_requests", "synthetic_membership_grants"})
		writes = maps.Clone(writes)
		writes["synthetic_membership_requests"] = map[string][]string{"INSERT": {"*"}}
		writes["synthetic_membership_grants"] = map[string][]string{"INSERT": {"*"}, "UPDATE": {"revoked_at"}}
		writes["synthetic_membership_audit"] = map[string][]string{"INSERT": {"*"}}
		sequences = append(sequences, "synthetic_membership_audit_id_seq")
	}
	if protectedReads {
		reads = slices.Concat(reads, []string{"synthetic_read_policies", "synthetic_read_requests", "synthetic_read_grants", "synthetic_read_audit_source"})
		writes["synthetic_read_requests"] = map[string][]string{"INSERT": {"*"}}
		writes["synthetic_read_grants"] = map[string][]string{"INSERT": {"*"}, "UPDATE": {"revoked_at"}}
		writes["synthetic_read_decisions"] = map[string][]string{"INSERT": {"*"}}
		sequences = append(sequences, "synthetic_read_decisions_id_seq")
	}
	if kind == "records" {
		for _, t := range reads {
			allowed[t] = map[string]bool{"SELECT": true}
		}
		for t, ops := range writes {
			if allowed[t] == nil {
				allowed[t] = map[string]bool{}
			}
			for op := range ops {
				allowed[t][op] = true
			}
		}
	} else {
		for _, t := range syntheticIdentityReads {
			allowed[t] = map[string]bool{"SELECT": true}
		}
	}
	rows, err := db.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind IN ('r','p','v','m','f') ORDER BY c.relname`, schema)
	if err != nil {
		return errors.New("synthetic runtime relation permissions could not be verified")
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return err
		}
		seen[table] = true
		privs := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
		for _, p := range privs {
			var tablePriv, anyCol bool
			if err := db.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3), CASE WHEN $3 IN ('SELECT','INSERT','UPDATE','REFERENCES') THEN has_any_column_privilege($1,$2,$3) ELSE false END`, user, pgx.Identifier{schema, table}.Sanitize(), p).Scan(&tablePriv, &anyCol); err != nil {
				return err
			}
			want := allowed[table][p]
			if p == "SELECT" && (tablePriv != want || (!want && anyCol)) {
				return fmt.Errorf("synthetic %s login has unexpected SELECT privilege on %s", kind, table)
			}
			if p != "SELECT" && kind == "identity" && (tablePriv || anyCol) {
				return fmt.Errorf("synthetic identity login has mutation privilege on %s", table)
			}
			if (tablePriv || anyCol) && !want && kind == "records" && p != "SELECT" {
				return fmt.Errorf("synthetic records login has unexpected %s privilege on %s", p, table)
			}
		}
		if kind == "records" {
			for op, cols := range writes[table] {
				var whole bool
				if err := db.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3)`, user, pgx.Identifier{schema, table}.Sanitize(), op).Scan(&whole); err != nil {
					return err
				}
				if op == "UPDATE" {
					if whole {
						return fmt.Errorf("synthetic records login has broad UPDATE privilege on %s", table)
					}
					var total int
					if err := db.QueryRow(ctx, `SELECT count(*) FROM pg_attribute
						WHERE attrelid=$2::regclass AND attnum>0 AND NOT attisdropped
						AND has_column_privilege($1,attrelid,attnum,'UPDATE')`,
						user, pgx.Identifier{schema, table}.Sanitize()).Scan(&total); err != nil || total != len(cols) {
						return fmt.Errorf("synthetic records login has unexpected column privileges on %s", table)
					}
					for _, col := range cols {
						var ok bool
						if err := db.QueryRow(ctx, `SELECT has_column_privilege($1,$2,$3,'UPDATE')`, user, pgx.Identifier{schema, table}.Sanitize(), col).Scan(&ok); err != nil {
							return err
						}
						if !ok {
							return fmt.Errorf("synthetic records login lacks required column grant on %s", table)
						}
					}
				} else if !whole {
					return fmt.Errorf("synthetic records login lacks required %s grant on %s", op, table)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for t := range allowed {
		if !seen[t] {
			return fmt.Errorf("synthetic runtime required relation %s is missing", t)
		}
	}
	var required, unexpected int
	if err := db.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE $3='records' AND c.relname=ANY($4::text[])
		 AND has_sequence_privilege($2,c.oid,'USAGE') AND NOT has_sequence_privilege($2,c.oid,'SELECT, UPDATE')),
		count(*) FILTER (WHERE ($3<>'records' OR NOT(c.relname=ANY($4::text[])))
		 AND has_sequence_privilege($2,c.oid,'USAGE, SELECT, UPDATE'))
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relkind='S'`, schema, user, kind, sequences).
		Scan(&required, &unexpected); err != nil || unexpected != 0 || (kind == "records" && required != len(sequences)) {
		return errors.New("synthetic credential has unexpected or missing sequence privileges")
	}
	return nil
}
