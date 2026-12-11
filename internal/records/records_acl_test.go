package records_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RC4-a (#33, AC-02/03/04/05): the records credential boundary on the
// standard PostgreSQL serving profile. Real logins, real PostgreSQL.

func rc4aCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func rc4aUUID(t *testing.T, db *pgxpool.Pool) string {
	t.Helper()
	var u string
	if err := db.QueryRow(context.Background(), `SELECT gen_random_uuid()::text`).Scan(&u); err != nil {
		t.Fatal(err)
	}
	return u
}

var rc4aNineTables = []string{
	"retention_policies", "matter_hold_epochs", "holds", "hold_custodians",
	"retention_items", "tenant_protection", "hold_version_claims",
	"disposal_plans", "scoped_exports",
}

// AC-03: connected as the workspace login, a direct INSERT, UPDATE and DELETE
// on each of the nine records tables fails with permission denied (42501).
func TestRC4AWorkspaceCannotWriteRecordsTables(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	u := func() string { return rc4aUUID(t, owner) }
	digest := strings.Repeat("a", 64)
	inserts := map[string]string{
		"retention_policies":  `INSERT INTO retention_policies(tenant_id, retention_seconds) VALUES ($1, 60)`,
		"matter_hold_epochs":  `INSERT INTO matter_hold_epochs(tenant_id, matter_id, epoch) VALUES ($1,$2,0)`,
		"holds":               `INSERT INTO holds(id, tenant_id, matter_id, reason, state, epoch, placed_by, idempotency_key) VALUES ($1,$2,$3,'synthetic reason','pending',1,$4,'rc4a-key')`,
		"hold_custodians":     `INSERT INTO hold_custodians(hold_id, tenant_id, custodian_id) VALUES ($1,$2,$3)`,
		"retention_items":     `INSERT INTO retention_items(tenant_id, turn_id, matter_id, project_id, custodian_id, recorded_at, retention_expires_at) VALUES ($1,$2,$3,$4,$5,now(),now()+interval '1 day')`,
		"tenant_protection":   `INSERT INTO tenant_protection(tenant_id) VALUES ($1)`,
		"hold_version_claims": `INSERT INTO hold_version_claims(tenant_id, hold_id, key, version, state) VALUES ($1,$2,'k','v','pending')`,
		"disposal_plans":      `INSERT INTO disposal_plans(tenant_id, turn_id, key, version) VALUES ($1,$2,'k','v')`,
		"scoped_exports":      `INSERT INTO scoped_exports(id, tenant_id, request_key, project_id, matter_id, requester_id, request_bytes, request_digest, window_start, window_end, reason, snapshot_bytes, snapshot_digest, requester_role, requester_grant_at, state) VALUES ($1,$2,'rc4a-key',$3,$4,$5,$6,$7,now(),now()+interval '1 hour','synthetic reason',$8,$9,'records_officer',now(),'requested')`,
	}
	updates := map[string]string{
		"retention_policies":  `UPDATE retention_policies SET retention_seconds=retention_seconds WHERE false`,
		"matter_hold_epochs":  `UPDATE matter_hold_epochs SET epoch=epoch WHERE false`,
		"holds":               `UPDATE holds SET state=state WHERE false`,
		"hold_custodians":     `UPDATE hold_custodians SET tenant_id=tenant_id WHERE false`,
		"retention_items":     `UPDATE retention_items SET state=state WHERE false`,
		"tenant_protection":   `UPDATE tenant_protection SET protection_epoch=protection_epoch WHERE false`,
		"hold_version_claims": `UPDATE hold_version_claims SET state=state WHERE false`,
		"disposal_plans":      `UPDATE disposal_plans SET disposition=disposition WHERE false`,
		"scoped_exports":      `UPDATE scoped_exports SET state=state WHERE false`,
	}
	insertArgs := map[string][]any{
		"retention_policies":  {u()},
		"matter_hold_epochs":  {u(), u()},
		"holds":               {u(), u(), u(), u()},
		"hold_custodians":     {u(), u(), u()},
		"retention_items":     {u(), u(), u(), u(), u()},
		"tenant_protection":   {u()},
		"hold_version_claims": {u(), u()},
		"disposal_plans":      {u(), u()},
		"scoped_exports":      {u(), u(), u(), u(), u(), []byte{1}, digest, []byte{2}, digest},
	}
	for _, table := range rc4aNineTables {
		args := insertArgs[table]
		if _, err := c.Workspace.Exec(ctx, inserts[table], args...); rc4aCode(err) != "42501" {
			t.Errorf("workspace INSERT on %s: err=%v code=%s, want permission denied (42501)", table, err, rc4aCode(err))
		}
		if _, err := c.Workspace.Exec(ctx, updates[table]); rc4aCode(err) != "42501" {
			t.Errorf("workspace UPDATE on %s: err=%v code=%s, want permission denied (42501)", table, err, rc4aCode(err))
		}
		if _, err := c.Workspace.Exec(ctx, `DELETE FROM `+table+` WHERE false`); rc4aCode(err) != "42501" {
			t.Errorf("workspace DELETE on %s: err=%v code=%s, want permission denied (42501)", table, err, rc4aCode(err))
		}
		if _, err := c.Workspace.Exec(ctx, `TRUNCATE `+table); rc4aCode(err) != "42501" {
			t.Errorf("workspace TRUNCATE on %s: err=%v code=%s, want permission denied (42501)", table, err, rc4aCode(err))
		}
		// Positive control: the workspace login keeps SELECT (D-RC4-3).
		if _, err := c.Workspace.Exec(ctx, `SELECT count(*) FROM `+table); err != nil {
			t.Errorf("workspace SELECT on %s (kept by D-RC4-3): %v", table, err)
		}
	}
}

// AC-04 (database level): the workspace login cannot create or remove
// records_officer / export_reviewer rows in tenant_roles; ordinary roles
// still work through the workspace login.
func TestRC4AWorkspaceCannotWriteRecordsRoles(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	st := &store.Store{DB: owner}
	tenant, err := st.CreateTenant(ctx, "https://rc4a.invalid", "rc4a-tenant", "RC4A")
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, tenant, "rc4a-user", "RC4A user")
	if err != nil {
		t.Fatal(err)
	}
	target, err := st.CreateUser(ctx, tenant, "rc4a-target", "RC4A target")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,'records_officer')`, tenant, target); err != nil {
		t.Fatalf("seed records_officer row: %v", err)
	}
	for _, role := range []string{"records_officer", "export_reviewer", "tenant_admin"} {
		if _, err := c.Workspace.Exec(ctx, `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,$3)`, tenant, user, role); rc4aCode(err) != "42501" {
			t.Errorf("workspace INSERT tenant_roles %s: err=%v code=%s, want 42501", role, err, rc4aCode(err))
		}
	}
	if _, err := c.Workspace.Exec(ctx, `DELETE FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='records_officer'`, tenant, target); rc4aCode(err) != "42501" {
		t.Errorf("workspace DELETE records_officer row: err=%v code=%s, want 42501", err, rc4aCode(err))
	}
	var still int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='records_officer'`, tenant, target).Scan(&still); err != nil || still != 1 {
		t.Errorf("records_officer row after workspace delete attempt: count=%d err=%v, want 1", still, err)
	}
	// UPDATE retargets and the remaining records-role edges are denied too:
	// ordinary->records, records->ordinary, reviewer delete, and an
	// ON CONFLICT DO NOTHING insert (BEFORE INSERT triggers still fire).
	if _, err := owner.Exec(ctx, `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,'operator'),($1,$2,'export_reviewer')`, tenant, target); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"update operator to records_officer": `UPDATE tenant_roles SET role='records_officer' WHERE tenant_id=$1 AND user_id=$2 AND role='operator'`,
		"update records_officer to operator": `UPDATE tenant_roles SET role='operator' WHERE tenant_id=$1 AND user_id=$2 AND role='records_officer'`,
		"delete export_reviewer row":         `DELETE FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='export_reviewer'`,
		"insert records_officer on conflict": `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,'records_officer') ON CONFLICT DO NOTHING`,
	} {
		if _, err := c.Workspace.Exec(ctx, q, tenant, target); rc4aCode(err) != "42501" {
			t.Errorf("workspace %s: err=%v code=%s, want 42501", name, err, rc4aCode(err))
		}
	}
	// pg_temp shadowing must not exempt the caller from the guard: the
	// trigger resolves its table via TG_RELID, never the caller's path.
	schema := owner.Config().ConnConfig.RuntimeParams["search_path"]
	conn, err := c.Workspace.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `CREATE TEMP TABLE tenant_roles(tenant_id uuid, user_id uuid, role text, granted_by uuid, granted_at timestamptz DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	qualified := `"` + schema + `".tenant_roles`
	if _, err := conn.Exec(ctx, `INSERT INTO `+qualified+`(tenant_id, user_id, role) VALUES ($1,$2,'records_officer')`, tenant, user); rc4aCode(err) != "42501" {
		t.Errorf("pg_temp-shadowed insert records_officer: err=%v code=%s, want 42501", err, rc4aCode(err))
	}
	if _, err := conn.Exec(ctx, `DELETE FROM `+qualified+` WHERE tenant_id=$1 AND user_id=$2 AND role='records_officer'`, tenant, target); rc4aCode(err) != "42501" {
		t.Errorf("pg_temp-shadowed delete records_officer: err=%v code=%s, want 42501", err, rc4aCode(err))
	}
	// I84: UPDATE on tenant_roles is revoked from the workspace login
	// outright (even an ordinary row's granted_by), because no serving
	// statement updates tenant_roles; the guard trigger alone no longer
	// carries that boundary.
	if _, err := c.Workspace.Exec(ctx, `UPDATE tenant_roles SET granted_by=$3 WHERE tenant_id=$1 AND user_id=$2 AND role='operator'`, tenant, target, user); rc4aCode(err) != "42501" {
		t.Errorf("workspace UPDATE granted_by on ordinary row: err=%v code=%s, want 42501", err, rc4aCode(err))
	}
	// Positive control: the ordinary (operator) role still works through
	// the workspace login; tenant_admin is privileged since I84 and is
	// asserted refused above.
	for _, role := range []string{"operator"} {
		if _, err := c.Workspace.Exec(ctx, `INSERT INTO tenant_roles(tenant_id, user_id, role) VALUES ($1,$2,$3)`, tenant, user, role); err != nil {
			t.Errorf("workspace INSERT ordinary role %s: %v", role, err)
		}
		if _, err := c.Workspace.Exec(ctx, `DELETE FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role=$3`, tenant, user, role); err != nil {
			t.Errorf("workspace DELETE ordinary role %s: %v", role, err)
		}
	}
}

// AC-02/05 (records login): catalog exactness and startup-check refusals.
func TestRC4ACheckRecordsRuntime(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	if err := records.CheckRecordsRuntime(ctx, c.Records); err != nil {
		t.Fatalf("records login rejected: %v", err)
	}
	// Extra privilege on a records table must be refused.
	if _, err := owner.Exec(ctx, `GRANT TRUNCATE ON holds TO `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err == nil || !strings.Contains(err.Error(), "records") {
		t.Fatalf("extra TRUNCATE not refused clearly: %v", err)
	}
	if _, err := owner.Exec(ctx, `REVOKE TRUNCATE ON holds FROM `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err != nil {
		t.Fatalf("records login rejected after revoke: %v", err)
	}
	// Membership in another app group must be refused.
	if _, err := owner.Exec(ctx, `GRANT charter_workspace_app TO `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err == nil {
		t.Fatal("records login with extra group membership accepted")
	}
	if _, err := owner.Exec(ctx, `REVOKE charter_workspace_app FROM `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	// Reachable SECURITY DEFINER code is refused.
	if _, err := owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) TO `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err == nil {
		t.Fatal("records login with SECURITY DEFINER execution accepted")
	}
	if _, err := owner.Exec(ctx, `REVOKE EXECUTE ON FUNCTION evidence_budget_reserve(uuid,uuid,uuid,text,text,text,text,text,bigint,bigint) FROM `+c.RecordsRole); err != nil {
		t.Fatal(err)
	}
	// A disabled guard trigger is refused.
	if _, err := owner.Exec(ctx, `ALTER TABLE tenant_roles DISABLE TRIGGER tenant_roles_records_guard`); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err == nil {
		t.Fatal("records login with disabled guard trigger accepted")
	}
	if _, err := owner.Exec(ctx, `ALTER TABLE tenant_roles ENABLE TRIGGER tenant_roles_records_guard`); err != nil {
		t.Fatal(err)
	}
	if err := records.CheckRecordsRuntime(ctx, c.Records); err != nil {
		t.Fatalf("records login rejected after re-enable: %v", err)
	}
	// The workspace login is not a records login.
	if err := records.CheckRecordsRuntime(ctx, c.Workspace); err == nil {
		t.Fatal("workspace login accepted as records runtime")
	}
	// Error messages must not leak credentials.
	err := records.CheckRecordsRuntime(ctx, c.Workspace)
	if err != nil && (strings.Contains(err.Error(), "pw-") || strings.Contains(err.Error(), "password")) {
		t.Fatalf("records check error leaks a secret: %v", err)
	}
}
