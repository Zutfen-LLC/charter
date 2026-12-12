package records_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

var glTables = []string{
	"tenant_protected_profile", "matter_inspection_policies", "matter_appointments",
	"inspection_requests", "inspection_grants", "inspection_decisions",
}

func glFirstCol(table string) string {
	if table == "inspection_grants" {
		return "expires_at"
	}
	return "tenant_id"
}

// AC-13 (workspace side): the workspace login holds no privilege on any new
// GL-a table — every verb is permission denied.
func TestInspectionGrantsWorkspaceNoAccess(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	for _, table := range glTables {
		for _, op := range []string{
			`SELECT count(*) FROM ` + table,
			`INSERT INTO ` + table + ` DEFAULT VALUES`,
			`UPDATE ` + table + ` SET ` + glFirstCol(table) + `=` + glFirstCol(table) + ` WHERE false`,
			`DELETE FROM ` + table + ` WHERE false`,
			`TRUNCATE ` + table,
		} {
			if _, err := c.Workspace.Exec(ctx, op); rc4aCode(err) != "42501" {
				t.Errorf("workspace %q on %s: err=%v code=%s, want 42501", op, table, err, rc4aCode(err))
			}
		}
	}
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err != nil {
		t.Fatalf("clean CheckWorkspaceRuntime: %v", err)
	}
	if _, err := owner.Exec(ctx, `GRANT SELECT ON inspection_requests TO charter_workspace_app`); err != nil {
		t.Fatal(err)
	}
	if err := evidence.CheckWorkspaceRuntime(ctx, c.Workspace); err == nil || !strings.Contains(err.Error(), "inspection_requests") {
		t.Fatalf("drifted CheckWorkspaceRuntime err=%v, want inspection_requests refusal", err)
	}
}

type glSeed struct {
	tenant, project, sponsor, owner, reviewer                          string
	policyID, sponsorAppt, ownerAppt, reviewerAppt, requestID, grantID string
	matter, turn                                                       string
}

// seedGL provisions tenant/project/users/policy/appointments and one
// request+grant with the owner pool.
func seedGL(t *testing.T, owner *pgxpool.Pool) glSeed {
	t.Helper()
	ctx := context.Background()
	st := &store.Store{DB: owner}
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := glSeed{}
	s.tenant = must(st.CreateTenant(ctx, "https://gl.invalid", "gl-tenant", "GL"))
	s.sponsor = must(st.CreateUser(ctx, s.tenant, "gl-sponsor", "sponsor"))
	s.owner = must(st.CreateUser(ctx, s.tenant, "gl-owner", "owner"))
	s.reviewer = must(st.CreateUser(ctx, s.tenant, "gl-reviewer", "reviewer"))
	s.project = must(st.CreateProject(ctx, s.tenant, "GL project"))
	if err := owner.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, s.project).Scan(&s.matter); err != nil {
		t.Fatal(err)
	}
	s.turn = rc4aUUID(t, owner)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%v (%s)", err, q)
		}
	}
	exec(`INSERT INTO retention_items(tenant_id, turn_id, matter_id, project_id, custodian_id, recorded_at, retention_expires_at)
		VALUES ($1,$2,$3,$4,$5,now(),now()+interval '1 day')`, s.tenant, s.turn, s.matter, s.project, s.reviewer)
	q1 := func(q string, args ...any) string {
		t.Helper()
		var v string
		if err := owner.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	s.policyID = q1(`INSERT INTO matter_inspection_policies(tenant_id, project_id, max_lifetime_seconds) VALUES ($1,$2,7200) RETURNING id::text`, s.tenant, s.project)
	appt := func(user, kind string) string {
		return q1(`INSERT INTO matter_appointments(tenant_id, project_id, user_id, kind) VALUES ($1,$2,$3,$4) RETURNING id::text`, s.tenant, s.project, user, kind)
	}
	s.sponsorAppt = appt(s.sponsor, "sponsor")
	s.ownerAppt = appt(s.owner, "owner")
	s.reviewerAppt = appt(s.reviewer, "reviewer")
	s.requestID = q1(`INSERT INTO inspection_requests
		(tenant_id, project_id, matter_id, sponsor_id, reviewer_id, turn_ids, purpose, lifetime_seconds,
		 intent_digest, sponsor_appointment_id, reviewer_appointment_id, sponsor_authority_generation,
		 reviewer_authority_generation, policy_id)
		VALUES ($1,$2,$3,$4,$5,$6,'acl fixture',3600,$7,$8,$9,0,0,$10) RETURNING id::text`,
		s.tenant, s.project, s.matter, s.sponsor, s.reviewer, []string{s.turn}, make([]byte, 32),
		s.sponsorAppt, s.reviewerAppt, s.policyID)
	s.grantID = q1(`INSERT INTO inspection_grants
		(request_id, approver_id, approver_appointment_id, approver_authority_generation, approved_at, expires_at)
		VALUES ($1,$2,$3,0,clock_timestamp(),clock_timestamp()+interval '1 hour') RETURNING id::text`,
		s.requestID, s.owner, s.ownerAppt)
	return s
}

// AC-13 (records side) + AC-02: the records login appends requests, grants
// and decisions, revokes once, and nothing more.
func TestInspectionGrantsRecordsACLBoundaries(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	s := seedGL(t, owner)
	rec := c.Records
	want42501 := func(name, q string, args ...any) {
		t.Helper()
		if _, err := rec.Exec(ctx, q, args...); rc4aCode(err) != "42501" {
			t.Errorf("%s: err=%v code=%s, want 42501", name, err, rc4aCode(err))
		}
	}
	// Positive controls: decision append and the one revocation.
	if _, err := rec.Exec(ctx, `INSERT INTO inspection_decisions(tenant_id, actor_id, operation, outcome, reason_class)
		VALUES ($1,$2,'revoke','allow','ok')`, s.tenant, s.owner); err != nil {
		t.Fatalf("records decision append: %v", err)
	}
	if _, err := rec.Exec(ctx, `UPDATE inspection_grants SET revoked_at=clock_timestamp(), revoked_by=$1 WHERE id=$2`, s.owner, s.grantID); err != nil {
		t.Fatalf("records first revocation: %v", err)
	}
	want42501("second revocation", `UPDATE inspection_grants SET revoked_at=clock_timestamp(), revoked_by=$1 WHERE id=$2`, s.owner, s.grantID)
	want42501("grant expires_at edit", `UPDATE inspection_grants SET expires_at=expires_at WHERE id=$1`, s.grantID)
	want42501("request edit", `UPDATE inspection_requests SET purpose='x' WHERE id=$1`, s.requestID)
	want42501("request delete", `DELETE FROM inspection_requests WHERE id=$1`, s.requestID)
	want42501("decision update", `UPDATE inspection_decisions SET outcome='deny' WHERE tenant_id=$1`, s.tenant)
	want42501("decision delete", `DELETE FROM inspection_decisions WHERE tenant_id=$1`, s.tenant)
	want42501("decision truncate", `TRUNCATE inspection_decisions`)
	want42501("policy insert", `INSERT INTO matter_inspection_policies(tenant_id, project_id, max_lifetime_seconds) VALUES ($1,$2,60)`, s.tenant, s.project)
	want42501("policy end", `UPDATE matter_inspection_policies SET ended_at=clock_timestamp() WHERE id=$1`, s.policyID)
	want42501("appointment insert", `INSERT INTO matter_appointments(tenant_id, project_id, user_id, kind) VALUES ($1,$2,$3,'owner')`, s.tenant, s.project, s.sponsor)
	want42501("profile insert", `INSERT INTO tenant_protected_profile(tenant_id, enabled_by) VALUES ($1,$2)`, s.tenant, s.owner)
	// Reads the service needs all work.
	for _, q := range []string{
		`SELECT count(*) FROM tenant_protected_profile`,
		`SELECT count(*) FROM matter_inspection_policies`,
		`SELECT count(*) FROM matter_appointments`,
		`SELECT count(*) FROM inspection_requests WHERE id=$1`,
		`SELECT count(*) FROM inspection_grants WHERE id=$1`,
		`SELECT count(*) FROM inspection_decisions WHERE tenant_id=$1`,
	} {
		args := []any{}
		if strings.Contains(q, "$1") {
			if strings.Contains(q, "inspection_decisions") {
				args = []any{s.tenant}
			} else if strings.Contains(q, "inspection_grants") {
				args = []any{s.grantID}
			} else {
				args = []any{s.requestID}
			}
		}
		if _, err := rec.Exec(ctx, q, args...); err != nil {
			t.Errorf("records read %q: %v", q, err)
		}
	}
	// Startup accepts the exact documented ACL.
	if err := records.CheckRecordsRuntime(ctx, c.Records); err != nil {
		t.Fatalf("clean CheckRecordsRuntime: %v", err)
	}
}

// AC-02/AC-13 startup drift: extra ACL, disabled trigger, SECURITY DEFINER
// trigger function each refuse startup naming the problem (no secrets).
func TestInspectionGrantsStartupDriftRefused(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want string
	}{
		{"extra ACL", `GRANT UPDATE ON inspection_decisions TO charter_records_app`, "inspection_decisions"},
		{"disabled trigger", `ALTER TABLE inspection_requests DISABLE TRIGGER inspection_requests_guard`, "inspection_requests_guard"},
		{"security definer", `ALTER FUNCTION inspection_grants_guard() SECURITY DEFINER`, "inspection_grants_guard"},
		{"missing trigger", `DROP TRIGGER inspection_decisions_guard ON inspection_decisions`, "inspection_decisions_guard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			owner := testdb.New(t)
			c := testdb.Runtime(t, owner)
			ctx := context.Background()
			if err := records.CheckRecordsRuntime(ctx, c.Records); err != nil {
				t.Fatalf("clean CheckRecordsRuntime: %v", err)
			}
			if _, err := owner.Exec(ctx, tc.sql); err != nil {
				t.Fatal(err)
			}
			err := records.CheckRecordsRuntime(ctx, c.Records)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("drifted CheckRecordsRuntime err=%v, want %q named", err, tc.want)
			}
		})
	}
}

// AC-02 trigger half is covered by drift cases above; this pins the
// authority_generation trigger through the workspace disable path (#84).
func TestInspectionAuthorityGenerationTrigger(t *testing.T) {
	owner := testdb.New(t)
	c := testdb.Runtime(t, owner)
	ctx := context.Background()
	st := &store.Store{DB: owner}
	tenant, err := st.CreateTenant(ctx, "https://gl-gen.invalid", "gl-gen", "GEN")
	if err != nil {
		t.Fatal(err)
	}
	user, err := st.CreateUser(ctx, tenant, "gen-user", "GEN user")
	if err != nil {
		t.Fatal(err)
	}
	gen := func() int64 {
		var g int64
		if err := owner.QueryRow(ctx, `SELECT authority_generation FROM users WHERE id=$1`, user).Scan(&g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := gen(); g != 0 {
		t.Fatalf("initial generation=%d want 0", g)
	}
	// Workspace disable path (UPDATE(disabled_at) only) increments.
	if _, err := c.Workspace.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 1 {
		t.Fatalf("after workspace disable generation=%d want 1", g)
	}
	// Owner re-enable does not increment; next disable does.
	if _, err := owner.Exec(ctx, `UPDATE users SET disabled_at=NULL WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 1 {
		t.Fatalf("after re-enable generation=%d want 1", g)
	}
	if _, err := c.Workspace.Exec(ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 2 {
		t.Fatalf("after second disable generation=%d want 2", g)
	}
}
