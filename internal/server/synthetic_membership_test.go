package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const membershipBase = "/v1/synthetic/membership/"

type membershipHTTP struct {
	e                                                                                *env
	ctx                                                                              context.Context
	records, identity                                                                *pgxpool.Pool
	service                                                                          *records.Service
	fixture                                                                          *inspectionStorageFixture
	h, foreign                                                                       http.Handler
	matter, otherMatter, foreignProject, foreignMatter, foreignOwner, foreignSubject string
}

func newMembershipHTTP(t *testing.T) *membershipHTTP {
	t.Helper()
	e := newEnv(t)
	ctx := context.Background()
	f := &membershipHTTP{e: e, ctx: ctx}
	f.records, f.identity = testdb.SyntheticRuntime(t, e.st.DB)
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	f.foreignProject = must(e.st.CreateProject(ctx, e.otherTen, "Fictional B matter"))
	f.foreignOwner = must(e.st.CreateUser(ctx, e.otherTen, "sub-owner", "Fictional B records owner"))
	f.foreignSubject = must(e.st.CreateUser(ctx, e.otherTen, "sub-subject", "Fictional B member"))
	for _, p := range []struct {
		id  string
		dst *string
	}{{e.p1, &f.matter}, {e.p2, &f.otherMatter}, {f.foreignProject, &f.foreignMatter}} {
		if err := e.st.DB.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, p.id).Scan(p.dst); err != nil {
			t.Fatal(err)
		}
	}
	turn := evidence.NewUUID()
	f.exec(t, `INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
 VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$4::uuid,$5::uuid,$6::uuid],ARRAY[$7::uuid],90),
       ($8,$9,$10,ARRAY[$11::uuid],ARRAY[$12::uuid],ARRAY[]::uuid[],30)`, e.tenant, e.p1, f.matter, e.users["carol"], e.users["alice"], e.users["erin"], e.users["bob"], e.otherTen, f.foreignProject, f.foreignMatter, e.users["zed"], f.foreignOwner)
	f.exec(t, `INSERT INTO identities(tenant_id,subject,user_id) VALUES($1,'sub-carol-alias',$2),($1,'sub-alice-alias',$3)`, e.tenant, e.users["carol"], e.users["alice"])
	f.exec(t, `INSERT INTO synthetic_membership_documents(tenant_id,project_id,matter_id,title,body)
 VALUES($1,$2,$3,'fixture title','protected fixture body'),($4,$5,$6,'B fixture','B fixture text')`, e.tenant, e.p1, f.matter, e.otherTen, f.foreignProject, f.foreignMatter)
	f.exec(t, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, e.tenant, f.matter, e.users["dave"])
	f.exec(t, `INSERT INTO synthetic_inspection_policy_revisions(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
 VALUES($1,$2,$3,1,0,$4,ARRAY[$5::uuid],ARRAY[$6::uuid],120,'records_desk')`, e.tenant, f.matter, e.p1, e.users["carol"], e.users["erin"], e.users["alice"])
	f.exec(t, `UPDATE instance SET deployment_mode='pp10-synthetic-membership';
 GRANT SELECT ON synthetic_membership_policies, synthetic_membership_documents, synthetic_membership_requests, synthetic_membership_grants TO charter_synthetic_inspection;
 GRANT INSERT ON synthetic_membership_requests, synthetic_membership_grants, synthetic_membership_audit TO charter_synthetic_inspection;
 GRANT UPDATE (revoked_at) ON synthetic_membership_grants TO charter_synthetic_inspection;
 GRANT USAGE ON SEQUENCE synthetic_membership_audit_id_seq TO charter_synthetic_inspection`)
	f.fixture = &inspectionStorageFixture{turn: evidence.TurnIdentity{TenantID: e.tenant, ProjectID: e.p1, MatterID: f.matter, CustodianID: e.users["alice"], TurnID: turn, RecordedAt: time.Now().Add(-time.Hour)}, ref: evidence.VersionRef{Key: "membership-hold-fixture", Version: "v1"}, deadline: time.Now().Add(15 * time.Minute)}
	f.service = &records.Service{Store: &records.Store{DB: f.records}, Backend: f.fixture, Storage: f.fixture, Retained: true, Logf: func(string, ...any) {}}
	h, err := NewSyntheticInspection(ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	f.h = h
	v, err := oidc.NewVerifier(oidc.Config{Issuer: e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: e.idp.Scope,
		Keys: &oidc.JWKSFetcher{URL: e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	f.foreign, err = NewSyntheticInspection(ctx, v, f.identity, f.service, f.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *membershipHTTP) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.e.st.DB.Exec(f.ctx, q, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *membershipHTTP) send(ctx context.Context, actor, method, path, body string) *httptest.ResponseRecorder {
	h, tenant := f.h, idpTenant
	if a, ok := strings.CutPrefix(actor, "B:"); ok {
		actor, h, tenant = a, f.foreign, "tenant-b"
	}
	req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	if actor != "" {
		req.Header.Set("Authorization", "Bearer "+f.e.idp.Mint(syntheticidp.Claims{Subject: "sub-" + actor, Tenant: tenant}))
	}
	req.Header.Set("Idempotency-Key", "membership-hold")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func (f *membershipHTTP) call(t *testing.T, actor, method, path, body string, status int) string {
	t.Helper()
	rec := f.send(f.ctx, actor, method, path, body)
	if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s status=%d want=%d: %s", method, path, rec.Code, status, rec.Body.String())
	}
	return rec.Body.String()
}

func TestSyntheticProtectedMembershipHTTP(t *testing.T) {
	ordinary := newEnv(t)
	ordinary.want("carol", "PUT", "/v1/projects/"+ordinary.p1+"/members/"+ordinary.users["bob"], 204)
	ordinary.want("bob", "GET", "/v1/artifacts/"+ordinary.a1, 200)
	ordinary.want("bob", "POST", membershipBase+"requests", 404)
	f := newMembershipHTTP(t)
	e, matter, otherMatter := f.e, f.matter, f.otherMatter
	call := func(actor, method, path, body string, status int) string {
		t.Helper()
		return f.call(t, actor, method, path, body, status)
	}
	exec := func(q string, args ...any) { t.Helper(); f.exec(t, q, args...) }
	const read = "read"
	const summary = "summary"
	intent := func(project, m, subject, op string) string {
		return fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"subject_id":%q,"operation":%q,"purpose":"synthetic review","lifetime_seconds":60}`, project, m, subject, op)
	}
	proposal := func(op string) map[string]string {
		t.Helper()
		var r map[string]string
		if err := json.Unmarshal([]byte(call("carol", "POST", membershipBase+"requests", intent(e.p1, matter, strings.ToUpper(e.users["alice"]), op), 201)), &r); err != nil || r["request_id"] == "" || r["intent_digest"] == "" {
			t.Fatalf("bad proposal receipt: %v", err)
		}
		return r
	}
	approval := func(actor string, r map[string]string, digest string, status int) string {
		t.Helper()
		raw := call(actor, "POST", membershipBase+"requests/"+r["request_id"]+"/approve", fmt.Sprintf(`{"intent_digest":%q}`, digest), status)
		if status != 201 {
			return raw
		}
		var g map[string]string
		if err := json.Unmarshal([]byte(raw), &g); err != nil || g["grant_id"] == "" {
			t.Fatalf("bad grant receipt: %v", err)
		}
		return g["grant_id"]
	}
	access := func(g, op string) string { return membershipBase + "projects/" + e.p1 + "/grants/" + g + "/" + op }
	missing := call("alice", "GET", access(evidence.NewUUID(), read), "", 404)
	r := proposal(read)
	if before := call("alice", "GET", access(r["request_id"], read), "", 404); before != missing {
		t.Fatal("pending request leaks")
	}
	if err := e.st.SeedRole(f.ctx, e.tenant, e.users["bob"], store.RoleTenantAdmin); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"carol", "carol-alias", "alice", "alice-alias", "frank", "bob", "B:owner"} {
		if approval(actor, r, r["intent_digest"], 404) != missing {
			t.Fatal("denial discloses identifiers")
		}
	}
	if approval("erin", r, strings.Repeat("0", 64), 404) != missing {
		t.Fatal("changed intent discloses identifiers")
	}
	call("carol", "POST", membershipBase+"requests", intent(e.p2, otherMatter, e.users["alice"], read), 404)
	exec(`INSERT INTO synthetic_membership_policies(tenant_id,project_id,matter_id,sponsors,owners,revokers,max_seconds)
	VALUES($1,$2,$3,ARRAY[$4::uuid],ARRAY[$5::uuid,$6::uuid],ARRAY[]::uuid[],90)`, e.tenant, e.p2, otherMatter, e.users["carol"], e.users["erin"], f.foreignOwner)
	call("carol", "POST", membershipBase+"requests", intent(e.p2, otherMatter, e.users["alice"], read), 404)
	call("carol", "POST", membershipBase+"requests", intent(e.p1, otherMatter, e.users["alice"], read), 404)
	call("carol", "POST", membershipBase+"requests", intent(e.p1, matter, e.users["zed"], read), 404)
	call("carol", "POST", membershipBase+"requests", intent(e.p1, matter, e.users["alice"], "export"), 404)
	grant := approval("erin", r, r["intent_digest"], 201)
	if replay := approval("erin", r, r["intent_digest"], 201); replay != grant {
		t.Fatal("approval replay minted another grant")
	}
	if !strings.Contains(call("alice", "GET", access(grant, read), "", 200), "protected fixture body") {
		t.Fatal("eligible read did not return fixture bytes")
	}
	for _, actor := range []string{"carol", "erin", "dave", "bob"} {
		call(actor, "GET", access(grant, read), "", 404)
	}
	call("alice", "GET", access(grant, summary), "", 404)
	revoke := membershipBase + "grants/" + grant + "/revoke"
	call("frank", "POST", revoke, "", 404)
	s := proposal(summary)
	summaryGrant := approval("erin", s, s["intent_digest"], 201)
	if raw := call("alice", "GET", access(summaryGrant, summary), "", 200); strings.Contains(raw, "protected fixture body") || !strings.Contains(raw, "fixture title") {
		t.Fatal("summary widened its projection")
	}
	call("alice", "GET", access(summaryGrant, read), "", 404)
	call("erin", "POST", revoke, "", 204)
	call("erin", "POST", revoke, "", 204)
	call("alice", "GET", access(grant, read), "", 404)
	call("alice", "GET", access(summaryGrant, summary), "", 200)
	next := proposal(read)
	fresh := approval("erin", next, next["intent_digest"], 201)
	if fresh == grant {
		t.Fatal("revoked grant reused")
	}
	call("alice", "GET", access(fresh, read), "", 200)
	call("alice", "GET", access(grant, read), "", 404)
	exec(`UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, e.users["alice"])
	call("alice", "GET", access(fresh, read), "", http.StatusForbidden)
	exec(`UPDATE users SET disabled_at=NULL WHERE id=$1`, e.users["alice"])
	call("alice", "GET", access(fresh, read), "", 404)
	call("alice", "GET", access(summaryGrant, summary), "", 404)
	again := proposal(read)
	current := approval("erin", again, again["intent_digest"], 201)
	call("alice", "GET", access(current, read), "", 200)
	call("bob", "POST", membershipBase+"grants/"+current+"/revoke", "", 204)
	call("alice", "GET", access(current, read), "", 404)
}

func decodeMembership[T any](t *testing.T, raw string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func makeMembershipIntent(project, matter, subject string, seconds int64) string {
	return fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"subject_id":%q,"operation":"read","purpose":"fixture","lifetime_seconds":%d}`, project, matter, subject, seconds)
}

func (f *membershipHTTP) propose(t *testing.T) records.SyntheticMembershipRequest {
	t.Helper()
	return decodeMembership[records.SyntheticMembershipRequest](t, f.call(t, "carol", "POST", membershipBase+"requests", makeMembershipIntent(f.e.p1, f.matter, f.e.users["alice"], 60), 201))
}

func approveMembershipRequest(r records.SyntheticMembershipRequest) (string, string) {
	return membershipBase + "requests/" + r.ID + "/approve", fmt.Sprintf(`{"intent_digest":%q}`, r.Digest)
}

func (f *membershipHTTP) grant(t *testing.T, r records.SyntheticMembershipRequest) records.SyntheticMembershipGrant {
	t.Helper()
	path, body := approveMembershipRequest(r)
	return decodeMembership[records.SyntheticMembershipGrant](t, f.call(t, "erin", "POST", path, body, 201))
}

func membershipReadPath(project, grant string) string {
	return membershipBase + "projects/" + project + "/grants/" + grant + "/read"
}
func membershipRevokePath(grant string) string { return membershipBase + "grants/" + grant + "/revoke" }

func TestSyntheticProtectedMembershipTenantAndPersistence(t *testing.T) {
	f := newMembershipHTTP(t)
	e := f.e
	legacy := testdb.Runtime(t, e.st.DB)
	request := f.propose(t)
	grant := f.grant(t, request)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO synthetic_membership_requests (tenant_id,project_id,matter_id,proposer_id,proposer_epoch,subject_id,subject_epoch,mapping_epoch,operation,purpose,lifetime_seconds,intent_digest) VALUES($1,$2,$3,$4,0,$5,0,0,'read','fixture',60,decode($6,'hex'))`, []any{e.tenant, e.p1, f.matter, e.users["carol"], e.users["alice"], request.Digest}},
		{`INSERT INTO synthetic_membership_grants(tenant_id,request_id,proposer_id,subject_id,approver_id,approver_epoch,approved_at,expires_at) VALUES($1,$2,$3,$4,$5,0,clock_timestamp(),clock_timestamp()+interval '1 minute')`, []any{e.tenant, request.ID, e.users["carol"], e.users["alice"], e.users["erin"]}},
		{`UPDATE synthetic_membership_requests SET operation='summary' WHERE id=$1`, []any{request.ID}},
		{`UPDATE synthetic_membership_grants SET approver_id=$2 WHERE id=$1`, []any{grant.ID, e.users["bob"]}},
		{`UPDATE synthetic_membership_grants SET revoked_at=NULL WHERE id=$1`, []any{grant.ID}},
		{`UPDATE synthetic_membership_policies SET owners=ARRAY[$2::uuid] WHERE project_id=$1`, []any{e.p1, e.users["bob"]}},
		{`INSERT INTO project_members(project_id,tenant_id,user_id) VALUES($1,$2,$3)`, []any{e.p1, e.tenant, e.users["bob"]}},
		{`SELECT title,body FROM synthetic_membership_documents WHERE project_id=$1`, []any{e.p1}},
	} {
		for _, login := range []*pgxpool.Pool{legacy.Workspace, legacy.Evidence, f.identity} {
			_, err := login.Exec(f.ctx, q.sql, q.args...)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Fatalf("expected real credential refusal for %s: %v", q.sql, err)
			}
		}
	}
	f.call(t, "erin", "POST", membershipRevokePath(grant.ID), "", 204)
	if _, err := f.records.Exec(f.ctx, `UPDATE synthetic_membership_grants SET revoked_at=NULL WHERE id=$1`, grant.ID); err == nil {
		t.Fatal("revocation is reversible under direct serving SQL")
	}
	f.call(t, "alice", "GET", membershipReadPath(e.p1, grant.ID), "", 404)
	for _, mode := range []struct{ actor, method, path string }{
		{"B:owner", "POST", membershipRevokePath(grant.ID)},
		{"B:subject", "GET", membershipReadPath(e.p1, grant.ID)},
		{"", "GET", membershipReadPath(e.p1, grant.ID)},
	} {
		want := 404
		if mode.actor == "" {
			want = 401
		}
		f.call(t, mode.actor, mode.method, mode.path, "", want)
	}
	f.call(t, "carol", "POST", membershipBase+"requests", makeMembershipIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, 30), 404)
	path := membershipBase + "requests"
	f.call(t, "B:zed", "POST", path, makeMembershipIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, 31), 404)
	b := decodeMembership[records.SyntheticMembershipRequest](t, f.call(t, "B:zed", "POST", path, makeMembershipIntent(f.foreignProject, f.foreignMatter, f.foreignSubject, 30), 201))
	p, body := approveMembershipRequest(b)
	f.call(t, "erin", "POST", p, body, 404)
	bg := decodeMembership[records.SyntheticMembershipGrant](t, f.call(t, "B:owner", "POST", p, body, 201))
	if doc := f.call(t, "B:subject", "GET", membershipReadPath(f.foreignProject, bg.ID), "", 200); !strings.Contains(doc, "B fixture text") || strings.Contains(doc, "protected fixture body") {
		t.Fatal("foreign fixture bytes mismatched")
	}
	f.call(t, "B:subject", "GET", membershipReadPath(e.p1, bg.ID), "", 404)
	var elapsed int64
	if err := e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch from expires_at-approved_at)::bigint FROM synthetic_membership_grants WHERE id=$1 AND tenant_id=$2`, bg.ID, e.otherTen).Scan(&elapsed); err != nil || elapsed != 30 {
		t.Fatalf("organization B lifetime not applied: %d %v", elapsed, err)
	}
	f.exec(t, `GRANT UPDATE ON synthetic_membership_requests TO charter_synthetic_inspection`)
	if h, err := NewSyntheticInspection(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback); h != nil || !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatal("overprivileged synthetic membership login accepted")
	}
	f.exec(t, `REVOKE UPDATE ON synthetic_membership_requests FROM charter_synthetic_inspection`)
	if h, err := NewSyntheticInspection(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback); h == nil || err != nil {
		t.Fatal("confined membership login did not restart")
	}
}

func TestSyntheticProtectedMembershipRequiredAudit(t *testing.T) {
	f := newMembershipHTTP(t)
	var requests, grants, audits int
	count := func() (int, int, int) {
		t.Helper()
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM synthetic_membership_requests),(SELECT count(*) FROM synthetic_membership_grants),(SELECT count(*) FROM synthetic_membership_audit)`).Scan(&requests, &grants, &audits); err != nil {
			t.Fatal(err)
		}
		return requests, grants, audits
	}
	assert := func(r, g, a int) {
		t.Helper()
		if x, y, z := count(); x != r || y != g || z != a {
			t.Fatalf("unexpected request/grant/audit counts %d/%d/%d want %d/%d/%d", x, y, z, r, g, a)
		}
	}
	const unavailable = "{\"error\":\"unavailable\"}\n"
	check := func(actor, method, path, body string) {
		t.Helper()
		if got := f.call(t, actor, method, path, body, 503); got != unavailable {
			t.Fatal("audit failure was not sanitized")
		}
	}
	f.exec(t, `CREATE FUNCTION membership_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
	CREATE TRIGGER membership_audit_fault BEFORE INSERT ON synthetic_membership_audit FOR EACH ROW EXECUTE FUNCTION membership_audit_fault()`)
	check("carol", "POST", membershipBase+"requests", makeMembershipIntent(f.e.p1, f.matter, f.e.users["alice"], 60))
	assert(0, 0, 0)
	f.exec(t, `DROP TRIGGER membership_audit_fault ON synthetic_membership_audit`)
	r := f.propose(t)
	f.exec(t, `CREATE OR REPLACE FUNCTION membership_audit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private fault canary'; END $$;
	CREATE CONSTRAINT TRIGGER membership_audit_fault AFTER INSERT ON synthetic_membership_audit DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION membership_audit_fault()`)
	path, body := approveMembershipRequest(r)
	check("erin", "POST", path, body)
	assert(1, 0, 1)
	f.exec(t, `DROP TRIGGER membership_audit_fault ON synthetic_membership_audit`)
	g := f.grant(t, r)
	read := membershipReadPath(f.e.p1, g.ID)
	f.exec(t, `CREATE TRIGGER membership_audit_fault BEFORE INSERT ON synthetic_membership_audit FOR EACH ROW EXECUTE FUNCTION membership_audit_fault()`)
	check("alice", "GET", read, "")
	check("erin", "POST", membershipRevokePath(g.ID), "")
	assert(1, 1, 2)
	f.exec(t, `DROP TRIGGER membership_audit_fault ON synthetic_membership_audit`)
	f.call(t, "alice", "GET", read, "", 200)
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3 AND actor_id=$4 AND action='use' AND outcome='allow' AND request_id=$5 AND grant_id=$6 AND encode(intent_digest,'hex')=$7`, f.e.tenant, f.e.p1, f.matter, f.e.users["alice"], r.ID, g.ID, r.Digest).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("committed allow attribution: %d %v", audits, err)
	}
}

func TestSyntheticProtectedMembershipRevocationOrder(t *testing.T) {
	for _, first := range []string{"use", "revoke"} {
		t.Run(first+"-first", func(t *testing.T) {
			f := newMembershipHTTP(t)
			g := f.grant(t, f.propose(t))
			ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
			defer cancel()
			f.exec(t, `CREATE FUNCTION park_membership_audit() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN IF NEW.action=TG_ARGV[0] AND NEW.outcome='allow' THEN PERFORM pg_advisory_xact_lock(6716,hashtext(current_schema())); END IF; RETURN NEW; END $$;
				CREATE TRIGGER park_membership_audit BEFORE INSERT ON synthetic_membership_audit FOR EACH ROW EXECUTE FUNCTION park_membership_audit('`+first+`')`)
			blocker, err := f.e.st.DB.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var blockerPID int32
			defer func() { _ = blocker.Rollback(context.Background()) }()
			if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(6716,hashtext(current_schema()))`).Scan(&blockerPID); err != nil {
				t.Fatal(err)
			}
			start := func(action string) <-chan *httptest.ResponseRecorder {
				ch := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					if action == "use" {
						ch <- f.send(ctx, "alice", "GET", membershipReadPath(f.e.p1, g.ID), "")
					} else {
						ch <- f.send(ctx, "erin", "POST", membershipRevokePath(g.ID), "")
					}
				}()
				return ch
			}
			wait := func(holder int32, pattern string) int32 {
				t.Helper()
				for ctx.Err() == nil {
					var pid int32
					err := f.e.st.DB.QueryRow(ctx, `SELECT coalesce(max(pid),0) FROM pg_stat_activity WHERE usename=$1 AND query LIKE $2 AND wait_event_type='Lock' AND $3=ANY(pg_blocking_pids(pid))`, f.records.Config().ConnConfig.User, pattern, holder).Scan(&pid)
					if err != nil {
						t.Fatal(err)
					}
					if pid != 0 {
						return pid
					}
					time.Sleep(5 * time.Millisecond)
				}
				t.Fatalf("did not observe PostgreSQL blocker %d for %s", holder, pattern)
				return 0
			}
			a := start(first)
			pid := wait(blockerPID, "INSERT INTO synthetic_membership_audit%")
			second := "use"
			if first == "use" {
				second = "revoke"
			}
			b := start(second)
			wait(pid, "%FOR NO KEY UPDATE%")
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			ra, rb := <-a, <-b
			wantOrder := "use:allow,revoke:allow"
			if first == "use" {
				if ra.Code != 200 || !strings.Contains(ra.Body.String(), "protected fixture body") || rb.Code != 204 {
					t.Fatal("use-first crossed boundary incorrectly")
				}
			} else {
				wantOrder = "revoke:allow,use:deny"
				if ra.Code != 204 || rb.Code != 404 || rb.Body.String() != "{\"error\":\"not found\"}\n" {
					t.Fatal("revoke-first released content")
				}
			}
			var order string
			if err := f.e.st.DB.QueryRow(ctx, `SELECT string_agg(action||':'||outcome,',' ORDER BY id) FROM synthetic_membership_audit WHERE tenant_id=$1 AND action IN ('use','revoke')`, f.e.tenant).Scan(&order); err != nil || order != wantOrder {
				t.Fatalf("decision order %q, want %q: %v", order, wantOrder, err)
			}
			f.call(t, "alice", "GET", membershipReadPath(f.e.p1, g.ID), "", 404)
		})
	}
}
