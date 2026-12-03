package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSyntheticProtectedReadsLifecycleAuthority(t *testing.T) {
	f := newReadsHTTP(t)
	e := f.e
	request := func(projection string, lifetime int) records.SyntheticReadRequest {
		t.Helper()
		return readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], projection, lifetime)
	}
	for _, projection := range []string{"lifecycle", "audit"} {
		r := request(projection, 60)
		g := readApprove(t, f, "erin", r)
		other := readApprove(t, f, "erin", request(projection, 60))
		page := readPagePath(g, projection, e.p1, f.matter, "")
		f.call(t, "carol", "POST", readRevokePath(g), "", 404)
		f.call(t, "frank", "POST", readRevokePath(g), "", 404)
		f.call(t, "bob", "POST", readRevokePath(g), "", 404)
		f.call(t, "alice", "GET", page, "", 200)
		f.exec(t, `INSERT INTO tenant_roles(tenant_id,user_id,role) VALUES ($1,$2,'tenant_admin')`, e.tenant, e.users["bob"])
		f.call(t, "bob", "POST", readRevokePath(g), "", 204)
		f.exec(t, `DELETE FROM tenant_roles WHERE tenant_id=$1 AND user_id=$2 AND role='tenant_admin'`, e.tenant, e.users["bob"])
		for _, actor := range []string{"alice", "B:subject"} {
			f.call(t, actor, "GET", page, "", 404)
		}
		path, body := readApprovePath(r)
		f.call(t, "erin", "POST", path, body, 404)
		f.call(t, "alice", "GET", readPagePath(other, projection, e.p1, f.matter, ""), "", 200)
		fresh := readApprove(t, f, "erin", request(projection, 60))
		f.call(t, "alice", "GET", readPagePath(fresh, projection, e.p1, f.matter, ""), "", 200)
		f.call(t, "alice", "GET", page, "", 404)
		expiring := request(projection, 1)
		short := readApprove(t, f, "erin", expiring)
		f.exec(t, `SELECT pg_sleep_until($1::timestamptz)`, short.ExpiresAt)
		f.call(t, "alice", "GET", readPagePath(short, projection, e.p1, f.matter, ""), "", 404)
		path, body = readApprovePath(expiring)
		f.call(t, "erin", "POST", path, body, 404)
		for _, actor := range []string{"dave", "alice", "erin"} {
			stale := readApprove(t, f, "erin", request(projection, 60))
			f.exec(t, `UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, e.users[actor])
			f.exec(t, `UPDATE users SET disabled_at=NULL WHERE id=$1`, e.users[actor])
			f.call(t, "alice", "GET", readPagePath(stale, projection, e.p1, f.matter, ""), "", 404)
		}
		stale := readApprove(t, f, "erin", request(projection, 60))
		f.exec(t, `UPDATE projects SET matter_id=$2 WHERE id=$1`, e.p1, evidence.NewUUID())
		f.exec(t, `UPDATE projects SET matter_id=$2 WHERE id=$1`, e.p1, f.matter)
		f.call(t, "alice", "GET", readPagePath(stale, projection, e.p1, f.matter, ""), "", 404)
	}
}

func TestSyntheticProtectedReadsRequiredAudit(t *testing.T) {
	f := newReadsHTTP(t)
	e := f.e
	// Real predecessor writes produce a hold and an inspection decision, so
	// fault controls exercise otherwise nonempty, releasable projections.
	hold := f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"fixture only"}`, f.matter), 200)
	holdID := decodeMembership[map[string]string](t, hold)["hold_id"]
	selection := fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"fixture inspection"}`,
		e.p1, f.matter, f.fixture.turn.TurnID, holdID, e.users["alice"])
	const inspection = "/v1/synthetic/inspection/"
	ir := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", inspection+"requests", selection, 201))
	ig := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", inspection+"requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	for _, projection := range []string{"lifecycle", "audit"} {
		r := readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], projection, 60)
		g := readApprove(t, f, "erin", r)
		page := readPagePath(g, projection, e.p1, f.matter, "")
		auditCount := func() int {
			t.Helper()
			var n int
			if err := e.st.DB.QueryRow(f.ctx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND projection=$2`, e.tenant, projection).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		start := auditCount()
		for _, fault := range []string{"suppressed", "insert", "commit"} {
			body := "RETURN NULL;"
			if fault != "suppressed" {
				body = "RAISE EXCEPTION 'private audit fault';"
			}
			f.exec(t, `CREATE OR REPLACE FUNCTION fault_read_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+body+` END $$`)
			if fault == "commit" {
				f.exec(t, `CREATE CONSTRAINT TRIGGER fault_read_audit AFTER INSERT ON synthetic_read_decisions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fault_read_audit()`)
			} else {
				f.exec(t, `CREATE TRIGGER fault_read_audit BEFORE INSERT ON synthetic_read_decisions FOR EACH ROW EXECUTE FUNCTION fault_read_audit()`)
			}
			if got := f.call(t, "alice", "GET", page, "", 503); got != "{\"error\":\"unavailable\"}\n" || auditCount() != start {
				t.Fatalf("%s %s yielded output or committed a row", projection, fault)
			}
			f.exec(t, `DROP TRIGGER fault_read_audit ON synthetic_read_decisions`)
		}
		if out := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", "GET", page, "", 200)); out.Count == 0 {
			t.Fatal("audit fault controlled an empty projection")
		}
		var matches int
		err := e.st.DB.QueryRow(f.ctx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3 AND actor_id=$4
 AND projection=$5 AND request_id=$6 AND grant_id=$7 AND encode(intent_digest,'hex')=$8 AND action='read' AND outcome='allow'`,
			e.tenant, e.p1, f.matter, e.users["alice"], projection, r.ID, g.ID, r.Digest).Scan(&matches)
		if err != nil || matches != 1 || auditCount() != start+1 {
			t.Fatalf("durable read attribution did not match: %d %v", matches, err)
		}
		f.call(t, "erin", "POST", readRevokePath(g), "", 204)
		f.call(t, "alice", "GET", page, "", 404)
		err = e.st.DB.QueryRow(f.ctx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3 AND actor_id=$4
 AND projection=$5 AND action='read' AND outcome='deny' AND reason_class='revoked' AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL`,
			e.tenant, e.p1, f.matter, e.users["alice"], projection).Scan(&matches)
		if err != nil || matches != 1 {
			t.Fatalf("scoped refusal attribution did not match: %d %v", matches, err)
		}
	}
	if got := f.call(t, "alice", "GET", inspection+"grants/"+ig.ID+"/events", "", 200); got != inspectionEventBytes {
		t.Fatal("protected reads changed independent inspection output")
	}
	mg := f.grant(t, f.propose(t))
	if got := f.call(t, "alice", "GET", membershipReadPath(e.p1, mg.ID), "", 200); !strings.Contains(got, "protected fixture body") {
		t.Fatal("protected reads changed independent membership output")
	}
}

func TestSyntheticProtectedReadsCredentialBoundary(t *testing.T) {
	legacy := newMembershipHTTP(t)
	if h, err := NewSyntheticProtectedReads(legacy.ctx, legacy.e.auth.Verifier, legacy.identity, legacy.service, legacy.fixture.readback); h != nil || !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatal("prior membership credentials admitted a protected reads mount")
	}
	rec := legacy.send(legacy.ctx, "dave", "POST", protectedReadsBase+"requests", "{}")
	if rec.Code != 404 {
		t.Fatal("prior membership mux exposes the read routes")
	}
	legacy.e.want("dave", "POST", protectedReadsBase+"requests", 404)
	f := newReadsHTTP(t)
	e := f.e
	if h, err := NewSyntheticInspection(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback); h != nil || !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatal("legacy composition admitted the extra ACLs")
	}
	var bound bool
	if err := f.records.QueryRow(f.ctx, `SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreaterole FROM pg_roles WHERE rolname=session_user`).Scan(&bound); err != nil || !bound {
		t.Fatalf("fixture login was not isolated: %v", err)
	}
	g := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "audit", 60))
	for _, probe := range []struct {
		q        string
		identity bool
	}{
		{`SELECT reason_class FROM synthetic_inspection_audit`, false},
		{`SELECT * FROM synthetic_read_audit_source`, true},
		{`SELECT * FROM synthetic_read_grants`, true},
		{`UPDATE synthetic_read_grants SET expires_at=clock_timestamp() WHERE id=$1`, false},
		{`DELETE FROM synthetic_read_grants WHERE id=$1`, false},
		{`UPDATE synthetic_read_decisions SET outcome='allow'`, false},
	} {
		db := f.records
		if probe.identity {
			db = f.identity
		}
		var args []any
		if strings.Contains(probe.q, "$1") {
			args = []any{g.ID}
		}
		_, err := db.Exec(f.ctx, probe.q, args...)
		var sqlErr *pgconn.PgError
		if !errors.As(err, &sqlErr) || sqlErr.Code != "42501" {
			t.Fatalf("expected privilege denial for %s: %v", probe.q, err)
		}
	}
	i, err := records.NewSyntheticInspectionStore(f.service, f.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	s, err := records.NewSyntheticProtectedReadStore(f.ctx, i, f.identity)
	if err != nil {
		t.Fatal(err)
	}
	q := records.SyntheticReadQuery{Grant: g.ID, Project: e.p1, Matter: f.matter, Projection: "audit", Limit: 3}
	if out, err := s.Read(f.ctx, store.Principal{TenantID: e.tenant, UserID: e.users["alice"]}, q); err != nil || out.Rows == nil {
		t.Fatalf("direct protected store did not serve approved scope: %v", err)
	}
	if out, err := s.Read(f.ctx, store.Principal{TenantID: e.tenant, UserID: e.users["carol"]}, q); !errors.Is(err, records.ErrNotFound) || out.Rows != nil {
		t.Fatal("direct store shortcut bypassed reader binding")
	}
	role := pgx.Identifier{f.records.Config().ConnConfig.User}.Sanitize()
	f.exec(t, `DELETE FROM schema_migrations WHERE version='0017_synthetic_protected_reads.sql'`)
	if h, err := NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback); h != nil || !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatal("protected reads composition did not require its migration")
	}
	f.exec(t, `INSERT INTO schema_migrations(version) VALUES ('0017_synthetic_protected_reads.sql')`)
	f.exec(t, `GRANT SELECT(reason_class) ON synthetic_inspection_audit TO `+role)
	if h, err := NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, f.identity, f.service, f.fixture.readback); h != nil || !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatal("protected reads composition admitted raw audit capability")
	}
}

func readWaitFor(t *testing.T, ctx context.Context, f *membershipHTTP, holder int32, pattern string) int32 {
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
	t.Fatalf("expected database lock wait for %s", pattern)
	return 0
}

func TestSyntheticProtectedReadsExpiryAtRelease(t *testing.T) {
	f := newReadsHTTP(t)
	f.exec(t, `CREATE FUNCTION park_p05_expiry() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.action='read' AND NEW.outcome='allow' THEN PERFORM pg_advisory_xact_lock(6918,hashtext(current_schema())); END IF;
 RETURN NEW; END $$;
 CREATE TRIGGER park_p05_expiry BEFORE INSERT ON synthetic_read_decisions FOR EACH ROW EXECUTE FUNCTION park_p05_expiry()`)
	for _, projection := range []string{"lifecycle", "audit"} {
		func() {
			g := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, 2))
			page := readPagePath(g, projection, f.e.p1, f.matter, "")
			ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
			defer cancel()
			blocker, err := f.e.st.DB.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var pid int32
			var reply <-chan *httptest.ResponseRecorder
			defer func() {
				_ = blocker.Rollback(context.Background())
				cancel()
				if reply != nil {
					<-reply
				}
			}()
			if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(6918,hashtext(current_schema()))`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			ch := make(chan *httptest.ResponseRecorder, 1)
			reply = ch
			go func() {
				defer close(ch)
				ch <- f.send(ctx, "alice", "GET", page, "")
			}()
			readWaitFor(t, ctx, f, pid, "INSERT INTO synthetic_read_decisions%")
			if _, err := blocker.Exec(ctx, `SELECT pg_sleep_until($1::timestamptz)`, g.ExpiresAt); err != nil {
				t.Fatal(err)
			}
			if err := blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			rec := <-reply
			if rec.Code != 503 || rec.Body.String() != "{\"error\":\"unavailable\"}\n" {
				t.Fatalf("expiry after the page query released output: %d", rec.Code)
			}
			var count int
			if err := f.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_read_decisions WHERE grant_id=$1 AND action='read'`, g.ID).Scan(&count); err != nil || count != 0 {
				t.Fatalf("expiry after the page query committed an allow: %d %v", count, err)
			}
			f.call(t, "alice", "GET", page, "", 404)
		}()
	}
}

func TestSyntheticProtectedReadsRevocationOrder(t *testing.T) {
	for _, projection := range []string{"lifecycle", "audit"} {
		for _, first := range []string{"read", "revoke"} {
			t.Run(projection+"/"+first+"-first", func(t *testing.T) {
				f := newReadsHTTP(t)
				g := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, 60))
				page := readPagePath(g, projection, f.e.p1, f.matter, "")
				ctx, cancel := context.WithTimeout(f.ctx, 4*time.Second)
				defer cancel()
				f.exec(t, `CREATE FUNCTION park_read_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.action=TG_ARGV[0] AND NEW.outcome='allow' THEN PERFORM pg_advisory_xact_lock(6917,hashtext(current_schema())); END IF;
 RETURN NEW; END $$;
 CREATE TRIGGER park_read_audit BEFORE INSERT ON synthetic_read_decisions FOR EACH ROW EXECUTE FUNCTION park_read_audit('`+first+`')`)
				blocker, err := f.e.st.DB.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var blockerPID int32
				var jobs []<-chan *httptest.ResponseRecorder
				defer func() {
					_ = blocker.Rollback(context.Background())
					cancel()
					for _, job := range jobs {
						<-job
					}
				}()
				if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(6917,hashtext(current_schema()))`).Scan(&blockerPID); err != nil {
					t.Fatal(err)
				}
				start := func(action string) <-chan *httptest.ResponseRecorder {
					ch := make(chan *httptest.ResponseRecorder, 1)
					jobs = append(jobs, ch)
					go func() {
						defer close(ch)
						if action == "read" {
							ch <- f.send(ctx, "alice", "GET", page, "")
						} else {
							ch <- f.send(ctx, "erin", "POST", readRevokePath(g), "")
						}
					}()
					return ch
				}
				a := start(first)
				pid := readWaitFor(t, ctx, f, blockerPID, "INSERT INTO synthetic_read_decisions%")
				second := "read"
				if first == "read" {
					second = "revoke"
				}
				b := start(second)
				readWaitFor(t, ctx, f, pid, "%FOR NO KEY UPDATE%")
				if err = blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				ra, rb := <-a, <-b
				wantOrder := "read:allow,revoke:allow"
				if first == "read" {
					if ra.Code != 200 || rb.Code != 204 || !strings.Contains(ra.Body.String(), `"rows"`) {
						t.Fatalf("read-first did not pass the audited release boundary: %d %d", ra.Code, rb.Code)
					}
				} else {
					wantOrder = "revoke:allow,read:deny"
					if ra.Code != 204 || rb.Code != 404 || rb.Body.String() != "{\"error\":\"not found\"}\n" {
						t.Fatalf("revoke-first did not prevent release: %d %d", ra.Code, rb.Code)
					}
				}
				var order string
				if err := f.e.st.DB.QueryRow(f.ctx, `SELECT string_agg(action||':'||outcome,',' ORDER BY id) FROM synthetic_read_decisions WHERE tenant_id=$1 AND action IN ('read','revoke')`, f.e.tenant).Scan(&order); err != nil || order != wantOrder {
					t.Fatalf("decision order %q, want %q: %v", order, wantOrder, err)
				}
			})
		}
	}
}
