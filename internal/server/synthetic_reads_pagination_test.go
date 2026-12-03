package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestSyntheticProtectedReadsPagination(t *testing.T) {
	f := newReadsHTTP(t)
	e := f.e
	type scope struct{ tenant, matter, actor string }
	a := scope{e.tenant, f.matter, e.users["dave"]}
	other := scope{e.tenant, f.otherMatter, e.users["carol"]}
	b := scope{e.otherTen, f.foreignMatter, e.users["zed"]}
	hold := func(s scope, n int, state string) string {
		t.Helper()
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", n)
		f.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key,report)
 VALUES ($1,$2,$3,'private hold reason',$4,1,$5,$1::uuid::text,'{"coords":"private object location"}')`, id, s.tenant, s.matter, state, s.actor)
		return id
	}
	audit := func(s scope, n int, action, outcome string) time.Time {
		t.Helper()
		at := time.Date(2020, 8, 1, 0, n, 0, 0, time.UTC)
		var reason *string
		if outcome == "deny" {
			bound := "grant_revoked"
			reason = &bound
		}
		f.exec(t, `INSERT INTO synthetic_inspection_audit(tenant_id,matter_id,actor_id,action,outcome,reason_class,request_id,grant_id,selection_digest,created_at)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,decode(repeat('ab',32),'hex'),$9)`, s.tenant, s.matter, s.actor, action, outcome, reason, evidence.NewUUID(), evidence.NewUUID(), at)
		return at
	}
	var expectedHolds []string
	var expectedAudit []time.Time
	for i, s := range []scope{a, other, a, b, a, other, a, b, a, a} {
		state, action, outcome := "failed", "approve", "allow"
		if i == 4 || i == 8 {
			state, action, outcome = "pending", "use", "deny"
		}
		h, at := hold(s, i+1, state), audit(s, i+1, action, outcome)
		if s == a && state == "failed" {
			expectedHolds = append(expectedHolds, h)
			expectedAudit = append(expectedAudit, at)
		}
	}
	ga := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "audit", 60))
	gh := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "lifecycle", 60))
	gOther := readApprove(t, f, "carol", readRequest(t, f, "dave", e.p2, f.otherMatter, e.users["alice"], "lifecycle", 60))
	gB := readApprove(t, f, "B:owner", readRequest(t, f, "B:zed", f.foreignProject, f.foreignMatter, f.foreignSubject, "audit", 30))

	page := func(path string, keys ...string) records.SyntheticReadPage {
		t.Helper()
		raw := f.call(t, "alice", "GET", path, "", 200)
		out := decodeMembership[records.SyntheticReadPage](t, raw)
		var fields struct {
			Rows []map[string]json.RawMessage `json:"rows"`
		}
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			t.Fatal(err)
		}
		for _, row := range fields.Rows {
			if len(row) != len(keys) {
				t.Fatalf("unexpected projection fields: %s", raw)
			}
			for _, k := range keys {
				if row[k] == nil {
					t.Fatalf("missing field %s: %s", k, raw)
				}
			}
		}
		if out.Count != len(out.Rows) || out.Rows == nil || strings.Contains(raw, "private") {
			t.Fatalf("unexpected count, null or protected data: %s", raw)
		}
		return out
	}
	lifePath := readPagePath(gh, "lifecycle", e.p1, f.matter, "&limit=2&state=failed")
	auditPath := readPagePath(ga, "audit", e.p1, f.matter, "&limit=1&outcome=allow")
	var lifeCursor, auditCursor string
	var seenHolds []string
	var seenAudit []time.Time
	for i, cursor := 0, ""; ; i++ {
		out := page(lifePath+cursor, "hold_id", "state")
		if i == 0 {
			lifeCursor = out.NextCursor
		}
		for _, row := range out.Rows {
			if row.State != "failed" {
				t.Fatal("state filter did not apply")
			}
			seenHolds = append(seenHolds, row.HoldID)
		}
		if out.NextCursor == "" {
			break
		}
		if i >= 2 || out.Count != 2 {
			t.Fatal("foreign holds changed the bounded page or continuation")
		}
		cursor = "&cursor=" + out.NextCursor
	}
	for i, cursor := 0, ""; ; i++ {
		out := page(auditPath+cursor, "action", "outcome", "at")
		if i == 0 {
			auditCursor = out.NextCursor
		}
		for _, row := range out.Rows {
			if row.Outcome != "allow" || row.Action != "approve" || row.At == nil {
				t.Fatal("unexpected audit projection")
			}
			seenAudit = append(seenAudit, row.At.UTC())
		}
		if out.NextCursor == "" {
			break
		}
		if i >= 3 || out.Count != 1 {
			t.Fatal("foreign audit rows changed the bounded page or continuation")
		}
		cursor = "&cursor=" + out.NextCursor
	}
	if !reflect.DeepEqual(seenHolds, expectedHolds) || !reflect.DeepEqual(seenAudit, expectedAudit) || lifeCursor == "" || auditCursor == "" {
		t.Fatalf("scoped pagination: holds %v want %v; audit %v want %v; continuations %v/%v",
			seenHolds, expectedHolds, seenAudit, expectedAudit, lifeCursor != "", auditCursor != "")
	}
	if x := page(readPagePath(gh, "lifecycle", e.p1, f.matter, "&state=released")); x.Count != 0 || x.NextCursor != "" {
		t.Fatal("empty scoped page was not empty")
	}
	if x := page(readPagePath(gOther, "lifecycle", e.p2, f.otherMatter, "&limit=2&state=failed"), "hold_id", "state"); x.Count != 2 || x.NextCursor != "" {
		t.Fatal("separately authorized sibling matter was not readable")
	}
	f.call(t, "B:subject", "GET", readPagePath(gB, "audit", f.foreignProject, f.foreignMatter, "&limit=1&outcome=allow"), "", 200)
	f.call(t, "B:subject", "GET", readPagePath(gB, "audit", f.foreignProject, f.foreignMatter, "&limit=1&outcome=allow&cursor="+auditCursor), "", 404)
	for _, path := range []string{
		auditPath + "&cursor=" + lifeCursor,
		lifePath + "&cursor=" + auditCursor,
		lifePath + "&cursor=" + lifeCursor + "x",
		readPagePath(gh, "lifecycle", e.p1, f.matter, "&limit=1&state=failed&cursor="+lifeCursor),
		readPagePath(gh, "lifecycle", e.p1, f.matter, "&limit=2&state=pending&cursor="+lifeCursor),
		readPagePath(gOther, "lifecycle", e.p2, f.otherMatter, "&limit=2&state=failed&cursor="+lifeCursor),
		readPagePath(gh, "audit", e.p1, f.matter, ""),
		readPagePath(ga, "lifecycle", e.p1, f.matter, ""),
		readPagePath(gh, "lifecycle", e.p2, f.otherMatter, ""),
		readPagePath(ga, "audit", f.foreignProject, f.foreignMatter, ""),
		readPagePath(ga, "audit", e.p1, evidence.NewUUID(), ""),
		readPagePath(ga, "audit", e.p1, f.matter, "&state=pending"),
		readPagePath(gh, "lifecycle", e.p1, f.matter, "&outcome=allow"),
		readPagePath(ga, "audit", e.p1, f.matter, "&limit=51"),
		readPagePath(ga, "audit", e.p1, f.matter, "&limit=0"),
		lifePath + "&hold_id=" + expectedHolds[0],
		lifePath + "&limit=1",
		membershipReadPath(e.p1, gh.ID),
		"/v1/synthetic/inspection/grants/" + ga.ID + "/events",
	} {
		if got := f.call(t, "alice", "GET", path, "", 404); got != "{\"error\":\"not found\"}\n" {
			t.Fatal("denial body disclosed scope or selection")
		}
	}
	// Even a known hold cannot be fetched through a secondary P05 route.
	rec := f.send(f.ctx, "alice", "GET", protectedReadsBase+"grants/"+gh.ID+"/lifecycle/"+expectedHolds[0], "")
	if rec.Code != 404 || strings.Contains(rec.Body.String(), expectedHolds[0]) {
		t.Fatal("unexpected secondary read surface")
	}
	f.call(t, "erin", "POST", readRevokePath(gh), "", 204)
	f.call(t, "alice", "GET", lifePath+"&cursor="+lifeCursor, "", 404)
	fresh := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "lifecycle", 60))
	newPath := readPagePath(fresh, "lifecycle", e.p1, f.matter, "&limit=2&state=failed")
	f.call(t, "alice", "GET", newPath+"&cursor="+lifeCursor, "", 404)
	page(newPath, "hold_id", "state")
	page(auditPath+"&cursor="+auditCursor, "action", "outcome", "at")
	f.exec(t, `UPDATE projects SET matter_id=$2 WHERE id=$1`, e.p2, f.matter)
	f.call(t, "alice", "GET", newPath, "", 404)
}
