//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

// pp10Surface is a real authorized projection and its durable audit identity.
// Setup is excluded from every per-release census.
type pp10Surface struct{ ID, Path, Grant, AuditTable, Action, Order string }

func pp10AllSurfaces(t *testing.T, fx *pp10ContinuityFixture) []pp10Surface {
	t.Helper()
	f := fx.http
	mg := f.grant(t, f.propose(t))
	hold := decodeMembership[map[string]string](t, f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"continuity surface fixture"}`, f.matter), 200))
	request := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"surface qualification"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, hold["hold_id"], f.e.users["alice"]), 201))
	ig := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+request.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, request.Digest), 201))
	out := []pp10Surface{
		{"M", membershipReadPath(f.e.p1, mg.ID), mg.ID, "synthetic_membership_audit", "use", "id"},
		{"I", "/v1/synthetic/inspection/grants/" + ig.ID + "/events", ig.ID, "synthetic_inspection_audit", "use", "audit_id"},
	}
	for _, p := range []struct{ id, name string }{{"L", "lifecycle"}, {"A", "audit"}} {
		g := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], p.name, 90))
		out = append(out, pp10Surface{p.id, readPagePath(g, p.name, f.e.p1, f.matter, ""), g.ID, "synthetic_read_decisions", "read", "id"})
	}
	return out
}

func pp10SurfaceAllows(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) int {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pp10RequireGateState(t *testing.T, fx *pp10ContinuityFixture, want records.GateState) {
	t.Helper()
	got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if got != want {
		t.Fatalf("readiness state=%s want=%s", got, want)
	}
	if want == records.GateOpenCurrent {
		head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		var position, acked uint64
		var digest []byte
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked, &digest); err != nil {
			t.Fatal(err)
		}
		if position != acked || acked != head.AuthorityHead || !bytes.Equal(digest, head.AuthorityHeadDigest[:]) {
			t.Fatal("open readiness lacks exact head/position/acked/digest agreement")
		}
		chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := fx.serving.VerifyChain(chain, head); err != nil {
			t.Fatal(err)
		}
		t.Logf("PP10_OPEN_AGREEMENT position=%d acked=%d head=%d slots=%d digest=%s", position, acked, head.AuthorityHead, head.SlotHead, head.AuthorityHeadDigest.String())
	}
}

func pp10SurfaceRead(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, status int) string {
	t.Helper()
	if status == 200 {
		pp10RequireGateState(t, fx, records.GateOpenCurrent)
	}
	before := pp10SurfaceAllows(t, fx, s)
	var expected records.SyntheticReadPage
	if status == 200 && (s.ID == "L" || s.ID == "A") {
		expected.Rows = []records.SyntheticReadRow{}
		query := `SELECT id::text,state FROM holds WHERE tenant_id=$1 AND matter_id=$2 ORDER BY id LIMIT 20`
		if s.ID == "A" {
			query = `SELECT action,outcome,created_at FROM synthetic_read_audit_source WHERE tenant_id=$1 AND matter_id=$2 ORDER BY audit_id LIMIT 20`
		}
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, query, fx.http.e.tenant, fx.http.matter)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var row records.SyntheticReadRow
			if s.ID == "L" {
				err = rows.Scan(&row.HoldID, &row.State)
			} else {
				err = rows.Scan(&row.Action, &row.Outcome, &row.At)
			}
			if err != nil {
				t.Fatal(err)
			}
			expected.Rows = append(expected.Rows, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		expected.Count = len(expected.Rows)
	}
	body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", status)
	delta := pp10SurfaceAllows(t, fx, s) - before
	if status != 200 {
		if delta != 0 {
			t.Fatalf("%s refused release committed %d allows", s.ID, delta)
		}
		if status == 503 && body != "{\"error\":\"unavailable\"}\n" {
			t.Fatalf("%s unsanitized unavailable body", s.ID)
		}
		return body
	}
	if delta != 1 {
		t.Fatalf("%s release allow delta=%d want=1", s.ID, delta)
	}
	switch s.ID {
	case "M":
		got := decodeMembership[records.SyntheticWorkspaceDocument](t, body)
		if got.Title != "fixture title" || got.Body != "protected fixture body" {
			t.Fatal("membership projection not exact")
		}
	case "I":
		if body != inspectionEventBytes {
			t.Fatal("inspection projection not exact")
		}
	case "L", "A":
		got := decodeMembership[records.SyntheticReadPage](t, body)
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		expectedJSON, err := json.Marshal(expected)
		if err != nil {
			t.Fatal(err)
		}
		// The HTTP contract compares serialized timestamps, not Go's private
		// timezone-location pointers from the PostgreSQL and JSON decoders.
		if !bytes.Equal(gotJSON, expectedJSON) {
			t.Fatalf("%s projection differs from scoped durable source: got=%s expected=%s", s.ID, gotJSON, expectedJSON)
		}
	}
	return body
}

func TestPP10EveryAllowBindsCurrentAuthority(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	for _, s := range pp10AllSurfaces(t, fx) {
		t.Run(s.ID, func(t *testing.T) {
			head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			pp10SurfaceRead(t, fx, s, 200)
			var bound bool
			err = fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'= $6,false) FROM "+s.AuditTable+" a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY "+s.Order+" DESC LIMIT 1", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action, head.AuthorityHead, "\\x"+head.AuthorityHeadDigest.String()).Scan(&bound)
			if err != nil {
				t.Fatal(err)
			}
			if !bound {
				t.Fatalf("D-13 %s durable allow lacks exact current position/digest", s.ID)
			}
		})
	}
}

func TestPP10CursorInvalidatedByUnpositionedAppend(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	for i := 1; i <= 3; i++ {
		f.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key,report) VALUES ($1,$2,$3,'surface fixture','failed',1,$4,$1::uuid::text,'{}')`, fmt.Sprintf("00000000-0000-0000-0000-%012d", i), f.e.tenant, f.matter, f.e.users["carol"])
	}
	g := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", 90))
	path := readPagePath(g, "lifecycle", f.e.p1, f.matter, "&limit=1&state=failed")
	page := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", "GET", path, "", 200))
	if page.NextCursor == "" {
		t.Fatal("no cursor minted")
	}
	// This intent/cancel advances only the chain slot; position and digest do not
	// change. The same live grant and same process must reject the old cursor.
	h1, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	f.call(t, "frank", "POST", readRevokePath(g), "", 404)
	h2, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if h1.AuthorityHead != h2.AuthorityHead || h1.AuthorityHeadDigest != h2.AuthorityHeadDigest || h1.SlotHead >= h2.SlotHead {
		t.Fatal("control did not isolate unpositioned append")
	}
	f.call(t, "alice", "GET", path+"&cursor="+page.NextCursor, "", 404)
	fresh := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", "GET", path, "", 200))
	f.call(t, "alice", "GET", path+"&cursor="+fresh.NextCursor, "", 200)

}
