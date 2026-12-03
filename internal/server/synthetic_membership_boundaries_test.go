package server

import (
	"fmt"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestSyntheticProtectedMembershipPreservesInspection(t *testing.T) {
	f := newMembershipHTTP(t)
	const inspection = "/v1/synthetic/inspection/"
	hold := decodeMembership[map[string]string](t, f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"fixture only"}`, f.matter), 200))
	g := f.grant(t, f.propose(t))
	f.call(t, "alice", "GET", inspection+"grants/"+g.ID+"/events", "", 404)
	rin := fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"fixture inspection"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, hold["hold_id"], f.e.users["alice"])
	r := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", inspection+"requests", rin, 201))
	inspect := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", inspection+"requests/"+r.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, r.Digest), 201))
	f.call(t, "alice", "GET", membershipReadPath(f.e.p1, inspect.ID), "", 404)
	release := inspection + "grants/" + inspect.ID + "/events"
	if raw := f.call(t, "alice", "GET", release, "", 200); raw != inspectionEventBytes {
		t.Fatal("inspection changed before membership revocation")
	}
	snapshot := func() string {
		t.Helper()
		var s string
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT jsonb_build_array(to_jsonb(h),to_jsonb(e),to_jsonb(c))::text
  FROM holds h JOIN matter_hold_epochs e ON (e.tenant_id,e.matter_id)=(h.tenant_id,h.matter_id)
  JOIN hold_version_claims c ON c.hold_id=h.id WHERE h.id=$1 AND h.state='effective' AND c.state='protected'`, hold["hold_id"]).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	f.call(t, "erin", "POST", membershipRevokePath(g.ID), "", 204)
	f.call(t, "alice", "GET", membershipReadPath(f.e.p1, g.ID), "", 404)
	if raw := f.call(t, "alice", "GET", release, "", 200); raw != inspectionEventBytes || snapshot() != before {
		t.Fatal("membership revocation affected preservation or independent inspection")
	}
}

func TestSyntheticProtectedMembershipStaleAuthority(t *testing.T) {
	f := newMembershipHTTP(t)
	e := f.e
	// An owner who returns after disablement cannot restore a prior grant.
	g := f.grant(t, f.propose(t))
	f.exec(t, `UPDATE users SET disabled_at=clock_timestamp() WHERE id=$1`, e.users["erin"])
	f.exec(t, `UPDATE users SET disabled_at=NULL WHERE id=$1`, e.users["erin"])
	f.call(t, "alice", "GET", membershipReadPath(e.p1, g.ID), "", 404)
	// Mapping generation invalidates both pending and approved work even when
	// the same designation is restored without an intervening request.
	pending := f.propose(t)
	g = f.grant(t, f.propose(t))
	f.exec(t, `UPDATE projects SET matter_id=$2 WHERE id=$1`, e.p1, evidence.NewUUID())
	f.exec(t, `UPDATE projects SET matter_id=$2 WHERE id=$1`, e.p1, f.matter)
	f.call(t, "alice", "GET", membershipReadPath(e.p1, g.ID), "", 404)
	path, body := approveMembershipRequest(pending)
	f.call(t, "erin", "POST", path, body, 404)
	r := decodeMembership[records.SyntheticMembershipRequest](t, f.call(t, "carol", "POST", membershipBase+"requests", makeMembershipIntent(e.p1, f.matter, e.users["alice"], 1), 201))
	g = f.grant(t, r)
	f.exec(t, `SELECT pg_sleep_until($1::timestamptz)`, g.ExpiresAt)
	f.call(t, "alice", "GET", membershipReadPath(e.p1, g.ID), "", 404)
	path, body = approveMembershipRequest(r)
	f.call(t, "erin", "POST", path, body, 404)
	var reasons string
	if err := e.st.DB.QueryRow(f.ctx, `SELECT string_agg(action||':'||reason,',' ORDER BY id) FROM synthetic_membership_audit WHERE outcome='deny' AND tenant_id=$1 AND matter_id=$2 AND request_id IS NULL AND grant_id IS NULL AND intent_digest IS NULL`, e.tenant, f.matter).Scan(&reasons); err != nil || reasons != "use:stale,use:stale,approve:stale,use:expired,approve:expired" {
		t.Fatalf("unexpected scoped denial audit: %q %v", reasons, err)
	}
}
