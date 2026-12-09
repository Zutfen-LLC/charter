//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-RELEASE-FIRST", fxF1Row})
}

// fxF1Hold retains the actual request and hands the actual delivery response
// back to its original caller. Other same-credential requests fail locally.
type fxF1Hold struct {
	base     http.RoundTripper
	mu       sync.Mutex
	captured bool
	blocked  int
	wire     *http.Request
	body     []byte
	arrived  chan authority.AppendRequest
	response chan fxF1WireResponse
}
type fxF1WireResponse struct {
	response *http.Response
	err      error
}

func (h *fxF1Hold) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.captured {
		h.blocked++
		h.mu.Unlock()
		return nil, errors.New("F1 captured credential is held")
	}
	if req.URL.Path != "/append" {
		h.mu.Unlock()
		return h.base.RoundTrip(req)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		h.mu.Unlock()
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	var appendReq authority.AppendRequest
	if err := json.Unmarshal(body, &appendReq); err != nil {
		h.mu.Unlock()
		return nil, err
	}
	if appendReq.Kind != authority.KindIntent {
		h.mu.Unlock()
		return h.base.RoundTrip(req)
	}
	h.captured, h.wire, h.body = true, req.Clone(context.Background()), append([]byte(nil), body...)
	h.mu.Unlock()
	h.arrived <- appendReq
	select {
	case v := <-h.response:
		return v.response, v.err
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}
func (h *fxF1Hold) deliver(ctx context.Context) (*http.Response, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.captured || h.wire == nil {
		return nil, errors.New("no captured intent")
	}
	req := h.wire.Clone(ctx)
	req.Body = io.NopCloser(bytes.NewReader(h.body))
	req.ContentLength = int64(len(h.body))
	return h.base.RoundTrip(req)
}

// A dedicated single-connection pool binds each actual handler to one PID.
func fxF1Handler(t *testing.T, fx *pp10ContinuityFixture, client *authority.Client, name string) (*membershipHTTP, int) {
	t.Helper()
	cfg := fx.http.records.Config().Copy()
	cfg.MaxConns = 2 // verifySyntheticACL iterates rows + inner queries on one pool; 1 conn self-deadlocks. The pool stays handler-dedicated (unique application_name).
	cfg.MinConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = name
	pool, err := pgxpool.NewWithConfig(fx.http.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var pid int
	if err := pool.QueryRow(fx.http.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	svc := *fx.http.service
	st := *svc.Store
	st.DB = pool
	svc.Store = &st
	h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, &svc, fx.http.fixture.readback, records.NewAuthorityGate(client))
	if err != nil {
		t.Fatal(err)
	}
	f := *fx.http
	f.h, f.foreign, f.records, f.service = h, h, pool, &svc
	return &f, pid
}

// Early completion is handed back to the caller; it never qualifies as a race.
func fxF1Wait(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder, pid, blocker int, app, query, wait string) (bool, *httptest.ResponseRecorder) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case response := <-done:
			return false, response
		default:
		}
		var ok bool
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity a WHERE a.application_name=$1 AND a.state='active' AND a.wait_event_type='Lock' AND ($2='' OR a.wait_event=$2) AND a.query LIKE $3 AND $4=ANY(pg_blocking_pids(a.pid)))`, app, wait, query, blocker).Scan(&ok)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			var actualQuery, actualEvent string
			var observedPid int32
			var blockers []int32
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT pid,query,wait_event,pg_blocking_pids(pid) FROM pg_stat_activity WHERE application_name=$1 AND state='active' AND wait_event_type='Lock'`, app).Scan(&observedPid, &actualQuery, &actualEvent, &blockers); err != nil {
				t.Fatalf("waiter identity vanished before observation: %v", err)
			}
			found := false
			for _, p := range blockers {
				if int(p) == blocker {
					found = true
				}
			}
			if !found || (wait != "" && actualEvent != wait) {
				t.Fatal("waiter changed before observation")
			}
			t.Logf("F1 parked pid=%d application=%s wait_type=Lock wait_event=%s query=%q blockers=%v", observedPid, app, actualEvent, actualQuery, blockers)
			return true, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false, nil
}

func fxF1Seed(t *testing.T, fx *pp10ContinuityFixture, id string) (pp10Surface, string, string) {
	t.Helper()
	f := fx.http
	switch id {
	case "M":
		g := f.grant(t, f.propose(t))
		return pp10Surface{ID: id, Path: membershipReadPath(f.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}, "synthetic_membership_grants", g.ID
	case "I":
		hold := decodeMembership[map[string]string](t, f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"F1 fixture"}`, f.matter), 200))
		req := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"F1 fixture"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, hold["hold_id"], f.e.users["alice"]), 201))
		g := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+req.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, req.Digest), 201))
		return pp10Surface{ID: id, Path: "/v1/synthetic/inspection/grants/" + g.ID + "/events", Grant: g.ID, AuditTable: "synthetic_inspection_audit", Action: "use", Order: "audit_id"}, "synthetic_inspection_requests", req.ID
	default:
		projection := "lifecycle"
		if id == "A" {
			projection = "audit"
		}
		g := readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, 90))
		return pp10Surface{ID: id, Path: readPagePath(g, projection, f.e.p1, f.matter, ""), Grant: g.ID, AuditTable: "synthetic_read_decisions", Action: "read", Order: "id"}, "synthetic_read_grants", g.ID
	}
}

// Produce the entire expected body from fixture inputs and the durable source,
// not from the measured HTTP response or the decoder's permissive struct.
func fxF1Expected(t *testing.T, fx *pp10ContinuityFixture, id string) string {
	t.Helper()
	if id == "M" {
		return "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n"
	}
	if id == "I" {
		return inspectionEventBytes
	}
	page := records.SyntheticReadPage{Rows: []records.SyntheticReadRow{}}
	q := `SELECT id::text,state FROM holds WHERE tenant_id=$1 AND matter_id=$2 ORDER BY id LIMIT 20`
	if id == "A" {
		q = `SELECT action,outcome,created_at FROM synthetic_read_audit_source WHERE tenant_id=$1 AND matter_id=$2 ORDER BY audit_id LIMIT 20`
	}
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, q, fx.http.e.tenant, fx.http.matter)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row records.SyntheticReadRow
		if id == "L" {
			err = rows.Scan(&row.HoldID, &row.State)
		} else {
			err = rows.Scan(&row.Action, &row.Outcome, &row.At)
		}
		if err != nil {
			t.Fatal(err)
		}
		page.Rows = append(page.Rows, row)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	page.Count = len(page.Rows)
	b, err := json.Marshal(page)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}
func fxF1BodyMatch(got, want string) bool { return got == want }
func fxF1ExtraField(t *testing.T, raw string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatal(err)
	}
	switch x := v.(type) {
	case map[string]any:
		x["protected_extra"] = "canary"
	case []any:
		if len(x) == 0 {
			t.Fatal("control projection array empty")
		}
		obj, ok := x[0].(map[string]any)
		if !ok {
			t.Fatal("control projection element not object")
		}
		obj["protected_extra"] = "canary"
	default:
		t.Fatal("unexpected projection type")
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		return string(b) + "\n"
	}
	return string(b)
}

// fxF1GateOpen and fxF1HeadAtN are the nonfatal predicates used both by
// measured assertions and by the independent real opposite-state controls.
func fxF1GateOpen(state records.GateState) bool { return state == records.GateOpenCurrent }
func fxF1HeadAtN(observed, baseline authority.HeadInfo) bool {
	return observed.AuthorityHead == baseline.AuthorityHead && observed.SlotHead == baseline.SlotHead
}
func fxF1RequireOpen(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	// Preserve the inherited exact position/ack/digest and chain checks.
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	state := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if !fxF1GateOpen(state) {
		t.Fatalf("F1 observed gate %s is not open", state)
	}
}

func fxF1Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	if uint64(len(chain)) != head.SlotHead {
		t.Fatal("incomplete chain")
	}
	positionDigest := head.GenesisDigest
	for i, r := range chain {
		if r.Slot != uint64(i+1) || r.TenantID != fx.http.e.tenant {
			t.Fatal("chain slot/tenant mismatch")
		}
		if r.Kind.IsAuthority() && r.Position == head.AuthorityHead {
			positionDigest = r.Digest
		}
	}
	if positionDigest != head.AuthorityHeadDigest {
		t.Fatal("head digest does not match last positioned record")
	}
	return head, chain
}
func fxF1HasIntent(chain []authority.Record, slot uint64, tenant, id, table, target string) bool {
	if slot == 0 || slot > uint64(len(chain)) {
		return false
	}
	r := chain[slot-1]
	var p authority.IntentPayload
	return r.Slot == slot && r.TenantID == tenant && r.Kind == authority.KindIntent && json.Unmarshal(r.Payload, &p) == nil && p.IntentID == id && p.Transition.Kind == "revoke" && p.Transition.GrantTable == table && p.Transition.GrantID == target
}

func fxF1HasTerminal(chain []authority.Record, slot uint64, tenant string, id, table, target string, position uint64) bool {
	if slot < 2 || slot > uint64(len(chain)) {
		return false
	}
	r := chain[slot-1]
	var p authority.TransitionPayload
	return r.TenantID == tenant && r.Slot == slot && r.Kind == authority.KindRevoke && r.Position == position && r.PrevDigest == chain[slot-2].Digest && json.Unmarshal(r.Payload, &p) == nil && p.IntentID == id && p.GrantTable == table && p.GrantID == target
}

// fxF1ParkAllowInserts owns its trigger and blocker and reports COMMIT and
// close failures.  Cleanup is registered immediately, including partial setup.
// The row-local trigger uses the established f02 advisory key and mechanism.
func fxF1ParkAllowInserts(t *testing.T, fx *pp10ContinuityFixture) (func() error, int) {
	t.Helper()
	fx.http.exec(t, `CREATE FUNCTION fx_f1_park_allow() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.outcome = 'allow' THEN
    PERFORM pg_advisory_xact_lock(`+fmt.Sprint(f02ParkKey1)+`, `+fmt.Sprint(f02ParkKey2)+`);
  END IF;
  RETURN NEW;
END $$`)
	t.Cleanup(func() {
		if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION fx_f1_park_allow()`); err != nil {
			t.Errorf("F1 drop park function: %v", err)
		}
	})
	for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
		fx.http.exec(t, `CREATE TRIGGER fx_f1_park_allow BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION fx_f1_park_allow()`)
		tbl := table
		t.Cleanup(func() {
			if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER fx_f1_park_allow ON `+tbl); err != nil {
				t.Errorf("F1 drop park trigger on %s: %v", tbl, err)
			}
		})
	}
	blocker, err := fx.http.records.Acquire(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	var releaseErr error
	begun := false
	release := func() error {
		once.Do(func() {
			if begun {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				tag, err := blocker.Exec(ctx, "COMMIT")
				cancel()
				if err != nil || tag.String() != "COMMIT" {
					// Remove this connection from the pool and close it, so even a
					// failed COMMIT cannot return an owned transaction to the pool.
					conn := blocker.Hijack()
					closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
					closeErr := conn.Close(closeCtx)
					closeCancel()
					releaseErr = fmt.Errorf("F1 blocker COMMIT tag=%s err=%v; connection close err=%v", tag.String(), err, closeErr)
					return
				}
			}
			blocker.Release()
		})
		return releaseErr
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Errorf("F1 blocker cleanup: %v", err)
		}
	})
	var pid int
	if err := blocker.QueryRow(fx.http.ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(fx.http.ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	begun = true
	if _, err := blocker.Exec(fx.http.ctx, fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
		t.Fatal(err)
	}
	return release, pid
}

func fxF1Case(t *testing.T, rig *drillRig, id string) {
	fx := pp10SupplementFixture(t, rig)
	surface, table, target := fxF1Seed(t, fx, id)
	requestID := target
	if id == "M" || id == "L" || id == "A" {
		query := "SELECT request_id::text FROM " + table + " WHERE tenant_id=$1 AND id=$2"
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, fx.http.e.tenant, surface.Grant).Scan(&requestID); err != nil {
			t.Fatal(err)
		}
	}
	if requestID == "" {
		t.Fatal("missing bound grant request identity")
	}
	expected := fxF1Expected(t, fx, id)
	if !fxF1BodyMatch(expected, expected) || fxF1BodyMatch(fxF1ExtraField(t, expected), expected) {
		t.Fatal("raw comparator control failed")
	}
	fxF1RequireOpen(t, fx)
	before, baseChain := fxF1Chain(t, fx)
	pos, ack := drillMarkers(t, fx)
	if pos != ack || pos != before.AuthorityHead || len(before.UnresolvedIntents) != 0 {
		t.Fatal("baseline is not open current")
	}
	var pending int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("unsettled resolver baseline: %d %v", pending, err)
	}
	base := rig.transport
	sw := &pp10TransportSwitch{delegate: base}
	client := authority.NewClient(rig.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, sw).WithLineage(fx.lineage)
	fx.serving = client
	a, ap := fxF1Handler(t, fx, client, "charter_test_fx_f1_a")
	b, bp := fxF1Handler(t, fx, client, "charter_test_fx_f1_b")
	if ap == bp {
		t.Fatal("handler workers share backend")
	}
	allowBefore := pp10SurfaceAllows(t, fx, surface)
	release, blocker := fxF1ParkAllowInserts(t, fx)
	ctx, cancel := context.WithCancel(fx.http.ctx)
	adone, bdone := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	var ajoin, bjoin, astart, bstart bool
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Errorf("F1 blocker release during worker cleanup: %v", err)
		}
		cancel()
		sw.Use(base)
		if astart && !ajoin {
			select {
			case <-adone:
			case <-time.After(6 * time.Second):
				t.Error("A failed to join")
			}
		}
		if bstart && !bjoin {
			select {
			case <-bdone:
			case <-time.After(6 * time.Second):
				t.Error("B failed to join")
			}
		}
	})
	bstart = true
	go func() { bdone <- b.send(ctx, "alice", http.MethodGet, surface.Path, "") }()
	parked, early := fxF1Wait(t, fx, bdone, bp, blocker, "charter_test_fx_f1_b", "%INSERT INTO "+surface.AuditTable+"%", "advisory")
	if early != nil {
		bjoin = true
	}
	if !parked {
		t.Fatalf("B did not park at its own allow insert; response=%v", early)
	}
	astart = true
	go func() { adone <- a.send(ctx, "erin", http.MethodPost, pp10SurfaceRevokePath(surface), "") }()
	parked, early = fxF1Wait(t, fx, adone, ap, bp, "charter_test_fx_f1_a", "SELECT true FROM tenants%FOR NO KEY UPDATE", "")
	if early != nil {
		ajoin = true
	}
	if !parked {
		t.Fatalf("A did not reach transition fence behind B; response=%v", early)
	}
	// Baseline has no unresolved or pending work, so the preliminary resolver
	// cannot enter its row-locking resolveIntent path; the observed A is transition.
	fxF1RequireOpen(t, fx)
	bracket, bracketChain := fxF1Chain(t, fx)
	if !fxF1HeadAtN(bracket, before) || len(bracketChain) != len(baseChain) {
		t.Fatal("authority changed while B holds fence")
	}
	hold := &fxF1Hold{base: base, arrived: make(chan authority.AppendRequest, 1), response: make(chan fxF1WireResponse)}
	sw.Use(hold)
	if err := release(); err != nil {
		t.Fatalf("F1 blocker did not commit for race release: %v", err)
	}
	var original *httptest.ResponseRecorder
	select {
	case original = <-bdone:
		bjoin = true
	case <-time.After(4 * time.Second):
		t.Fatal("B did not return")
	}
	if original.Code != 200 || original.Header().Get("Cache-Control") != "no-store" || !fxF1BodyMatch(original.Body.String(), expected) {
		t.Fatalf("%s exact response mismatch: %d %q want %q", id, original.Code, original.Body.String(), expected)
	}
	var captured authority.AppendRequest
	select {
	case captured = <-hold.arrived:
	case <-time.After(4 * time.Second):
		t.Fatal("A did not capture real intent")
	}
	var ip authority.IntentPayload
	if err := json.Unmarshal(captured.Payload, &ip); err != nil || captured.Kind != authority.KindIntent || captured.TenantID != fx.http.e.tenant || captured.Peer.Lineage == nil || ip.IntentID == "" || ip.Transition.IntentID != ip.IntentID || ip.Transition.ActorID != fx.http.e.users["erin"] || ip.Transition.RequestedBy != fx.http.e.users["erin"] || ip.Transition.Kind != "revoke" || ip.Transition.GrantTable != table || ip.Transition.GrantID != target || captured.ExpectedSlot != before.SlotHead+1 || captured.ExpectedAuthorityHead != before.AuthorityHead {
		t.Fatalf("captured request identity mismatch: %+v", ip)
	}
	heldHead, heldChain := fxF1Chain(t, fx)
	if !fxF1HeadAtN(heldHead, before) || fxF1HasIntent(heldChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) {
		t.Fatal("intent appeared before release commit or held head changed")
	}
	if fxF1HasIntent(heldChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) {
		t.Fatal("unexpected captured intent")
	}
	// A copied, structurally wrong target must not satisfy the same predicate.
	if fxF1HasIntent(heldChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target+"-wrong") {
		t.Fatal("structural negative insensitive")
	}
	if pp10SurfaceAllows(t, fx, surface) != allowBefore+1 {
		t.Fatal("winning release is not exactly one durable bound grant allow")
	}
	var bound bool
	q := "SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false) FROM " + surface.AuditTable + " a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY " + surface.Order + " DESC LIMIT 1"
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant, fx.http.e.users["alice"], surface.Grant, surface.Action, before.AuthorityHead, "\\x"+before.AuthorityHeadDigest.String()).Scan(&bound); err != nil || !bound {
		t.Fatalf("allow head binding failed: %v", err)
	}
	hold.mu.Lock()
	blocked := hold.blocked
	hold.mu.Unlock()
	if blocked != 0 {
		t.Fatalf("captured credential attempted %d extra signed requests", blocked)
	}
	deliveryCtx, deliveryCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer deliveryCancel()
	wire, err := hold.deliver(deliveryCtx)
	// Until an unbuffered handoff succeeds, the row owns every non-nil body,
	// including an error response and every fatal/readback path.
	wireOwned := wire != nil && wire.Body != nil
	t.Cleanup(func() {
		if wireOwned {
			if closeErr := wire.Body.Close(); closeErr != nil {
				t.Errorf("F1 close owned delivery response: %v", closeErr)
			}
		}
	})
	if err != nil || wire == nil || wire.Body == nil || wire.StatusCode != http.StatusOK {
		t.Fatalf("captured signed intent delivery failed: %v", err)
	}
	sw.Use(base)
	// Keep A paused on the real successful response until the independent
	// operator has verified actual AC acceptance and the intent-only window.
	landedHead, landedChain := fxF1Chain(t, fx)
	if landedHead.AuthorityHead != before.AuthorityHead || landedHead.SlotHead != captured.ExpectedSlot || !fxF1HasIntent(landedChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || !bytes.Equal(landedChain[captured.ExpectedSlot-1].Payload, captured.Payload) || fxF1HasIntent(landedChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target+"-wrong") {
		t.Fatal("delivered intent not independently verified before continuation")
	}
	// Structural sensitivity uses copies only: never pass these modified
	// records to signature/chain verification or claim they are AC evidence.
	earlyIntent := append([]authority.Record(nil), landedChain...)
	earlyIntent[captured.ExpectedSlot-1].Slot--
	wrongIntent := append([]authority.Record(nil), landedChain...)
	wrongIntent[captured.ExpectedSlot-1].TenantID = fx.http.e.tenant + "-wrong"
	wrongIntentID := append([]authority.Record(nil), landedChain...)
	wrongPayload := ip
	wrongPayload.IntentID += "-wrong"
	wrongBytes, err := json.Marshal(wrongPayload)
	if err != nil {
		t.Fatal(err)
	}
	wrongIntentID[captured.ExpectedSlot-1].Payload = wrongBytes
	if fxF1HasIntent(earlyIntent, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || fxF1HasIntent(wrongIntent, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || fxF1HasIntent(wrongIntentID, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) {
		t.Fatal("structural intent predicate accepted copied mispositioned or mismatched record")
	}
	t.Logf("F1 structural intent controls: copied early slot, wrong tenant and wrong intent ID rejected; no signature claim")
	chainJSON, err := json.Marshal(landedChain)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("F1 intent-only verified chain=%s", chainJSON)
	select {
	case hold.response <- fxF1WireResponse{response: wire}:
		// A's transport received the response; the HTTP client now owns it.
		wireOwned = false
	case <-deliveryCtx.Done():
		t.Fatal("F1 original caller did not accept delivered response")
	}
	var aresp *httptest.ResponseRecorder
	select {
	case aresp = <-adone:
		ajoin = true
	case <-time.After(6 * time.Second):
		t.Fatal("A failed to complete")
	}
	if aresp.Code != 204 {
		t.Fatalf("revoke completed with %d %s", aresp.Code, aresp.Body.String())
	}
	final, finalChain := fxF1Chain(t, fx)
	if !fxF1HasIntent(finalChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || fxF1HasIntent(finalChain, captured.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target+"-wrong") {
		t.Fatal("landed intent identity mismatch or insensitive predicate")
	}
	if final.AuthorityHead != before.AuthorityHead+1 || len(finalChain) < int(captured.ExpectedSlot)+1 {
		t.Fatal("missing revoke terminal")
	}
	if !fxF1HasTerminal(finalChain, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target, final.AuthorityHead) || fxF1HasTerminal(finalChain, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target+"-wrong", final.AuthorityHead) || fxF1HasTerminal(heldChain, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target, final.AuthorityHead) {
		t.Fatal("wrong revoke terminal or insensitive structural comparator")
	}
	earlyTerminal := append([]authority.Record(nil), finalChain...)
	earlyTerminal[captured.ExpectedSlot].Slot--
	wrongTerminal := append([]authority.Record(nil), finalChain...)
	wrongTerminal[captured.ExpectedSlot].TenantID = fx.http.e.tenant + "-wrong"
	wrongTerminalTarget := append([]authority.Record(nil), finalChain...)
	var terminalPayload authority.TransitionPayload
	if err := json.Unmarshal(finalChain[captured.ExpectedSlot].Payload, &terminalPayload); err != nil {
		t.Fatal(err)
	}
	terminalPayload.GrantID += "-wrong"
	wrongTerminalBytes, err := json.Marshal(terminalPayload)
	if err != nil {
		t.Fatal(err)
	}
	wrongTerminalTarget[captured.ExpectedSlot].Payload = wrongTerminalBytes
	if fxF1HasTerminal(earlyTerminal, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target, final.AuthorityHead) || fxF1HasTerminal(wrongTerminal, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target, final.AuthorityHead) || fxF1HasTerminal(wrongTerminalTarget, captured.ExpectedSlot+1, fx.http.e.tenant, ip.IntentID, table, target, final.AuthorityHead) {
		t.Fatal("structural terminal predicate accepted copied mispositioned or mismatched record")
	}
	t.Logf("F1 structural terminal controls: copied early slot, wrong tenant and wrong target rejected; no signature claim")
	finalJSON, err := json.Marshal(finalChain)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("F1 final verified chain=%s", finalJSON)
	t.Logf("F1 surface=%s request=%s grant=%s target=%s tenant=%s principal=%s handlerA=%s handlerB=%s A_pid=%d B_pid=%d blocker=%d head=%d held_slot=%d intent=%s release_allow=1 final_head=%d", id, requestID, surface.Grant, target, fx.http.e.tenant, fx.http.e.users["alice"], "charter_test_fx_f1_a", "charter_test_fx_f1_b", ap, bp, blocker, before.AuthorityHead, captured.ExpectedSlot, ip.IntentID, final.AuthorityHead)
}

type fxF1UnknownRow struct {
	tenant, action, outcome string
	digest                  []byte
}

func fxF1UnknownRows(t *testing.T, fx *pp10ContinuityFixture) map[int64]fxF1UnknownRow {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT id,tenant_id::text,action,outcome,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown' ORDER BY id`, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	result := map[int64]fxF1UnknownRow{}
	for rows.Next() {
		var id int64
		var v fxF1UnknownRow
		if err := rows.Scan(&id, &v.tenant, &v.action, &v.outcome, &v.digest); err != nil {
			t.Fatal(err)
		}
		result[id] = v
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	return result
}
func fxF1UnknownMatches(v fxF1UnknownRow, tenant string, digest []byte) bool {
	return v.tenant == tenant && v.action == "refusal" && v.outcome == "unknown" && bytes.Equal(v.digest, digest)
}

// A separate tenant exercises the same audit census and opposite gate using
// real requests; it cannot influence the contested tenant's schedule.
func fxF1Controls(t *testing.T, rig *drillRig, id string) {
	fx := pp10SupplementFixture(t, rig)
	s, _, _ := fxF1Seed(t, fx, id)
	expected := fxF1Expected(t, fx, id)
	fxF1RequireOpen(t, fx)
	controlHead, controlChain := fxF1Chain(t, fx)
	controlHeadAgain, _ := fxF1Chain(t, fx)
	if !fxF1HeadAtN(controlHeadAgain, controlHead) || len(controlChain) == 0 || controlHead.SlotHead == 0 {
		t.Fatal("independent signed control chain is empty")
	}
	n := pp10SurfaceAllows(t, fx, s)
	good := fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, "")
	if good.Code != 200 || !fxF1BodyMatch(good.Body.String(), expected) || pp10SurfaceAllows(t, fx, s) != n+1 {
		t.Fatal("real positive allow observer did not increment")
	}
	if pp10SurfaceAllows(t, fx, s)-n == 0 {
		t.Fatal("zero-allow predicate accepted a real allow")
	}
	records.TransitionFault = func(phase int) bool { return phase == 1 }
	t.Cleanup(func() { records.TransitionFault = nil })
	fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(s), "", 503)
	records.TransitionFault = nil
	state := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if state != records.GateClosedTransition || fxF1GateOpen(state) {
		t.Fatalf("opposite real gate state=%s accepted by open predicate", state)
	}
	h, _ := fxF1Chain(t, fx)
	if h.AuthorityHead != controlHead.AuthorityHead || fxF1HeadAtN(h, controlHead) {
		t.Fatalf("phase-1 real head accepted: before=%d/%d after=%d/%d", controlHead.AuthorityHead, controlHead.SlotHead, h.AuthorityHead, h.SlotHead)
	}
	oldRows := fxF1UnknownRows(t, fx)
	allow := pp10SurfaceAllows(t, fx, s)
	refused := fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, "")
	exact := "{\"error\":\"unavailable\"}\n"
	if refused.Code != 503 || !fxF1BodyMatch(refused.Body.String(), exact) || fxF1BodyMatch(fxF1ExtraField(t, exact), exact) || pp10SurfaceAllows(t, fx, s) != allow {
		t.Fatal("closed control response/allow predicate")
	}
	detail, err := json.Marshal([]any{string(state), h.AuthorityHead, h.AuthorityHeadDigest.String()})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(detail)
	newRows := fxF1UnknownRows(t, fx)
	count := 0
	for rid, old := range oldRows {
		now, ok := newRows[rid]
		if !ok || !fxF1UnknownMatches(now, old.tenant, old.digest) {
			t.Fatal("prior immutable unknown changed")
		}
	}
	for rid, row := range newRows {
		if _, exists := oldRows[rid]; exists {
			continue
		}
		count++
		if !fxF1UnknownMatches(row, fx.http.e.tenant, want[:]) || fxF1UnknownMatches(row, fx.http.e.tenant+"-wrong", want[:]) || fxF1UnknownMatches(row, fx.http.e.tenant, make([]byte, 32)) {
			t.Fatal("unknown observer identity/digest or sensitivity mismatch")
		}
	}
	if count != 1 || len(newRows) != len(oldRows)+1 {
		t.Fatalf("unknown observer new IDs=%d", count)
	}
	t.Logf("F1 control surface=%s signed_chain_slots=%d positive_allow=1 closed_gate=%s unknown=1", id, controlHead.SlotHead, state)

	// Separate real N+1 control: the same predicate rejects a physically
	// advanced, independently signed authority head, not a fabricated head.
	oppositeFX := pp10SupplementFixture(t, rig)
	oppositeSurface, _, _ := fxF1Seed(t, oppositeFX, id)
	openHead, _ := fxF1Chain(t, oppositeFX)
	openHeadAgain, _ := fxF1Chain(t, oppositeFX)
	oppositeFX.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(oppositeSurface), "", 204)
	oppositeHead, _ := fxF1Chain(t, oppositeFX)
	if !fxF1HeadAtN(openHeadAgain, openHead) || oppositeHead.AuthorityHead != openHead.AuthorityHead+1 || fxF1HeadAtN(oppositeHead, openHead) {
		t.Fatal("head-N predicate failed real N / N+1 sensitivity control")
	}
	t.Logf("F1 real opposite head control surface=%s N=%d opposite=%d", id, openHead.AuthorityHead, oppositeHead.AuthorityHead)
}

func fxF1Row(t *testing.T, r *drillRig) string {
	for _, id := range []string{"M", "I", "L", "A"} {
		id := id
		t.Run(id, func(t *testing.T) {
			fxF1Case(t, r, id)
			if !t.Failed() {
				fxF1Controls(t, r, id)
			}
		})
	}
	if t.Failed() {
		return "FAILED: see F1 surface assertions"
	}
	return "four isolated same-grant release-first races: identified advisory/row waiters, exact original projections and head-bound durable allows before real signed revoke intents"
}
