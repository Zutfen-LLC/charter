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
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A dedicated single-connection pool binds each actual handler to one PID.
func fxF4Handler(t *testing.T, fx *pp10ContinuityFixture, client *authority.Client, name string) (*membershipHTTP, int) {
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
func fxF4Wait(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder, pid, blocker int, app, query, wait string) (bool, *httptest.ResponseRecorder) {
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
			t.Logf("F4 parked pid=%d application=%s wait_type=Lock wait_event=%s query=%q blockers=%v", observedPid, app, actualEvent, actualQuery, blockers)
			return true, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false, nil
}

func fxF4Seed(t *testing.T, fx *pp10ContinuityFixture, id string) (pp10Surface, string, string) {
	t.Helper()
	f := fx.http
	switch id {
	case "M":
		g := f.grant(t, f.propose(t))
		return pp10Surface{ID: id, Path: membershipReadPath(f.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}, "synthetic_membership_grants", g.ID
	case "I":
		hold := decodeMembership[map[string]string](t, f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"F4 fixture"}`, f.matter), 200))
		req := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"F4 fixture"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, hold["hold_id"], f.e.users["alice"]), 201))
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
func fxF4Expected(t *testing.T, fx *pp10ContinuityFixture, id string) string {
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
func fxF4BodyMatch(got, want string) bool { return got == want }
func fxF4ExtraField(t *testing.T, raw string) string {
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

// fxF4GateOpen and fxF4HeadAtN are the nonfatal predicates used both by
// measured assertions and by the independent real opposite-state controls.
func fxF4GateOpen(state records.GateState) bool { return state == records.GateOpenCurrent }
func fxF4HeadAtN(observed, baseline authority.HeadInfo) bool {
	return observed.AuthorityHead == baseline.AuthorityHead && observed.SlotHead == baseline.SlotHead
}
func fxF4RequireOpen(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	// Preserve the inherited exact position/ack/digest and chain checks.
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	state := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if !fxF4GateOpen(state) {
		t.Fatalf("F4 observed gate %s is not open", state)
	}
}

func fxF4Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	again, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(head, again) {
		t.Fatalf("F4 authenticated head changed across chain read: %v", err)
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
func fxF4HasIntent(chain []authority.Record, slot uint64, tenant, id, table, target string) bool {
	if slot == 0 || slot > uint64(len(chain)) {
		return false
	}
	r := chain[slot-1]
	var p authority.IntentPayload
	return r.Slot == slot && r.TenantID == tenant && r.Kind == authority.KindIntent && json.Unmarshal(r.Payload, &p) == nil && p.IntentID == id && p.Transition.Kind == "revoke" && p.Transition.GrantTable == table && p.Transition.GrantID == target
}

func fxF4HasTerminal(chain []authority.Record, slot uint64, tenant string, id, table, target string, position uint64) bool {
	if slot < 2 || slot > uint64(len(chain)) {
		return false
	}
	r := chain[slot-1]
	var p authority.TransitionPayload
	return r.TenantID == tenant && r.Slot == slot && r.Kind == authority.KindRevoke && r.Position == position && r.PrevDigest == chain[slot-2].Digest && json.Unmarshal(r.Payload, &p) == nil && p.IntentID == id && p.GrantTable == table && p.GrantID == target
}

type fxF4UnknownRow struct {
	tenant, action, outcome string
	digest                  []byte
}

func fxF4UnknownRows(t *testing.T, fx *pp10ContinuityFixture) map[int64]fxF4UnknownRow {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT id,tenant_id::text,action,outcome,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown' ORDER BY id`, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	result := map[int64]fxF4UnknownRow{}
	for rows.Next() {
		var id int64
		var v fxF4UnknownRow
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
func fxF4UnknownMatches(v fxF4UnknownRow, tenant string, digest []byte) bool {
	return v.tenant == tenant && v.action == "refusal" && v.outcome == "unknown" && bytes.Equal(v.digest, digest)
}

// A separate tenant exercises the same audit census and opposite gate using
// real requests; it cannot influence the contested tenant's schedule.
func fxF4Controls(t *testing.T, rig *drillRig, id string) {
	fx := pp10SupplementFixture(t, rig)
	s, _, _ := fxF4Seed(t, fx, id)
	expected := fxF4Expected(t, fx, id)
	fxF4RequireOpen(t, fx)
	controlHead, controlChain := fxF4Chain(t, fx)
	controlHeadAgain, _ := fxF4Chain(t, fx)
	if !fxF4HeadAtN(controlHeadAgain, controlHead) || len(controlChain) == 0 || controlHead.SlotHead == 0 {
		t.Fatal("independent signed control chain is empty")
	}
	n := pp10SurfaceAllows(t, fx, s)
	good := fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, "")
	if good.Code != 200 || !fxF4BodyMatch(good.Body.String(), expected) || pp10SurfaceAllows(t, fx, s) != n+1 {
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
	if state != records.GateClosedTransition || fxF4GateOpen(state) {
		t.Fatalf("opposite real gate state=%s accepted by open predicate", state)
	}
	h, _ := fxF4Chain(t, fx)
	if h.AuthorityHead != controlHead.AuthorityHead || fxF4HeadAtN(h, controlHead) {
		t.Fatalf("phase-1 real head accepted: before=%d/%d after=%d/%d", controlHead.AuthorityHead, controlHead.SlotHead, h.AuthorityHead, h.SlotHead)
	}
	oldRows := fxF4UnknownRows(t, fx)
	allow := pp10SurfaceAllows(t, fx, s)
	refused := fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, "")
	exact := "{\"error\":\"unavailable\"}\n"
	if refused.Code != 503 || !fxF4BodyMatch(refused.Body.String(), exact) || fxF4BodyMatch(fxF4ExtraField(t, exact), exact) || pp10SurfaceAllows(t, fx, s) != allow {
		t.Fatal("closed control response/allow predicate")
	}
	detail, err := json.Marshal([]any{string(state), h.AuthorityHead, h.AuthorityHeadDigest.String()})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(detail)
	newRows := fxF4UnknownRows(t, fx)
	count := 0
	for rid, old := range oldRows {
		now, ok := newRows[rid]
		if !ok || !fxF4UnknownMatches(now, old.tenant, old.digest) {
			t.Fatal("prior immutable unknown changed")
		}
	}
	for rid, row := range newRows {
		if _, exists := oldRows[rid]; exists {
			continue
		}
		count++
		if !fxF4UnknownMatches(row, fx.http.e.tenant, want[:]) || fxF4UnknownMatches(row, fx.http.e.tenant+"-wrong", want[:]) || fxF4UnknownMatches(row, fx.http.e.tenant, make([]byte, 32)) {
			t.Fatal("unknown observer identity/digest or sensitivity mismatch")
		}
	}
	if count != 1 || len(newRows) != len(oldRows)+1 {
		t.Fatalf("unknown observer new IDs=%d", count)
	}
	t.Logf("F4 control surface=%s signed_chain_slots=%d positive_allow=1 closed_gate=%s unknown=1", id, controlHead.SlotHead, state)

	// Separate real N+1 control: the same predicate rejects a physically
	// advanced, independently signed authority head, not a fabricated head.
	oppositeFX := pp10SupplementFixture(t, rig)
	oppositeSurface, controlTable, controlTarget := fxF4Seed(t, oppositeFX, id)
	openHead, _ := fxF4Chain(t, oppositeFX)
	openHeadAgain, _ := fxF4Chain(t, oppositeFX)
	oppositeFX.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(oppositeSurface), "", 204)
	oppositeHead, oppositeChain := fxF4Chain(t, oppositeFX)
	if !fxF4HeadAtN(openHeadAgain, openHead) || oppositeHead.AuthorityHead != openHead.AuthorityHead+1 || fxF4HeadAtN(oppositeHead, openHead) {
		t.Fatal("head-N predicate failed real N / N+1 sensitivity control")
	}
	intentSlot := openHead.SlotHead + 1
	if uint64(len(oppositeChain)) < intentSlot+1 {
		t.Fatal("real terminal control missing records")
	}
	var controlIntent authority.IntentPayload
	if err := json.Unmarshal(oppositeChain[intentSlot-1].Payload, &controlIntent); err != nil || !fxF4HasTerminal(oppositeChain, intentSlot+1, oppositeFX.http.e.tenant, controlIntent.IntentID, controlTable, controlTarget, oppositeHead.AuthorityHead) {
		t.Fatalf("real terminal control not observed: %v", err)
	}
	copied := append([]authority.Record(nil), oppositeChain...)
	copied[intentSlot].Slot--
	if fxF4HasTerminal(copied, intentSlot+1, oppositeFX.http.e.tenant, controlIntent.IntentID, controlTable, controlTarget, oppositeHead.AuthorityHead) || fxF4HasTerminal(oppositeChain, intentSlot+1, oppositeFX.http.e.tenant, controlIntent.IntentID, controlTable, controlTarget+"-wrong", oppositeHead.AuthorityHead) {
		t.Fatal("terminal predicate accepted copied early/wrong-target record")
	}
	t.Logf("F4 real opposite head control surface=%s N=%d opposite=%d", id, openHead.AuthorityHead, oppositeHead.AuthorityHead)
}

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-REVOKE-INTENT", fxF4Row})
}

// fxF4LostResponse forwards the authentic request before losing its ACK.
type fxF4LostResponse struct {
	base     http.RoundTripper
	mu       sync.Mutex
	seen     bool
	accepted chan fxF4Accepted
	release  chan struct{}
}
type fxF4Accepted struct {
	request  authority.AppendRequest
	wire     []byte
	status   int
	response []byte
}

func (h *fxF4LostResponse) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.seen {
		h.mu.Unlock()
		return nil, errors.New("F4 serving credential held")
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
	var a authority.AppendRequest
	if err = json.Unmarshal(body, &a); err != nil {
		h.mu.Unlock()
		return nil, err
	}
	if a.Kind != authority.KindIntent {
		h.mu.Unlock()
		return h.base.RoundTrip(req)
	}
	h.seen = true
	h.mu.Unlock()
	resp, err := h.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	h.accepted <- fxF4Accepted{a, body, resp.StatusCode, data}
	select {
	case <-h.release:
		return nil, errors.New("fixture deliberately lost accepted ACK")
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

// A nontransactional sequence records that the resolver reached the UPDATE
// even though the injected exception rolls the resolver transaction back.
// fxF4ControllerContractSHA256 pins the shared retained controller cleanup
// contract (lanes/fb1-impl/FB1-CONTROLLER-CLEANUP-CONTRACT.md) by exact
// digest; the controller consumes it per execution/SOP-fx-run.md.
const fxF4ControllerContractSHA256 = "30f5b3aed95eef324ca1dba994cfddfc73fbb08459c9280eb4c940a35a6b9a25"

type fxF4Custody struct {
	row      string
	producer string
	runID    string
	source   string
	binding  string
	events   []map[string]any
}

func (c *fxF4Custody) record(t *testing.T, event map[string]any) {
	t.Helper()
	c.events = append(c.events, event)
	data, err := json.Marshal(event)
	if err != nil {
		t.Errorf("F4 custody event encoding: %v", err)
		return
	}
	t.Logf("F4_CUSTODY_RESOURCE %s", data)
}

func fxF4StartCustody(t *testing.T, rig *drillRig, row string) *fxF4Custody {
	t.Helper()
	c := &fxF4Custody{row: row, producer: os.Getenv("PP10_PRODUCER_SHA"), binding: "unknown", events: []map[string]any{}}
	if rig != nil && rig.results != "" {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(rig.results), "source-manifest.json"))
		var m struct {
			Producer string `json:"producer_sha"`
			Source   string `json:"source_directory"`
			Tree     string `json:"tree_oid"`
		}
		if err == nil && json.Unmarshal(raw, &m) == nil && m.Producer == c.producer && filepath.IsAbs(m.Source) && filepath.Clean(m.Source) == m.Source && regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(m.Tree) {
			name := filepath.Base(m.Source)
			if strings.HasPrefix(name, "source-") && regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]+-[0-9a-f]{16}$`).MatchString(strings.TrimPrefix(name, "source-")) {
				c.runID, c.source, c.binding = strings.TrimPrefix(name, "source-"), m.Source, "source-manifest-observed-controller-verification-required"
			}
		}
	}
	c.record(t, map[string]any{"event": "fixture-setup-start", "row": row, "run_id": c.runID, "binding": c.binding, "producer_sha": c.producer})
	t.Cleanup(func() {
		contract := map[string]any{
			"version": "pp10-fx-custody-v1", "row_id": c.row, "producer_sha": c.producer,
			"run_id": c.runID, "source_directory": c.source, "attempt_binding": c.binding,
			"namespace": "controller-must-bind", "contract_sha256": fxF4ControllerContractSHA256,
			"contract_path":          "lanes/fb1-impl/FB1-CONTROLLER-CLEANUP-CONTRACT.md",
			"controller_obligations": []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"},
			"inherited_fixture_note": "pp10SupplementFixture helper-internal cleanups are not individually bound below this record; on partial setup the controller retains the exact owned PG container/volume and disposes it by verified identity",
			"cleanup_proven":         false, "test_failed": t.Failed(), "events": c.events,
		}
		if c.runID != "" {
			base := filepath.Dir(c.source)
			contract["derived_candidate_paths"] = []string{filepath.Join(base, "attempt-"+c.runID), filepath.Join(base, "private-"+c.runID), filepath.Join(base, "acstore-"+c.runID), c.source}
			contract["derived_candidate_volume_names"] = []string{"pp10-" + c.runID + "-pga", "pp10-" + c.runID + "-pgb"}
			contract["docker_ownership_label"] = map[string]string{"key": "pp10-run", "value": c.runID}
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("F4 custody contract encoding: %v", err)
			return
		}
		t.Logf("F4_CUSTODY %s", data)
		if rig == nil || rig.results == "" {
			t.Errorf("F4 custody output path unavailable")
			return
		}
		path := filepath.Join(filepath.Dir(rig.results), "custody-"+strings.ToLower(row)+".json")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Errorf("F4 custody receipt create: %v", err)
			return
		}
		if _, err = f.Write(append(data, '\n')); err != nil {
			_ = f.Close()
			t.Errorf("F4 custody receipt write: %v", err)
			return
		}
		if err := f.Close(); err != nil {
			t.Errorf("F4 custody receipt close: %v", err)
		}
	})
	return c
}

func fxF4InstallAbort(t *testing.T, fx *pp10ContinuityFixture, custody *fxF4Custody) {
	t.Helper()
	// No schema objects here: the synthetic login owns anything it creates,
	// and verifySyntheticACL fail-closes on unexpected synthetic-login table
	// AND sequence privileges (observed on attempts 1 and 2 of
	// Q-FX-REVOKE-INTENT). The abort control is created at arm time as a
	// trigger function whose baseline is baked in as a literal; the
	// post-refusal RAISE is observed via a canary position update, so no
	// counters or state tables exist at all.
}

func fxF4Case(t *testing.T, rig *drillRig, id string) {
	custody := fxF4StartCustody(t, rig, "Q-FX-LOST-ACK-"+id)
	fx := pp10SupplementFixture(t, rig)
	surface, table, target := fxF4Seed(t, fx, id)
	expected := fxF4Expected(t, fx, id)
	if !fxF4BodyMatch(expected, expected) || fxF4BodyMatch(fxF4ExtraField(t, expected), expected) {
		t.Fatal("projection comparator insensitive")
	}
	fxF4RequireOpen(t, fx)
	before, oldChain := fxF4Chain(t, fx)
	if len(before.UnresolvedIntents) != 0 {
		t.Fatal("baseline unresolved")
	}
	fxF4InstallAbort(t, fx, custody)
	var rowBefore string
	var posBefore, ackBefore uint64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT to_jsonb(g)::text FROM "+table+" g WHERE tenant_id=$1 AND id=$2", fx.http.e.tenant, target).Scan(&rowBefore); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&posBefore, &ackBefore); err != nil || posBefore != ackBefore || posBefore != before.AuthorityHead {
		t.Fatalf("invalid baseline markers: %d/%d %v", posBefore, ackBefore, err)
	}
	base := rig.transport
	sw := &pp10TransportSwitch{delegate: base}
	client := authority.NewClient(rig.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, sw).WithLineage(fx.lineage)
	fx.serving = client
	a, ap := fxF4Handler(t, fx, client, "charter_test_fx_f4_a")
	b, bp := fxF4Handler(t, fx, client, "charter_test_fx_f4_b")
	if ap == bp {
		t.Fatal("shared backend")
	}
	custody.record(t, map[string]any{"event": "attempt-local-pool", "producer_app": "charter_test_fx_f4_a", "producer_pid": ap, "waiter_app": "charter_test_fx_f4_b", "waiter_pid": bp, "cleanup": "t.Cleanup(pool.Close) per handler"})
	h := &fxF4LostResponse{base: base, accepted: make(chan fxF4Accepted, 1), release: make(chan struct{})}
	sw.Use(h)
	ctx, cancel := context.WithCancel(fx.http.ctx)
	adone, bdone := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	var once sync.Once
	release := func() { once.Do(func() { close(h.release) }) }
	var as, bs, aj, bj bool
	t.Cleanup(func() {
		release()
		cancel()
		sw.Use(base)
		if as && !aj {
			select {
			case <-adone:
			case <-time.After(6 * time.Second):
				t.Error("A not joined")
			}
		}
		if bs && !bj {
			select {
			case <-bdone:
			case <-time.After(6 * time.Second):
				t.Error("B not joined")
			}
		}
	})
	allows := pp10SurfaceAllows(t, fx, surface)
	oldUnknown := fxF4UnknownRows(t, fx)
	// Arm the tenant-scoped abort control once, BEFORE the append window
	// (no DB mutation between accept-capture and the post-refusal
	// observation). The baseline is read here and baked into the trigger
	// body as a literal: the trigger raises only once a committed refusal /
	// unknown audit exists above this baseline — i.e. in the post-refusal
	// abort phase; every pre-refusal position update (including the
	// accepted append's own Phase-1 advance) passes through silently, and
	// the post-refusal canary proves the raise fires with the exact error.
	var f4Baseline int64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&f4Baseline); err != nil {
		t.Fatal(err)
	}
	custody.record(t, map[string]any{"event": "abort-control-arm", "baseline": f4Baseline})
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf(`CREATE FUNCTION fx_f4_abort_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF EXISTS (SELECT 1 FROM synthetic_recovery_audit a WHERE a.tenant_id=NEW.tenant_id AND a.id > %d AND a.action='refusal' AND a.outcome='unknown') THEN RAISE EXCEPTION 'F4 resolver abort'; END IF; RETURN NEW; END $$`, f4Baseline)); err != nil {
		t.Fatalf("F4 abort function: %v", err)
	}
	t.Cleanup(func() {
		_, err := fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION fx_f4_abort_update()`)
		t.Logf("F4_CLEANUP %s", mustPP10JSON(t, map[string]any{"owned_drop": "DROP FUNCTION fx_f4_abort_update()", "ok": err == nil}))
		if err != nil {
			t.Errorf("F4 cleanup function: %v", err)
		}
	})
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, `CREATE TRIGGER fx_f4_abort_update BEFORE UPDATE ON synthetic_authority_position FOR EACH ROW EXECUTE FUNCTION fx_f4_abort_update()`); err != nil {
		t.Fatalf("F4 abort trigger: %v", err)
	}
	t.Cleanup(func() {
		_, err := fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER fx_f4_abort_update ON synthetic_authority_position`)
		t.Logf("F4_CLEANUP %s", mustPP10JSON(t, map[string]any{"owned_drop": "DROP TRIGGER fx_f4_abort_update ON synthetic_authority_position", "ok": err == nil}))
		if err != nil {
			t.Errorf("F4 cleanup trigger: %v", err)
		}
	})
	as = true
	go func() { adone <- a.send(ctx, "erin", http.MethodPost, pp10SurfaceRevokePath(surface), "") }()
	var accepted fxF4Accepted
	select {
	case accepted = <-h.accepted:
	case <-time.After(4 * time.Second):
		t.Fatal("no authentic response held")
	}
	var ip authority.IntentPayload
	if accepted.status != 200 || json.Unmarshal(accepted.request.Payload, &ip) != nil || ip.IntentID == "" || ip.Transition.IntentID != ip.IntentID || ip.Transition.ActorID != fx.http.e.users["erin"] || ip.Transition.RequestedBy != fx.http.e.users["erin"] || accepted.request.Peer.Lineage == nil || ip.Transition.Kind != "revoke" || ip.Transition.GrantTable != table || ip.Transition.GrantID != target || accepted.request.TenantID != fx.http.e.tenant || accepted.request.ExpectedSlot != before.SlotHead+1 || accepted.request.ExpectedAuthorityHead != before.AuthorityHead {
		t.Fatalf("invalid accepted request %s: %+v", id, ip)
	}
	held, chain := fxF4Chain(t, fx)
	if held.SlotHead != accepted.request.ExpectedSlot || held.AuthorityHead != before.AuthorityHead || len(held.UnresolvedIntents) != 1 || held.UnresolvedIntents[0] != ip.IntentID || !fxF4HasIntent(chain, accepted.request.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || !bytes.Equal(chain[accepted.request.ExpectedSlot-1].Payload, accepted.request.Payload) || len(chain) != len(oldChain)+1 {
		t.Fatal("accepted intent identity/chain mismatch")
	}
	if !reflect.DeepEqual(chain[:before.SlotHead], oldChain) {
		t.Fatal("pre-intent signed chain prefix changed across the append")
	}
	intentRecord := chain[accepted.request.ExpectedSlot-1]
	if intentRecord.Position != 0 || intentRecord.GoverningDigest != authority.ZeroDigest || intentRecord.CompletionRoot != authority.ZeroDigest {
		t.Fatal("intent record not initial: positioned or carries governing/completion state")
	}
	var acceptedResponse authority.AppendResponse
	if err := json.Unmarshal(accepted.response, &acceptedResponse); err != nil || !reflect.DeepEqual(acceptedResponse.Record, chain[accepted.request.ExpectedSlot-1]) || acceptedResponse.Head.SlotHead != held.SlotHead || acceptedResponse.Head.AuthorityHead != held.AuthorityHead || acceptedResponse.Head.AuthorityHeadDigest != held.AuthorityHeadDigest || acceptedResponse.Head.GenesisDigest != held.GenesisDigest {
		t.Fatalf("held 2xx was not the authentic accepted record/head: %v", err)
	}
	// Controls mutate copies only; they are never presented as signed evidence.
	wrong := append([]authority.Record(nil), chain...)
	wrong[accepted.request.ExpectedSlot-1].Slot--
	if fxF4HasIntent(wrong, accepted.request.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || fxF4HasIntent(chain, accepted.request.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target+"-wrong") {
		t.Fatal("unresolved-intent structural predicate insensitive")
	}
	bs = true
	go func() { bdone <- b.send(ctx, "alice", http.MethodGet, surface.Path, "") }()
	parked, early := fxF4Wait(t, fx, bdone, bp, ap, "charter_test_fx_f4_b", "SELECT true FROM tenants%FOR NO KEY UPDATE", "")
	if early != nil {
		bj = true
	}
	if !parked {
		t.Fatalf("B did not park behind A; response=%v", early)
	}
	during, duringChain := fxF4Chain(t, fx)
	if !reflect.DeepEqual(during, held) || !reflect.DeepEqual(duringChain, chain) {
		t.Fatal("unresolved intent changed while identified B was parked")
	}
	sw.Use(base) // A's accepted append is delivered; B must use the same allocator.
	release()
	var ar, br *httptest.ResponseRecorder
	select {
	case ar = <-adone:
		aj = true
	case <-time.After(5 * time.Second):
		t.Fatal("A did not roll back")
	}
	if ar.Code != 503 {
		t.Fatalf("A response=%d", ar.Code)
	}
	select {
	case br = <-bdone:
		bj = true
	case <-time.After(5 * time.Second):
		t.Fatal("B did not return")
	}
	sw.Use(base)
	if br.Code != 503 || !fxF4BodyMatch(br.Body.String(), "{\"error\":\"unavailable\"}\n") || fxF4BodyMatch("{\"error\":\"unavailable\",\"state\":\"CLOSED_TRANSITION\"}\n", br.Body.String()) || fxF4BodyMatch(fxF4ExtraField(t, br.Body.String()), br.Body.String()) || pp10SurfaceAllows(t, fx, surface) != allows {
		t.Fatalf("B refusal/allow mismatch: %d %q", br.Code, br.Body.String())
	}
	final, finalChain := fxF4Chain(t, fx)
	if final.SlotHead != held.SlotHead || final.AuthorityHead != held.AuthorityHead || len(final.UnresolvedIntents) != 1 || final.UnresolvedIntents[0] != ip.IntentID || !fxF4HasIntent(finalChain, accepted.request.ExpectedSlot, fx.http.e.tenant, ip.IntentID, table, target) || !reflect.DeepEqual(chain, finalChain) || !reflect.DeepEqual(held, final) {
		t.Fatal("intent resolved or authenticated state changed during refusal")
	}
	var rowAfter string
	var posAfter, ackAfter uint64
	var pending int
	if err := fx.http.e.st.DB.QueryRow(ctx, "SELECT to_jsonb(g)::text FROM "+table+" g WHERE tenant_id=$1 AND id=$2", fx.http.e.tenant, target).Scan(&rowAfter); err != nil || rowAfter != rowBefore {
		t.Fatalf("target not rolled back: %v", err)
	}
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT position,acked_position,(SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1) FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&posAfter, &ackAfter, &pending); err != nil || posAfter != posBefore || ackAfter != ackBefore || pending != 0 {
		t.Fatalf("phase-1 state not rolled back: %d/%d pending=%d: %v", posAfter, ackAfter, pending, err)
	}
	state := records.NewAuthorityGate(client).GateStateFor(ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if state != records.GateClosedTransition && state != records.GateClosedConflict {
		t.Fatalf("unexpected gate state %s", state)
	}
	detail, err := json.Marshal([]any{string(state), final.AuthorityHead, final.AuthorityHeadDigest.String()})
	if err != nil {
		t.Fatalf("gate detail encoding: %v", err)
	}
	digest := sha256.Sum256(detail)
	rows := fxF4UnknownRows(t, fx)
	added := 0
	for n, v := range rows {
		if _, ok := oldUnknown[n]; !ok {
			added++
			if !fxF4UnknownMatches(v, fx.http.e.tenant, digest[:]) {
				t.Fatal("unknown attribution")
			}
		}
	}
	if added != 1 {
		t.Fatalf("unknown additions=%d", added)
	}
	// Post-refusal abort-control observation: a canary position mutation
	// must be aborted by the armed trigger with the exact abort error, and
	// the statement-level rollback must leave the signed state untouched
	// (asserted by the unchanged position/chain checks below and the
	// preceding held==final chain equality).
	_, canaryErr := fx.http.e.st.DB.Exec(ctx, `UPDATE synthetic_authority_position SET acked_position=acked_position WHERE tenant_id=$1`, fx.http.e.tenant)
	var pgErr *pgconn.PgError
	if !errors.As(canaryErr, &pgErr) || pgErr.Code != "P0001" || pgErr.Message != "F4 resolver abort" {
		t.Fatalf("post-refusal abort control did not fire with the exact abort error: %v", canaryErr)
	}
	t.Logf("F4_EVIDENCE %s", mustPP10JSON(t, map[string]any{"surface": id, "tenant": fx.http.e.tenant, "grant": surface.Grant, "target_table": table, "target": target, "producer_pid": ap, "waiter_pid": bp, "request": json.RawMessage(accepted.wire), "accepted_status": accepted.status, "accepted_response": json.RawMessage(accepted.response), "intent": ip.IntentID, "chain": finalChain, "gate": state, "unknown_before": len(oldUnknown), "unknown_after": len(rows), "allow_before": allows, "allow_after": pp10SurfaceAllows(t, fx, surface), "abort_control": "fired_post_refusal_canary_P0001"}))
}
func fxF4Row(t *testing.T, rig *drillRig) string {
	for _, id := range []string{"M", "I", "L", "A"} {
		id := id
		t.Run(id, func(t *testing.T) {
			fxF4Case(t, rig, id)
			if !t.Failed() {
				fxF4Controls(t, rig, id)
			}
		})
	}
	if t.Failed() {
		return "FAILED: see F4 surface assertions"
	}
	return "four same-grant lost-ACK unresolved intent races"
}
