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
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fxF2HeadChain is a sequential, operator-authenticated Head/Chain/Head
// bracket. Head itself is authenticated by the AC connection, not signed.
// Every record is separately verified against the fixture's pinned key.
type fxF2HeadChain struct {
	Head  authority.HeadInfo
	Chain []authority.Record
}

func fxF2NormalizeHead(h authority.HeadInfo) authority.HeadInfo {
	h.UnresolvedIntents = append([]string(nil), h.UnresolvedIntents...)
	sort.Strings(h.UnresolvedIntents)
	return h
}

func fxF2ReadHeadChain(ctx context.Context, client *authority.Client, tenant string) (fxF2HeadChain, error) {
	h1, err := client.Head(ctx, tenant)
	if err != nil {
		return fxF2HeadChain{}, fmt.Errorf("first head: %w", err)
	}
	chain, err := client.Chain(ctx, tenant, 0)
	if err != nil {
		return fxF2HeadChain{}, fmt.Errorf("chain: %w", err)
	}
	h2, err := client.Head(ctx, tenant)
	if err != nil {
		return fxF2HeadChain{}, fmt.Errorf("second head: %w", err)
	}
	if !reflect.DeepEqual(fxF2NormalizeHead(h1), fxF2NormalizeHead(h2)) {
		return fxF2HeadChain{}, fmt.Errorf("head changed during observation")
	}
	if h1.GenesisDigest != client.Genesis() || uint64(len(chain)) != h1.SlotHead {
		return fxF2HeadChain{}, fmt.Errorf("genesis or slot count mismatch")
	}
	if err := client.VerifyChain(chain, h1); err != nil {
		return fxF2HeadChain{}, fmt.Errorf("signature or chain verification: %w", err)
	}
	prev, positioned := client.Genesis(), client.Genesis()
	var position uint64
	for i := range chain {
		record := &chain[i]
		if record.Slot != uint64(i+1) || record.PrevDigest != prev || record.TenantID != tenant || record.DeploymentID != client.Deployment() {
			return fxF2HeadChain{}, fmt.Errorf("chain identity or link mismatch at index %d", i)
		}
		prev = record.Digest
		if record.Kind.IsAuthority() {
			position, positioned = record.Position, record.Digest
		}
	}
	if position != h1.AuthorityHead || positioned != h1.AuthorityHeadDigest {
		return fxF2HeadChain{}, fmt.Errorf("positioned head does not match signed chain")
	}
	return fxF2HeadChain{Head: h1, Chain: chain}, nil
}

// fxF2IntentBound is deliberately separate from signature verification: it
// checks the exact structural relationship on already verified records.
// Inspection's target is its request ID, not necessarily its grant ID.
func fxF2IntentBound(ob fxF2HeadChain, tenant, intentID, table, target, actor string) bool {
	if intentID == "" || len(ob.Head.UnresolvedIntents) != 1 || ob.Head.UnresolvedIntents[0] != intentID {
		return false
	}
	found := 0
	for i, rec := range ob.Chain {
		prev := ob.Head.GenesisDigest
		if i > 0 {
			prev = ob.Chain[i-1].Digest
		}
		if rec.TenantID != tenant || rec.Slot != uint64(i+1) || rec.PrevDigest != prev {
			return false
		}
		switch rec.Kind {
		case authority.KindIntent:
			var payload authority.IntentPayload
			if json.Unmarshal(rec.Payload, &payload) != nil {
				return false
			}
			if payload.IntentID == intentID {
				p := payload.Transition
				if p.Kind != "revoke" || p.GrantTable != table || p.GrantID != target || p.RequestedBy != actor {
					return false
				}
				found++
			}
		case authority.KindCancel:
			var payload authority.CancelPayload
			if json.Unmarshal(rec.Payload, &payload) != nil || payload.IntentID == intentID {
				return false
			}
		case authority.KindRevoke:
			var payload authority.TransitionPayload
			if json.Unmarshal(rec.Payload, &payload) != nil || payload.IntentID == intentID {
				return false
			}
		}
	}
	return found == 1
}

func fxF2RequireIntent(t *testing.T, ob fxF2HeadChain, tenant, intentID, table, target, actor string) {
	t.Helper()
	if !fxF2IntentBound(ob, tenant, intentID, table, target, actor) {
		t.Fatal("verified chain lacks exact unresolved same-target revoke intent")
	}
	// Structural sensitivity only: never claim that a copied object is a
	// cryptographically valid independently signed record.
	if fxF2IntentBound(ob, tenant, intentID+"-different", table, target, actor) || fxF2IntentBound(ob, tenant, intentID, table, target+"-different", actor) {
		t.Fatal("intent identity comparator accepted mismatched input")
	}
}

// Adapted test helpers from F1 object d474c2a; no sibling checkout required.
func fxF2Handler(t *testing.T, fx *pp10ContinuityFixture, client *authority.Client, name string) (*membershipHTTP, int) {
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
func fxF2Wait(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder, pid, blocker int, app, query, wait string) (bool, *httptest.ResponseRecorder) {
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
			t.Logf("F2 parked pid=%d application=%s wait_type=Lock wait_event=%s query=%q blockers=%v", observedPid, app, actualEvent, actualQuery, blockers)
			return true, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false, nil
}

func fxF2Seed(t *testing.T, fx *pp10ContinuityFixture, id string) (pp10Surface, string, string) {
	t.Helper()
	f := fx.http
	switch id {
	case "M":
		g := f.grant(t, f.propose(t))
		return pp10Surface{ID: id, Path: membershipReadPath(f.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}, "synthetic_membership_grants", g.ID
	case "I":
		hold := decodeMembership[map[string]string](t, f.call(t, "dave", "POST", "/v1/synthetic/holds", fmt.Sprintf(`{"matter_id":%q,"reason":"F2 fixture"}`, f.matter), 200))
		req := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"F2 fixture"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, hold["hold_id"], f.e.users["alice"]), 201))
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
func fxF2Expected(t *testing.T, fx *pp10ContinuityFixture, id string) string {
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
func fxF2BodyMatch(got, want string) bool { return got == want }
func fxF2ExtraField(t *testing.T, raw string) string {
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

type fxF2UnknownRow struct {
	tenant, action, outcome string
	digest                  []byte
}

func fxF2UnknownRows(t *testing.T, fx *pp10ContinuityFixture) map[int64]fxF2UnknownRow {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT id,tenant_id::text,action,outcome,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown' ORDER BY id`, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	result := map[int64]fxF2UnknownRow{}
	for rows.Next() {
		var id int64
		var v fxF2UnknownRow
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
func fxF2UnknownMatches(v fxF2UnknownRow, tenant string, digest []byte) bool {
	return v.tenant == tenant && v.action == "refusal" && v.outcome == "unknown" && bytes.Equal(v.digest, digest)
}

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-PHASE1-FIRST", fxF2Row})
}

// The response barrier is after the real AC accepted B's head request. The
// append fault is local, and only the exact pending revoke is refused.
// Every other request, including every gate/head/chain request, is forwarded.
type fxF2ContextKey struct{}

type fxF2Transport struct {
	base                  http.RoundTripper
	mu                    sync.Mutex
	tenant, intent        string
	position              uint64
	armed, holdHead, held bool
	hits                  int
	headStatus            int
	arrived               chan struct{}
	release               chan struct{}
	once                  sync.Once
	closeErr              error
}

func (w *fxF2Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/append" {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		var a authority.AppendRequest
		if err := json.Unmarshal(body, &a); err != nil {
			return nil, err
		}
		var p authority.TransitionPayload
		w.mu.Lock()
		blocked := w.armed && a.TenantID == w.tenant && a.Kind == authority.KindRevoke && a.Position == w.position && json.Unmarshal(a.Payload, &p) == nil && p.IntentID == w.intent
		if blocked {
			w.hits++
		}
		w.mu.Unlock()
		if blocked {
			return nil, errors.New("F2 selective pending revoke append failure")
		}
	}
	w.mu.Lock()
	hold := req.URL.Path == "/head" && req.Context().Value(fxF2ContextKey{}) == "B" && w.holdHead && !w.held
	if hold {
		w.held = true
	}
	w.mu.Unlock()
	resp, err := w.base.RoundTrip(req)
	if !hold {
		return resp, err
	}
	if err != nil {
		return resp, err
	}
	if resp == nil {
		return nil, errors.New("F2 head response absent")
	}
	w.mu.Lock()
	w.headStatus = resp.StatusCode
	w.mu.Unlock()
	close(w.arrived)
	select {
	case <-w.release:
		return resp, nil
	case <-req.Context().Done():
		if resp != nil && resp.Body != nil {
			if err := resp.Body.Close(); err != nil {
				w.mu.Lock()
				w.closeErr = err
				w.mu.Unlock()
			}
		}
		return nil, req.Context().Err()
	}
}
func (w *fxF2Transport) unblock() { w.once.Do(func() { close(w.release) }) }
func (w *fxF2Transport) arm(tenant, intent string, pos uint64, hold bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tenant, w.intent, w.position, w.armed, w.holdHead = tenant, intent, pos, true, hold
}
func (w *fxF2Transport) hitCount() int { w.mu.Lock(); defer w.mu.Unlock(); return w.hits }

// Fixture-local DDL and the advisory blocker are owned only by this case.
// Every acquisition is paired immediately with its own cleanup.
func fxF2PhasePark(t *testing.T, fx *pp10ContinuityFixture) (func() error, int) {
	t.Helper()
	fx.http.exec(t, `CREATE FUNCTION fx_f2_phase_park() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(743402,918274); RETURN NEW; END $$`)
	t.Cleanup(func() {
		if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION fx_f2_phase_park()`); err != nil {
			t.Errorf("F2 drop function: %v", err)
		}
	})
	fx.http.exec(t, `CREATE TRIGGER fx_f2_phase_park BEFORE UPDATE ON synthetic_authority_position FOR EACH ROW EXECUTE FUNCTION fx_f2_phase_park()`)
	t.Cleanup(func() {
		if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER fx_f2_phase_park ON synthetic_authority_position`); err != nil {
			t.Errorf("F2 drop trigger: %v", err)
		}
	})
	conn, err := fx.http.records.Acquire(fx.http.ctx)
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
				tag, err := conn.Exec(ctx, "COMMIT")
				cancel()
				if err != nil || tag.String() != "COMMIT" {
					c := conn.Hijack()
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					cerr := c.Close(ctx)
					cancel()
					releaseErr = fmt.Errorf("F2 blocker COMMIT tag=%s err=%v close=%v", tag.String(), err, cerr)
					return
				}
			}
			conn.Release()
		})
		return releaseErr
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Errorf("F2 blocker cleanup: %v", err)
		}
	})
	var pid int
	if err := conn.QueryRow(fx.http.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	begun = true
	if _, err := conn.Exec(fx.http.ctx, `SELECT pg_advisory_xact_lock(743402,918274)`); err != nil {
		t.Fatal(err)
	}
	return release, pid
}

func fxF2Observe(t *testing.T, fx *pp10ContinuityFixture) fxF2HeadChain {
	t.Helper()
	ob, err := fxF2ReadHeadChain(fx.http.ctx, fx.operator, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(ob.Chain)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("F2 verified signed chain=%s", b)
	return ob
}
func fxF2Gate(t *testing.T, fx *pp10ContinuityFixture, want records.GateState) records.GateState {
	t.Helper()
	got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant)
	if got != want {
		t.Fatalf("F2 direct gate got %s want %s", got, want)
	}
	return got
}
func fxF2Closed(s records.GateState) bool     { return s == records.GateClosedTransition }
func fxF2AtN(ob fxF2HeadChain, n uint64) bool { return ob.Head.AuthorityHead == n }
func fxF2AuditDelta(t *testing.T, fx *pp10ContinuityFixture, before map[int64]fxF2UnknownRow, head authority.HeadInfo) {
	t.Helper()
	payload, err := json.Marshal([]any{string(records.GateClosedTransition), head.AuthorityHead, head.AuthorityHeadDigest.String()})
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	after := fxF2UnknownRows(t, fx)
	for id, old := range before {
		v, ok := after[id]
		if !ok || !reflect.DeepEqual(v, old) {
			t.Fatal("old unknown row changed")
		}
	}
	count := 0
	for id, v := range after {
		if _, ok := before[id]; ok {
			continue
		}
		count++
		if !fxF2UnknownMatches(v, fx.http.e.tenant, want[:]) || fxF2UnknownMatches(v, fx.http.e.tenant+"-wrong", want[:]) || fxF2UnknownMatches(v, fx.http.e.tenant, make([]byte, 32)) {
			t.Fatal("unknown attribution or sensitivity failed")
		}
		t.Logf("F2 new immutable unknown id=%d tenant=%s digest=%x", id, v.tenant, v.digest)
	}
	if count != 1 || len(after) != len(before)+1 {
		t.Fatalf("F2 unknown delta=%d", count)
	}
}
func fxF2Pending(t *testing.T, fx *pp10ContinuityFixture, intent, table, target string, position uint64) {
	t.Helper()
	var gotIntent, kind, gotTable, gotTarget string
	var gotPosition uint64
	var count int
	err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("F2 pending census=%d err=%v", count, err)
	}
	err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT intent_id,kind,grant_table,coalesce(grant_id::text,''),position FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&gotIntent, &kind, &gotTable, &gotTarget, &gotPosition)
	if err != nil || gotIntent != intent || kind != "revoke" || gotTable != table || gotTarget != target || gotPosition != position {
		t.Fatalf("F2 pending identity=%s/%s/%s/%s/%d err=%v", gotIntent, kind, gotTable, gotTarget, gotPosition, err)
	}
}

func fxF2RequireResponse(t *testing.T, r *httptest.ResponseRecorder) {
	t.Helper()
	want := "{\"error\":\"unavailable\"}\n"
	if r == nil || r.Code != 503 || !fxF2BodyMatch(r.Body.String(), want) || !fxF2BodyMatch(want, want) || fxF2BodyMatch(fxF2ExtraField(t, want), want) {
		t.Fatal("F2 exact sanitized refusal or comparator control failed")
	}
}

func fxF2Case(t *testing.T, rig *drillRig, id string) {
	local := *rig
	wire := &fxF2Transport{base: rig.transport, arrived: make(chan struct{}), release: make(chan struct{})}
	local.transport = wire
	// Registered first so it runs last (LIFO), after all resource cleanups:
	// the machine-readable inventory names the attempt-owned Go lifecycle,
	// not Docker, and is consumed by the controller per execution/SOP-fx-run.md.
	t.Cleanup(func() {
		wire.mu.Lock()
		closeErr := wire.closeErr
		wire.mu.Unlock()
		if closeErr != nil {
			t.Errorf("F2 transport close error: %v", closeErr)
		}
		t.Logf(`F2_CLEANUP_CONTRACT {"surface":%q,"resources":["fixture-pools-and-schema","handler-a-pool","handler-b-pool","phase-trigger","phase-function","advisory-blocker","transport-response","transition-hook","worker-a","worker-b"],"docker_ownership":"controller","cleanup_proven":false,"test_failed":%t,"controller_obligations":["capture-exact-owned-acquisitions","preserve-and-hash-evidence","remove-only-exact-owned-resources","verify-each-runtime-absence","fail-closed-on-unknown"]}`, id, t.Failed())
	})
	t.Cleanup(wire.unblock)
	fx := pp10SupplementFixture(t, &local)
	s, table, target := fxF2Seed(t, fx, id)
	if id == "I" {
		var bound string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT grant_id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target).Scan(&bound); err != nil || bound != s.Grant {
			t.Fatalf("inspection request/grant binding got=%s want=%s err=%v", bound, s.Grant, err)
		}
	} else if target != s.Grant {
		t.Fatal("revoke target differs from released grant")
	}
	expected := fxF2Expected(t, fx, id)
	if !fxF2BodyMatch(expected, expected) || fxF2BodyMatch(fxF2ExtraField(t, expected), expected) {
		t.Fatal("projection comparator insensitive")
	}
	// The baseline and both workers use the actual fixture serving client;
	// a second client for the same lineage would have a competing nonce stream.
	fxF2Gate(t, fx, records.GateOpenCurrent)
	base := fxF2Observe(t, fx)
	pos, ack := drillMarkers(t, fx)
	if pos != ack || pos != base.Head.AuthorityHead || len(base.Head.UnresolvedIntents) != 0 {
		t.Fatal("F2 baseline not current")
	}
	var initialPending int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&initialPending); err != nil || initialPending != 0 {
		t.Fatalf("F2 unsettled baseline pending=%d err=%v", initialPending, err)
	}
	a, ap := fxF2Handler(t, fx, fx.serving, "charter_test_fx_f2_a")
	b, bp := fxF2Handler(t, fx, fx.serving, "charter_test_fx_f2_b")
	if ap == bp {
		t.Fatal("workers share backend")
	}
	allowBefore := pp10SurfaceAllows(t, fx, s)
	unknownBefore := fxF2UnknownRows(t, fx)
	release, blocker := fxF2PhasePark(t, fx)
	ctx, cancel := context.WithCancel(fx.http.ctx)
	adone, bdone := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	astart, bstart, ajoin, bjoin := false, false, false, false
	oldFault := records.TransitionFault
	t.Cleanup(func() {
		wire.unblock()
		if err := release(); err != nil {
			t.Errorf("F2 release: %v", err)
		}
		cancel()
		if astart && !ajoin {
			select {
			case <-adone:
			case <-time.After(6 * time.Second):
				t.Error("F2 A failed to join")
			}
		}
		if bstart && !bjoin {
			select {
			case <-bdone:
			case <-time.After(6 * time.Second):
				t.Error("F2 B failed to join")
			}
		}
		records.TransitionFault = oldFault
	})
	astart = true
	go func() { adone <- a.send(ctx, "erin", http.MethodPost, pp10SurfaceRevokePath(s), "") }()
	parked, early := fxF2Wait(t, fx, adone, ap, blocker, "charter_test_fx_f2_a", "UPDATE synthetic_authority_position%", "advisory")
	if early != nil {
		ajoin = true
	}
	if !parked {
		t.Fatalf("A did not reach real phase-one boundary; response=%v", early)
	}
	pending := fxF2Observe(t, fx)
	if !fxF2AtN(pending, base.Head.AuthorityHead) || len(pending.Head.UnresolvedIntents) != 1 || len(pending.Chain) != len(base.Chain)+1 || !reflect.DeepEqual(pending.Chain[:len(base.Chain)], base.Chain) || pending.Chain[len(pending.Chain)-1].Kind != authority.KindIntent {
		t.Fatal("no exact appended phase-zero intent and preserved chain prefix")
	}
	intent := pending.Head.UnresolvedIntents[0]
	fxF2RequireIntent(t, pending, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"])
	if fxF2IntentBound(base, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"]) {
		t.Fatal("early chain passed intent predicate")
	}
	copied := pending
	copied.Chain = append([]authority.Record(nil), pending.Chain...)
	copied.Chain[len(copied.Chain)-1].Slot--
	if fxF2IntentBound(copied, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"]) {
		t.Fatal("copied early-slot record passed structural predicate")
	}
	bstart = true
	go func() {
		bdone <- b.send(context.WithValue(ctx, fxF2ContextKey{}, "B"), "alice", http.MethodGet, s.Path, "")
	}()
	parked, early = fxF2Wait(t, fx, bdone, bp, ap, "charter_test_fx_f2_b", "SELECT true FROM tenants%FOR NO KEY UPDATE", "")
	if early != nil {
		bjoin = true
		fxF2RequireResponse(t, early)
	}
	if !parked {
		t.Fatalf("B did not contend behind actual A; response=%v", early)
	}
	fault := make(chan int, 1)
	records.TransitionFault = func(phase int) bool {
		if phase == 1 {
			select {
			case fault <- phase:
			default:
			}
			return true
		}
		return false
	}
	wire.arm(fx.http.e.tenant, intent, pos+1, true)
	if err := release(); err != nil {
		t.Fatalf("F2 phase park release: %v", err)
	}
	select {
	case <-fault:
	case <-time.After(4 * time.Second):
		t.Fatal("phase one commit/fault not observed")
	}
	select {
	case <-wire.arrived:
		wire.mu.Lock()
		status := wire.headStatus
		wire.mu.Unlock()
		if status != http.StatusOK {
			t.Fatalf("B delivered head status=%d", status)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("B head response not held")
	}
	posAfter, ackAfter := drillMarkers(t, fx)
	if posAfter != pos+1 || ackAfter != pos {
		t.Fatalf("phase one tuple got %d/%d", posAfter, ackAfter)
	}
	fxF2Pending(t, fx, intent, table, target, pos+1)
	after := fxF2Observe(t, fx)
	if !fxF2AtN(after, base.Head.AuthorityHead) || !reflect.DeepEqual(after.Chain, pending.Chain) {
		t.Fatal("authority position or signed pending chain changed")
	}
	fxF2RequireIntent(t, after, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"])
	state := fxF2Gate(t, fx, records.GateClosedTransition)
	if !fxF2Closed(state) || fxF2Closed(records.GateOpenCurrent) {
		t.Fatal("closed predicate insensitive")
	}
	wire.unblock()
	select {
	case r := <-adone:
		ajoin = true
		fxF2RequireResponse(t, r)
	case <-time.After(5 * time.Second):
		t.Fatal("A did not return")
	}
	select {
	case r := <-bdone:
		bjoin = true
		fxF2RequireResponse(t, r)
	case <-time.After(5 * time.Second):
		t.Fatal("original B did not return")
	}
	if wire.hitCount() < 1 {
		t.Fatal("resolver append filter did not observe the matching attempt")
	}
	if pp10SurfaceAllows(t, fx, s) != allowBefore {
		t.Fatal("F2 refusal wrote allow")
	}
	fxF2AuditDelta(t, fx, unknownBefore, after.Head)
	final := fxF2Observe(t, fx)
	fxF2RequireIntent(t, final, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"])
	if !fxF2AtN(final, base.Head.AuthorityHead) || !reflect.DeepEqual(final.Chain, pending.Chain) {
		t.Fatal("head or signed pending chain changed after original B")
	}
	p, q := drillMarkers(t, fx)
	if p != pos+1 || q != pos {
		t.Fatal("resolver changed pending markers")
	}
	fxF2Pending(t, fx, intent, table, target, pos+1)
	fxF2Gate(t, fx, records.GateClosedTransition)
	t.Logf("F2 surface=%s tenant=%s grant=%s target=%s A_pid=%d B_pid=%d blocker=%d N=%d pending=%s filter_hits=%d", id, fx.http.e.tenant, s.Grant, target, ap, bp, blocker, pos, intent, wire.hitCount())
}

// The control uses a different tenant and the same actual observers and
// predicates. It proves real allow and unknown rows, real open and closed
// gates, and independently signed N/N+1 chains; it is not the race evidence.
func fxF2Controls(t *testing.T, rig *drillRig, id string) {
	local := *rig
	wire := &fxF2Transport{base: rig.transport, arrived: make(chan struct{}), release: make(chan struct{})}
	local.transport = wire
	t.Cleanup(wire.unblock)
	fx := pp10SupplementFixture(t, &local)
	s, table, target := fxF2Seed(t, fx, id)
	wantBody := fxF2Expected(t, fx, id)
	open := fxF2Gate(t, fx, records.GateOpenCurrent)
	if fxF2Closed(open) {
		t.Fatal("closed predicate accepted actual open gate")
	}
	base := fxF2Observe(t, fx)
	if !fxF2AtN(base, base.Head.AuthorityHead) || len(base.Chain) == 0 {
		t.Fatal("missing independent verified chain")
	}
	allows := pp10SurfaceAllows(t, fx, s)
	good := fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, "")
	if good.Code != 200 || !fxF2BodyMatch(good.Body.String(), wantBody) || fxF2BodyMatch(fxF2ExtraField(t, wantBody), wantBody) || pp10SurfaceAllows(t, fx, s) != allows+1 {
		t.Fatal("positive allow/body observer failed")
	}
	if pp10SurfaceAllows(t, fx, s)-allows == 0 {
		t.Fatal("zero-allow comparator accepted a real allow")
	}
	old := records.TransitionFault
	t.Cleanup(func() { records.TransitionFault = old })
	records.TransitionFault = func(phase int) bool { return phase == 1 }
	fxF2RequireResponse(t, fx.http.send(fx.http.ctx, "erin", http.MethodPost, pp10SurfaceRevokePath(s), ""))
	records.TransitionFault = old
	pending := fxF2Observe(t, fx)
	if len(pending.Head.UnresolvedIntents) != 1 || !fxF2AtN(pending, base.Head.AuthorityHead) {
		t.Fatal("control pending intent missing")
	}
	intent := pending.Head.UnresolvedIntents[0]
	fxF2RequireIntent(t, pending, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"])
	wire.arm(fx.http.e.tenant, intent, base.Head.AuthorityHead+1, false)
	before := fxF2UnknownRows(t, fx)
	allow := pp10SurfaceAllows(t, fx, s)
	closed := fxF2Gate(t, fx, records.GateClosedTransition)
	if !fxF2Closed(closed) {
		t.Fatal("actual closed control rejected")
	}
	fxF2RequireResponse(t, fx.http.send(fx.http.ctx, "alice", http.MethodGet, s.Path, ""))
	if pp10SurfaceAllows(t, fx, s) != allow || wire.hitCount() == 0 {
		t.Fatal("closed control missing zero allow or resolver filter")
	}
	fxF2AuditDelta(t, fx, before, pending.Head)
	final := fxF2Observe(t, fx)
	fxF2RequireIntent(t, final, fx.http.e.tenant, intent, table, target, fx.http.e.users["erin"])
	if !fxF2AtN(final, base.Head.AuthorityHead) {
		t.Fatal("closed control head changed")
	}

	other := pp10SupplementFixture(t, rig)
	otherSurface, _, _ := fxF2Seed(t, other, id)
	otherBefore := fxF2Observe(t, other)
	other.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(otherSurface), "", 204)
	otherAfter := fxF2Observe(t, other)
	if !fxF2AtN(otherBefore, otherBefore.Head.AuthorityHead) || otherAfter.Head.AuthorityHead != otherBefore.Head.AuthorityHead+1 || fxF2AtN(otherAfter, otherBefore.Head.AuthorityHead) {
		t.Fatal("head comparator failed real N/N+1 control")
	}
	t.Logf("F2 controls surface=%s real_allow=1 real_unknown=1 real_open=%s real_closed=%s signed_opposite_head=%d->%d", id, open, closed, otherBefore.Head.AuthorityHead, otherAfter.Head.AuthorityHead)
}

func fxF2Row(t *testing.T, rig *drillRig) string {
	for _, id := range []string{"M", "I", "L", "A"} {
		id := id
		t.Run(id, func(t *testing.T) {
			t.Run("race", func(t *testing.T) { fxF2Case(t, rig, id) })
			if !t.Failed() {
				t.Run("controls", func(t *testing.T) { fxF2Controls(t, rig, id) })
			}
		})
	}
	if t.Failed() {
		return "FAILED: see F2 assertions"
	}
	return "four identified same-grant phase-one-first races, original sanitized refusals, attributed unknowns, closed gate and head N"
}
