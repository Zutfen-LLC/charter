//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-29-W2DRILL (SPEC-FAIL remedy for the native-only wave-2 candidate
// 4e9b0149): folds the native arms A/C/D into the physical drill rig —
// two PostgreSQL clusters (pgA live, pgB restored copy with its OWN
// serving login) plus the separately provisioned mTLS AC — so the ledger
// Next legs the native fixture could not supply are executed here:
//
//   - Arm A (resolution vs admission, both orders, true concurrent
//     same-coordinate CAS at a transport barrier): cancel reason and
//     exact counts asserted; M/I/L/A successor-gate reads (503 while the
//     winner owns the slot, 200 after its exact terminal completion)
//     with per-surface allow deltas — the legs SPEC left PARTIAL.
//   - Arm B (handoff vs admission, both orders): winner parked in flight
//     at its pending-fence marker INSERT holding the tenant boundary,
//     loser PROVEN a PG Lock waiter by application_name, then refused
//     cas_stale with exactly one P0+P1 pair landed. This arm is honestly
//     service-ordering evidence: the same-cluster loser is serialized by
//     the boundary and its RunFenceAppend precheck wraps the cas_stale
//     APIError without dispatching an append (SPEC omission 3).
//   - Arm C (raw fence-P0 CAS, both orders): the genuine AC CAS proof —
//     identical pre-race coordinates, both P0s simultaneously in flight,
//     loser P0 dispatched and refused 409 cas_stale at the AC, loser P1
//     refused at original AND refreshed coordinates. The handoff winner
//     is finished through the service resume path and the pgB copy —
//     with its own serving login, unaffected by the pgA-cluster barrier
//     NOLOGIN — serves M/I/L/A 200 (the target-200 leg the native
//     same-cluster copy omitted, SPEC omission 2).
//   - Arm D (stale/duplicate terminals, exact): refreshed-head retries
//     of recovery_complete and lineage_grant under a fresh owner and
//     after clearance x2, PLUS the mismatched-binding variants SPEC
//     found missing (old lineage_grant payload under the fresh recovery
//     binding; old lineage_handoff_complete under fresh binding, under
//     its old binding, and post-clearance), with per-owner terminal
//     counts staying exactly 1.
//
// The native file pp10continuity_q29w2_native_test.go stays intact; its
// native-scoped sub-credit is recorded separately and not re-claimed here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-29-W2DRILL", drillRowQ29W2Drill})
}

// q29w2dCustody registers the machine-readable custody contract FIRST in
// the row (LIFO: it runs last and reflects the final failure state).
func q29w2dCustody(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		t.Logf(`Q29W2D_CUSTODY {"arm":"Q-29-W2DRILL","resources":["drill-namespaces-pgA-pgB-ac","fixture-schemas","transport-barrier-or-marker-park"],"docker_ownership":"controller","cleanup_proven":false,"test_failed":%t,"controller_obligations":["capture-exact-owned-acquisitions","preserve-and-hash-evidence","remove-only-exact-owned-resources","verify-each-runtime-absence","fail-closed-on-unknown"],"note":"drill namespace cleanup is the pp10_drill.sh controller obligation; this emission is pre-cleanup"}`, t.Failed())
	})
}

func q29w2dCASStale(t *testing.T, err error, what string) {
	t.Helper()
	var api *authority.APIError
	if !errors.As(err, &api) || api.Code != "cas_stale" {
		t.Fatalf("Q29W2D %s: want cas_stale APIError, got %v", what, err)
	}
	t.Logf("Q29W2D %s refused cas_stale: %v", what, err)
}

func q29w2dChain(t *testing.T, fx *pp10ContinuityFixture) []authority.Record {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// q29w2dCountKindID counts records of one kind whose named JSON payload
// field equals want (empty field counts every record of the kind).
func q29w2dCountKindID(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind, field, want string) int {
	t.Helper()
	n := 0
	for _, rec := range q29w2dChain(t, fx) {
		if rec.Kind != kind {
			continue
		}
		if field == "" {
			n++
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(rec.Payload, &fields) != nil {
			continue
		}
		var got string
		if json.Unmarshal(fields[field], &got) == nil && got == want {
			n++
		}
	}
	return n
}

// q29w2dCountCancelReason counts cancels for one intent with the exact
// durable reason (SPEC: the native Arm A legs never asserted it).
func q29w2dCountCancelReason(t *testing.T, fx *pp10ContinuityFixture, intent, reason string) int {
	t.Helper()
	n := 0
	for _, rec := range q29w2dChain(t, fx) {
		if rec.Kind != authority.KindCancel {
			continue
		}
		var p authority.CancelPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intent && p.Reason == reason {
			n++
		}
	}
	return n
}

// q29w2dCompleteEmptyAndReopen captures+fences via the positive barrier
// (which leaves the serving login NOLOGIN by design), then attests and
// completes; the caller optionally resolves intents between capture and
// attest. Reopen (guarded requalification + LOGIN + pool reset) is a
// separate step because it is only legal after exact terminal completion.
func q29w2dCaptureEmpty(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, id string, gen uint64) (*recovery.Capture, pp10BarrierReceipt) {
	t.Helper()
	var proof pp10BarrierReceipt
	capture := pp10CompleteEmptyRecovery(t, fx, svc, id, gen, &proof)
	return capture, proof
}

func q29w2dAttestCompleteReopen(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, id string, gen uint64, proof pp10BarrierReceipt) {
	t.Helper()
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, id, gen); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, gen); err != nil {
		t.Fatal(err)
	}
	pp10ReopenAfterQualification(t, fx, proof)
}

// --- transport barrier (native Arm A/C mechanism, q29w2d-renamed) ------

type q29w2dBarrier struct {
	base      http.RoundTripper
	mu        sync.Mutex
	contended map[string]bool
	gates     map[string]chan struct{}
	released  map[string]bool
	seen      map[string]bool
	arrived   chan string
	firstReq  map[string]authority.AppendRequest
	statuses  map[string]int
}

func q29w2dNewBarrier(base http.RoundTripper, classes ...string) *q29w2dBarrier {
	b := &q29w2dBarrier{
		base: base, contended: map[string]bool{}, gates: map[string]chan struct{}{},
		released: map[string]bool{}, seen: map[string]bool{},
		arrived: make(chan string, 8), firstReq: map[string]authority.AppendRequest{},
		statuses: map[string]int{},
	}
	for _, c := range classes {
		b.contended[c] = true
		b.gates[c] = make(chan struct{})
	}
	return b
}

func (b *q29w2dBarrier) release(class string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.released[class] {
		b.released[class] = true
		close(b.gates[class])
	}
}

func (b *q29w2dBarrier) first(class string) authority.AppendRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.firstReq[class]
}

func (b *q29w2dBarrier) status(class string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statuses[class]
}

func (b *q29w2dBarrier) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/append" {
		return b.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	var req authority.AppendRequest
	if err := json.Unmarshal(body, &req); err != nil {
		request.Body = io.NopCloser(strings.NewReader(string(body)))
		return b.base.RoundTrip(request)
	}
	class := q29w2dClassOf(req)
	b.mu.Lock()
	_, contended := b.contended[class]
	var gate chan struct{}
	if contended {
		gate = b.gates[class]
		if !b.seen[class] {
			b.seen[class] = true
			b.firstReq[class] = req
			b.arrived <- class
		}
	}
	b.mu.Unlock()
	if contended {
		select {
		case <-gate:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}
	request.Body = io.NopCloser(strings.NewReader(string(body)))
	request.ContentLength = int64(len(body))
	resp, err := b.base.RoundTrip(request)
	if contended && resp != nil {
		b.mu.Lock()
		b.statuses[class] = resp.StatusCode
		b.mu.Unlock()
	}
	return resp, err
}

func q29w2dClassOf(req authority.AppendRequest) string {
	switch req.Kind {
	case authority.KindCancel:
		return "cancel"
	case authority.KindRecoveryAdmission:
		return "recovery"
	case authority.KindLineageFence:
		return "handoff"
	case authority.KindFencePending:
		var fp authority.FencePendingPayload
		if json.Unmarshal(req.Payload, &fp) == nil {
			return fp.ControlClass
		}
	}
	return ""
}

func q29w2dAwaitArrivals(t *testing.T, b *q29w2dBarrier, classes ...string) {
	t.Helper()
	seen := map[string]bool{}
	deadline := time.After(15 * time.Second)
	for len(seen) < len(classes) {
		select {
		case c := <-b.arrived:
			seen[c] = true
		case <-deadline:
			t.Fatalf("Q29W2D contenders never both reached the barrier: seen=%v want=%v", seen, classes)
		}
	}
}

// --- Arm A: resolution vs admission, both orders (.1/.2) ----------------

func q29w2dArmAResolutionFirst(t *testing.T, r *drillRig) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	intent := "q29w2d-res-race-cancel"
	intentRecord := pp10AppendSyntheticIntent(t, fx, intent, "00000000-0000-4000-8000-000000000029")

	barrier := q29w2dNewBarrier(r.transport, "cancel", "recovery")
	fx.serving = authority.NewClient(r.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, barrier).WithLineage(fx.lineage)
	fx.operatorTransport.Use(barrier)
	t.Cleanup(func() { fx.operatorTransport.Use(r.transport) })
	lineageDrillStart(t, fx, fx.lineage)

	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()

	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { readDone <- fx.http.send(ctx, "alice", http.MethodGet, surfaces[0].Path, "") }()
	q29w2dAwaitArrivals(t, barrier, "cancel")

	type admRes struct {
		id  string
		gen uint64
		err error
	}
	admDone := make(chan admRes, 1)
	go func() {
		id, gen, err := svc.Admission(ctx, fx.http.e.tenant)
		admDone <- admRes{id, gen, err}
	}()
	q29w2dAwaitArrivals(t, barrier, "recovery")
	select {
	case <-admDone:
		t.Fatal("Q29W2D admission completed while its P0 was still parked at the barrier")
	default:
	}
	select {
	case <-readDone:
		t.Fatal("Q29W2D resolver completed while its cancel was still parked at the barrier")
	default:
	}
	cancelReq := barrier.first("cancel")
	recReq := barrier.first("recovery")
	if cancelReq.Kind != authority.KindCancel || cancelReq.ExpectedSlot != recReq.ExpectedSlot || cancelReq.ExpectedAuthorityHead != recReq.ExpectedAuthorityHead {
		t.Fatalf("Q29W2D contenders do not carry identical CAS coordinates: cancel=%+v recovery=%+v", cancelReq, recReq)
	}
	t.Logf("Q29W2D cancel-first same coordinates: slot=%d head=%d", cancelReq.ExpectedSlot, cancelReq.ExpectedAuthorityHead)

	barrier.release("cancel")
	select {
	case resp := <-readDone:
		if resp.Code == http.StatusOK || strings.Contains(resp.Body.String(), "protected fixture body") {
			t.Fatalf("Q29W2D resolution-first resolver returned protected output: status=%d", resp.Code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D resolution-first read did not finish after cancel release")
	}
	if st := barrier.status("cancel"); st != http.StatusOK {
		t.Fatalf("Q29W2D winning cancel dispatch status=%d want 200", st)
	}
	barrier.release("recovery")
	var res admRes
	select {
	case res = <-admDone:
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D losing admission never terminated")
	}
	if res.id != "" || res.gen != 0 {
		t.Fatalf("Q29W2D losing admission returned identity %q/%d", res.id, res.gen)
	}
	q29w2dCASStale(t, res.err, "losing admission P0 after parked cancel won")
	if st := barrier.status("recovery"); st != http.StatusConflict {
		t.Fatalf("Q29W2D losing admission P0 dispatch status=%d want 409 cas_stale", st)
	}
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q29W2D losing admission installed an owner: %+v err=%v", head.ControlSlot, err)
	}
	if n := q29w2dCountCancelReason(t, fx, intent, "subject_absent"); n != 1 {
		t.Fatalf("Q29W2D resolution-first terminal cancel(subject_absent) count=%d want exactly 1", n)
	}
	fx.operatorTransport.Use(r.transport)
	freshID, freshGen, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	// Successor gate: while the fresh owner holds the slot every surface
	// refuses with its allow delta exactly 0 (pp10SurfaceRead asserts).
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	capture, proof := q29w2dCaptureEmpty(t, fx, svc, freshID, freshGen)
	captured := 0
	for _, record := range capture.Chain {
		if record.Kind == authority.KindCancel && record.Slot > intentRecord.Slot {
			captured++
		}
	}
	if captured != 1 {
		t.Fatalf("Q29W2D immutable capture contains raced cancel %d times, want exactly 1", captured)
	}
	q29w2dAttestCompleteReopen(t, fx, svc, freshID, freshGen, proof)
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", freshID); n != 1 {
		t.Fatalf("Q29W2D fresh recovery_complete count=%d want exactly 1", n)
	}
	// Reopen: the exact terminal completion reopens every surface.
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	t.Logf("Q29W2D armA cancel-first GREEN (reason+counts+successor-gate+reopen)")
}

func q29w2dArmARecoveryFirst(t *testing.T, r *drillRig) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	intent := "q29w2d-res-race-recovery"
	pp10AppendSyntheticIntent(t, fx, intent, "00000000-0000-4000-8000-00000000002a")

	barrier := q29w2dNewBarrier(r.transport, "cancel", "recovery")
	fx.serving = authority.NewClient(r.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, barrier).WithLineage(fx.lineage)
	fx.operatorTransport.Use(barrier)
	t.Cleanup(func() { fx.operatorTransport.Use(r.transport) })
	lineageDrillStart(t, fx, fx.lineage)

	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()

	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { readDone <- fx.http.send(ctx, "alice", http.MethodGet, surfaces[0].Path, "") }()
	q29w2dAwaitArrivals(t, barrier, "cancel")

	type admRes struct {
		id  string
		gen uint64
		err error
	}
	admDone := make(chan admRes, 1)
	go func() {
		id, gen, err := svc.Admission(ctx, fx.http.e.tenant)
		admDone <- admRes{id, gen, err}
	}()
	q29w2dAwaitArrivals(t, barrier, "recovery")
	select {
	case <-admDone:
		t.Fatal("Q29W2D admission completed while its P0 was still parked at the barrier")
	default:
	}
	select {
	case <-readDone:
		t.Fatal("Q29W2D resolver completed while its cancel was still parked at the barrier")
	default:
	}
	cancelReq := barrier.first("cancel")
	recReq := barrier.first("recovery")
	if cancelReq.Kind != authority.KindCancel || cancelReq.ExpectedSlot != recReq.ExpectedSlot || cancelReq.ExpectedAuthorityHead != recReq.ExpectedAuthorityHead {
		t.Fatalf("Q29W2D contenders do not carry identical CAS coordinates: cancel=%+v recovery=%+v", cancelReq, recReq)
	}
	t.Logf("Q29W2D recovery-first same coordinates: slot=%d head=%d", cancelReq.ExpectedSlot, cancelReq.ExpectedAuthorityHead)

	barrier.release("recovery")
	var res admRes
	select {
	case res = <-admDone:
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D winning admission never completed")
	}
	if res.err != nil || res.id == "" || res.gen == 0 {
		t.Fatalf("Q29W2D winning admission result mismatch: %+v", res)
	}
	barrier.release("cancel")
	select {
	case resp := <-readDone:
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("Q29W2D recovery-first losing release status=%d want 503", resp.Code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D losing resolver never terminated")
	}
	if st := barrier.status("cancel"); st != http.StatusForbidden {
		t.Fatalf("Q29W2D losing cancel dispatch status=%d want 403 (fenced lineage)", st)
	}
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != res.id || head.ControlSlot.Generation != res.gen {
		t.Fatalf("Q29W2D recovery winner owner mismatch: %+v err=%v", head.ControlSlot, err)
	}
	if len(head.UnresolvedIntents) != 1 || head.UnresolvedIntents[0] != intent {
		t.Fatalf("Q29W2D losing resolver disturbed the unresolved intent: %v", head.UnresolvedIntents)
	}
	if n := q29w2dCountCancelReason(t, fx, intent, "subject_absent"); n != 0 {
		t.Fatalf("Q29W2D recovery-first cancel(subject_absent) count=%d want exactly 0", n)
	}
	// All-surfaces successor gate while recovery owns the slot.
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	fx.operatorTransport.Use(r.transport)
	capture, proof := q29w2dCaptureEmpty(t, fx, svc, res.id, res.gen)
	pp10ResolveByRecovery(t, fx, svc, intent, res.gen, capture)
	q29w2dAttestCompleteReopen(t, fx, svc, res.id, res.gen, proof)
	if n := q29w2dCountCancelReason(t, fx, intent, "subject_absent"); n != 0 {
		t.Fatalf("Q29W2D recovery-first final cancel count=%d want exactly 0", n)
	}
	progress := 0
	for _, rec := range q29w2dChain(t, fx) {
		if rec.Kind != authority.KindReplayProgress {
			continue
		}
		var p authority.ReplayProgressPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intent && p.Disposition == "subject_absent" {
			progress++
		}
	}
	if progress != 1 {
		t.Fatalf("Q29W2D recovery resolution progress count=%d want exactly 1", progress)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", res.id); n != 1 {
		t.Fatalf("Q29W2D recovery_complete count=%d want exactly 1", n)
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	t.Logf("Q29W2D armA recovery-first GREEN (all-surfaces gate + reopen)")
}

// --- Arm B: parked winner at marker + Lock waiter (service ordering) ---

func q29w2dObserveWaiter(t *testing.T, fx *pp10ContinuityFixture, app string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var pid int32
		var query, waitEvent string
		var blockers []int32
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT pid,query,wait_event,pg_blocking_pids(pid) FROM pg_stat_activity WHERE application_name=$1 AND state='active' AND wait_event_type='Lock' AND query LIKE '%FOR NO KEY UPDATE%'`, app).Scan(&pid, &query, &waitEvent, &blockers)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if len(blockers) == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		t.Logf("Q29W2D parked waiter pid=%d application=%s wait_type=Lock wait_event=%s query=%q blockers=%v", pid, app, waitEvent, query, blockers)
		return int(blockers[0])
	}
	t.Fatal("Q29W2D loser never observed as a boundary Lock waiter by application_name while the winner was parked")
	return 0
}

func q29w2dLoserPool(t *testing.T, fx *pp10ContinuityFixture, class string) *pgxpool.Pool {
	t.Helper()
	cfg := fx.guarded.Config().Copy()
	cfg.MaxConns = 2
	cfg.MinConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = "q29w2d-" + class + "-loser"
	pool, err := pgxpool.NewWithConfig(fx.http.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// q29w2dParkAtMarker installs the advisory park trigger on the fixture's
// synthetic_fence_pending and takes the park advisory lock on a dedicated
// blocker session. The returned release commits the blocker session once.
// Drop cleanups are registered function-first so LIFO drops trigger first.
func q29w2dParkAtMarker(t *testing.T, fx *pp10ContinuityFixture, ctx context.Context) func() {
	t.Helper()
	fx.http.exec(t, fmt.Sprintf(`CREATE FUNCTION q29w2d_park_marker() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(%d, %d); RETURN NEW; END $$`, f02ParkKey1, f02ParkKey2))
	t.Cleanup(func() {
		if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION IF EXISTS q29w2d_park_marker()`); err != nil {
			t.Errorf("Q29W2D drop park function: %v", err)
		}
	})
	fx.http.exec(t, `CREATE TRIGGER q29w2d_park_marker_trg BEFORE INSERT ON synthetic_fence_pending FOR EACH ROW EXECUTE FUNCTION q29w2d_park_marker()`)
	t.Cleanup(func() {
		if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER IF EXISTS q29w2d_park_marker_trg ON synthetic_fence_pending`); err != nil {
			t.Errorf("Q29W2D drop park trigger: %v", err)
		}
	})
	blocker, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	var cleanupErr error
	begun := false
	release := func() {
		once.Do(func() {
			if begun {
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				tag, err := blocker.Exec(cctx, "COMMIT")
				ccancel()
				if err != nil || tag.String() != "COMMIT" {
					conn := blocker.Hijack()
					closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
					closeErr := conn.Close(closeCtx)
					closeCancel()
					cleanupErr = fmt.Errorf("Q29W2D blocker COMMIT tag=%s err=%v; connection close err=%v", tag.String(), err, closeErr)
					return
				}
			}
			blocker.Release()
		})
	}
	t.Cleanup(func() {
		release()
		if cleanupErr != nil {
			t.Errorf("Q29W2D blocker cleanup: %v", cleanupErr)
		}
	})
	if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	begun = true
	if _, err := blocker.Exec(ctx, fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
		t.Fatal(err)
	}
	return release
}

func q29w2dAwaitMarkerPark(t *testing.T, fx *pp10ContinuityFixture, ctx context.Context, winDone any) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	parked := false
	for time.Now().Before(deadline) && !parked {
		var ok bool
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE state='active' AND wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%INSERT INTO synthetic_fence_pending%')`).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		parked = ok
		if !parked {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !parked {
		t.Fatal("Q29W2D winner never parked at its pending-fence marker insert")
	}
}

func q29w2dArmBParkedWinner(t *testing.T, r *drillRig, winner string) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant

	var target *pp10ContinuityFixture
	var next *authority.LineageKey
	if winner == "handoff" {
		var err error
		next, err = authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		drillDump(t, r, fx)
		target = lineageDrillCopy(t, r, fx, next)
		defer lineageDrillCloseCopy(target)
	}

	pre, err := fx.operator.Head(ctx, tenant)
	if err != nil || pre.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q29W2D parked-winner race requires the exact empty shared slot: %+v err=%v", pre.ControlSlot, err)
	}
	baseLineageFence := q29w2dCountKindID(t, fx, authority.KindLineageFence, "", "")
	baseRecoveryAdmission := q29w2dCountKindID(t, fx, authority.KindRecoveryAdmission, "", "")
	if next == nil {
		var err error
		next, err = authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
	}
	releaseBlocker := q29w2dParkAtMarker(t, fx, ctx)

	loserClass := "handoff"
	if winner == "handoff" {
		loserClass = "recovery"
	}
	loserPool := q29w2dLoserPool(t, fx, loserClass)

	type winRes struct {
		id  string
		gen uint64
		err error
	}
	winDone := make(chan winRes, 1)
	if winner == "recovery" {
		svc, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			id, gen, err := svc.Admission(ctx, tenant)
			winDone <- winRes{id, gen, err}
		}()
	} else {
		svc, err := handoff.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			err := svc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
			winDone <- winRes{err: err}
		}()
	}
	q29w2dAwaitMarkerPark(t, fx, ctx, winDone)
	select {
	case res := <-winDone:
		t.Fatalf("Q29W2D winner completed before its marker park was observed: %+v", res)
	default:
	}

	loserDone := make(chan error, 1)
	if loserClass == "handoff" {
		svc, err := handoff.NewService(fx.operator, loserPool)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			loserDone <- svc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
		}()
	} else {
		svc, err := recovery.NewService(fx.operator, loserPool)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _, err := svc.Admission(ctx, tenant)
			loserDone <- err
		}()
	}
	blockerPid := q29w2dObserveWaiter(t, fx, "q29w2d-"+loserClass+"-loser")
	_ = blockerPid
	select {
	case res := <-winDone:
		t.Fatalf("Q29W2D winner completed while parked and loser queued: %+v", res)
	default:
	}
	releaseBlocker()

	var wres winRes
	select {
	case wres = <-winDone:
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D parked winner never completed after release")
	}
	var lerr error
	select {
	case lerr = <-loserDone:
	case <-time.After(20 * time.Second):
		t.Fatal("Q29W2D parked loser never terminated after winner release")
	}
	if lerr == nil {
		t.Fatal("Q29W2D loser succeeded against the parked winner's fence")
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.SlotHead != pre.SlotHead+2 {
		t.Fatalf("Q29W2D slot head=%d want pre+2=%d (exactly one P0+P1 pair landed)", head.SlotHead, pre.SlotHead+2)
	}
	if winner == "recovery" {
		if wres.err != nil || wres.id == "" || wres.gen != pre.CompletionCount+1 {
			t.Fatalf("Q29W2D recovery winner result mismatch: %+v pre=%+v", wres, pre)
		}
		if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != wres.id || head.ControlSlot.Generation != wres.gen {
			t.Fatalf("Q29W2D recovery winner owner mismatch: %+v", head.ControlSlot)
		}
		// Honest label (SPEC omission 3): the same-cluster loser queued
		// on the boundary, then RunFenceAppend's Head precheck refused
		// the occupied slot as ErrControlSlotOwned wrapping the exact
		// cas_stale APIError — no loser append was dispatched. Genuine
		// AC dispatch contention is Arm C below.
		if !errors.Is(lerr, records.ErrControlSlotOwned) {
			t.Fatalf("Q29W2D handoff loser refusal=%v want ErrControlSlotOwned (precheck ordering leg)", lerr)
		}
		q29w2dCASStale(t, lerr, "handoff loser at RunFenceAppend precheck (boundary waiter leg)")
		if n := q29w2dCountKindID(t, fx, authority.KindLineageFence, "", ""); n != baseLineageFence {
			t.Fatalf("Q29W2D loser lineage_fence count=%d want baseline=%d", n, baseLineageFence)
		}
		if n := q29w2dCountKindID(t, fx, authority.KindRecoveryAdmission, "recovery_id", wres.id); n != 1 {
			t.Fatalf("Q29W2D winner recovery_admission count=%d want exactly 1", n)
		}
		if n := q29w2dCountKindID(t, fx, authority.KindFencePending, "op_id", wres.id); n != 1 {
			t.Fatalf("Q29W2D winner fence_pending count=%d want exactly 1", n)
		}
		lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
		svc, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		_, proof := q29w2dCaptureEmpty(t, fx, svc, wres.id, wres.gen)
		q29w2dAttestCompleteReopen(t, fx, svc, wres.id, wres.gen, proof)
		lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
		t.Logf("Q29W2D armB recovery-wins GREEN (waiter+precheck ordering; gate+reopen)")
		return
	}
	// winner == handoff: fence lands, service refuses absent drain
	// evidence and retains the fence as closed owner.
	if wres.err == nil || !strings.Contains(fmt.Sprint(wres.err), "positive drain evidence required") {
		t.Fatalf("Q29W2D handoff winner result=%v want positive-drain-required refusal after fence", wres.err)
	}
	if head.ControlSlot.Kind != "handoff" || head.ControlSlot.ID == "" || head.ControlSlot.Generation != pre.AuthorityHead+1 {
		t.Fatalf("Q29W2D handoff winner owner mismatch: %+v pre-head=%d", head.ControlSlot, pre.AuthorityHead)
	}
	if !errors.Is(lerr, records.ErrControlSlotOwned) {
		t.Fatalf("Q29W2D recovery loser refusal=%v want ErrControlSlotOwned (precheck ordering leg)", lerr)
	}
	q29w2dCASStale(t, lerr, "recovery loser against parked handoff winner (boundary waiter leg)")
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryAdmission, "", ""); n != baseRecoveryAdmission {
		t.Fatalf("Q29W2D loser recovery_admission count=%d want baseline=%d", n, baseRecoveryAdmission)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindLineageFence, "handoff_id", head.ControlSlot.ID); n != 1 {
		t.Fatalf("Q29W2D winner lineage_fence count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindFencePending, "op_id", head.ControlSlot.ID); n != 1 {
		t.Fatalf("Q29W2D winner fence_pending count=%d want exactly 1", n)
	}
	// Both-copies successor gate while the handoff fence is retained.
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, target, surfaces, http.StatusServiceUnavailable)
	t.Logf("Q29W2D armB handoff-wins GREEN (waiter+precheck ordering; both-copies gate)")
}

// --- Arm C: raw same-coordinate fence-P0 CAS, both orders (.3/.4) ------

func q29w2dRawCASRace(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, winner string) (pre authority.HeadInfo, winID string, winGen uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	pre, err := fx.operator.Head(ctx, tenant)
	if err != nil || pre.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q29W2D raw CAS requires the exact empty shared slot: %+v err=%v", pre.ControlSlot, err)
	}
	recID, hofID := "q29w2drawrec01", "q29w2drawhof01"
	recGen := pre.CompletionCount + 1
	hofGen := pre.AuthorityHead + 1
	recP1 := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant,
		Payload:      mustPP10JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: recID, Generation: recGen, PriorLineage: pre.ActiveLineage}),
		ExpectedSlot: pre.SlotHead + 2, ExpectedAuthorityHead: pre.AuthorityHead,
		Admission: &authority.AdmissionBinding{Kind: "recovery", ID: recID, Generation: recGen}}
	hofP1 := &authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant,
		Payload:      mustPP10JSON(t, authority.LineageFencePayload{HandoffID: hofID, Generation: hofGen, PriorLineage: pre.ActiveLineage, Reason: "q29w2d raw CAS", ActorID: "guarded-operator"}),
		ExpectedSlot: pre.SlotHead + 2, ExpectedAuthorityHead: pre.AuthorityHead,
		Admission: &authority.AdmissionBinding{Kind: "handoff", ID: hofID, Generation: hofGen}}
	recP0 := &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant,
		Payload:      mustPP10JSON(t, authority.FencePendingPayload{ControlClass: "recovery", OpID: recID, Generation: recGen, Request: *recP1}),
		ExpectedSlot: pre.SlotHead + 1, ExpectedAuthorityHead: pre.AuthorityHead}
	hofP0 := &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant,
		Payload:      mustPP10JSON(t, authority.FencePendingPayload{ControlClass: "handoff", OpID: hofID, Generation: hofGen, Request: *hofP1}),
		ExpectedSlot: pre.SlotHead + 1, ExpectedAuthorityHead: pre.AuthorityHead}

	barrier := q29w2dNewBarrier(r.transport, "recovery", "handoff")
	fx.operatorTransport.Use(barrier)
	t.Cleanup(func() { fx.operatorTransport.Use(r.transport) })

	baseWinKind := q29w2dCountKindID(t, fx, authority.KindRecoveryAdmission, "", "")
	baseLoseKind := q29w2dCountKindID(t, fx, authority.KindLineageFence, "", "")
	if winner == "handoff" {
		baseWinKind, baseLoseKind = baseLoseKind, baseWinKind
	}

	type appendRes struct {
		rec *authority.Record
		err error
	}
	recDone := make(chan appendRes, 1)
	hofDone := make(chan appendRes, 1)
	winDone, loseDone := recDone, hofDone
	winP0, loseP0 := recP0, hofP0
	winP1, loseP1 := recP1, hofP1
	winClass, loseClass := "recovery", "handoff"
	winID, winGen = recID, recGen
	if winner == "handoff" {
		winDone, loseDone = hofDone, recDone
		winP0, loseP0 = hofP0, recP0
		winP1, loseP1 = hofP1, recP1
		winClass, loseClass = "handoff", "recovery"
		winID, winGen = hofID, hofGen
	}
	go func() {
		rec, _, err := fx.operator.Append(ctx, winP0)
		winDone <- appendRes{rec, err}
	}()
	q29w2dAwaitArrivals(t, barrier, winClass)
	go func() {
		rec, _, err := fx.operator.Append(ctx, loseP0)
		loseDone <- appendRes{rec, err}
	}()
	q29w2dAwaitArrivals(t, barrier, loseClass)
	for _, class := range []string{"recovery", "handoff"} {
		first := barrier.first(class)
		if first.Kind != authority.KindFencePending || first.ExpectedSlot != pre.SlotHead+1 || first.ExpectedAuthorityHead != pre.AuthorityHead {
			t.Fatalf("Q29W2D %s P0 does not carry the shared same coordinate: %+v", class, first)
		}
	}
	barrier.release(winClass)
	var wres appendRes
	select {
	case wres = <-winDone:
	case <-time.After(15 * time.Second):
		t.Fatal("Q29W2D winning P0 never returned")
	}
	if wres.err != nil || wres.rec == nil || wres.rec.Slot != pre.SlotHead+1 {
		t.Fatalf("Q29W2D winning P0 result mismatch: %+v err=%v", wres.rec, wres.err)
	}
	barrier.release(loseClass)
	var lres appendRes
	select {
	case lres = <-loseDone:
	case <-time.After(15 * time.Second):
		t.Fatal("Q29W2D losing P0 never returned")
	}
	// Genuine AC dispatch refusal (SPEC Arm-B cure): the loser P0 was
	// dispatched to the mTLS AC with the shared coordinates and refused.
	q29w2dCASStale(t, lres.err, "losing raw P0 at the shared slot CAS (AC-dispatched)")
	if st := barrier.status(loseClass); st != http.StatusConflict {
		t.Fatalf("Q29W2D losing P0 dispatch status=%d want 409", st)
	}
	if _, _, err := fx.operator.Append(ctx, winP1); err != nil {
		t.Fatalf("Q29W2D winning P1 refused: %v", err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Kind != winClass || head.ControlSlot.ID != winID || head.ControlSlot.Generation != winGen || head.SlotHead != pre.SlotHead+2 {
		t.Fatalf("Q29W2D raw winner owner mismatch: %+v err=%v", head.ControlSlot, err)
	}
	_, _, err = fx.operator.Append(ctx, loseP1)
	q29w2dCASStale(t, err, "loser P1 at original coordinates")
	refreshed := *loseP1
	refreshed.ExpectedSlot = head.SlotHead + 1
	refreshed.ExpectedAuthorityHead = head.AuthorityHead
	_, _, err = fx.operator.Append(ctx, &refreshed)
	q29w2dCASStale(t, err, "loser P1 at refreshed-head coordinates")
	if n := q29w2dCountKindID(t, fx, authority.KindFencePending, "op_id", winID); n != 1 {
		t.Fatalf("Q29W2D winning fence_pending count=%d want exactly 1", n)
	}
	winKind, loseKind := authority.KindRecoveryAdmission, authority.KindLineageFence
	if winner == "handoff" {
		winKind, loseKind = authority.KindLineageFence, authority.KindRecoveryAdmission
	}
	if n := q29w2dCountKindID(t, fx, winKind, "", ""); n != baseWinKind+1 {
		t.Fatalf("Q29W2D winner fence count=%d want baseline+1=%d", n, baseWinKind+1)
	}
	if n := q29w2dCountKindID(t, fx, loseKind, "", ""); n != baseLoseKind {
		t.Fatalf("Q29W2D loser fence count=%d want baseline=%d (no loser fence landed)", n, baseLoseKind)
	}
	fx.operatorTransport.Use(r.transport)
	return pre, winID, winGen
}

func q29w2dArmCRawRecoveryWins(t *testing.T, r *drillRig) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	_, winID, winGen := q29w2dRawCASRace(t, r, fx, "recovery")
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	_, proof := q29w2dCaptureEmpty(t, fx, svc, winID, winGen)
	q29w2dAttestCompleteReopen(t, fx, svc, winID, winGen, proof)
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("Q29W2D raw recovery winner did not clear its slot on completion: %+v err=%v", head.ControlSlot, err)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", winID); n != 1 {
		t.Fatalf("Q29W2D raw recovery_complete count=%d want exactly 1", n)
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	t.Logf("Q29W2D armC recovery-p0-wins GREEN (AC-dispatched CAS + gate + reopen)")
}

func q29w2dArmCRawHandoffWinsAndStaleTerminals(t *testing.T, r *drillRig) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	drillDump(t, r, fx)
	target := lineageDrillCopy(t, r, fx, next)
	defer lineageDrillCloseCopy(target)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant

	_, winID, winGen := q29w2dRawCASRace(t, r, fx, "handoff")

	// Both-copies M/I/L/A successor gate while the raw handoff fence holds.
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, target, surfaces, http.StatusServiceUnavailable)

	// Finish the raw handoff winner through the service resume path
	// (SPEC omission 4 cured on the drill topology): positive barrier on
	// the SOURCE image only — pgA's serving role goes NOLOGIN cluster-
	// wide on pgA, while the pgB copy keeps its own serving login, so
	// the target-200 leg below is constructible here (and only here).
	handoffSvc, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	proof := pp10PositiveBarrier(t, fx, winID, winGen)
	source := lineageDrillSource(t, fx)
	evidence, bindErr := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
		SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
		TargetImage: lineageDrillSysID(t, target), ControlID: winID, ControlKind: "handoff",
		Generation: winGen, Lineage: fx.lineage.Digest(),
	})
	if bindErr != nil {
		t.Fatalf("Q29W2D handoff source/target drain binding: %v", bindErr)
	}
	if err := handoffSvc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("Q29W2D raw handoff winner could not resume after positive drain: %v", err)
	}
	lineageDrillStart(t, target, next)
	targetBefore := lineageDrillAllowSnapshot(t, target, surfaces)
	lineageDrillSurfaces(t, target, surfaces, http.StatusOK)
	lineageDrillAssertAllowDelta(t, target, surfaces, targetBefore, 1)
	lineageDrillAssertAllowBindings(t, target, surfaces)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	active, err := target.operator.Head(ctx, tenant)
	if err != nil || active.ActiveLineage != next.Digest() || active.ControlSlot.Kind != "" {
		t.Fatalf("Q29W2D handoff terminal readback mismatch: %+v err=%v", active, err)
	}
	t.Logf("Q29W2D armC handoff-p0-wins GREEN (AC-dispatched CAS + both-copies gate + target 200)")

	// Arm D (handoff terminals, exact — SPEC .6 cure): fresh recovery
	// owner on the target image, then refreshed-head retries of BOTH old
	// handoff terminals under (a) their old binding and (b) the fresh
	// owner's mismatched binding; after fresh clearance, duplicate
	// retries x2 (grant) / x1 (handoff_complete). Every retry refuses
	// cas_stale; per-owner counts stay exactly 1.
	oldID, oldGen := winID, winGen
	grantRecord, grantPayload := findLineageGrant(t, target, oldID, oldGen)
	completePayload := findTerminalPayload(t, target, authority.KindLineageHandoffComplete, "handoff_id", oldID)

	freshSvc, err := recovery.NewService(target.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	freshID, freshGen, err := freshSvc.Admission(ctx, tenant)
	if err != nil {
		t.Fatalf("Q29W2D fresh recovery owner after handoff clearance: %v", err)
	}
	lineageDrillSurfaces(t, target, surfaces, http.StatusServiceUnavailable)

	staleGrant := func(bindKind, bindID string, bindGen uint64, why string) {
		h, err := target.operator.Head(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		req := &authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: tenant, Payload: grantPayload,
			Position: grantRecord.Position, GoverningDigest: grantRecord.GoverningDigest,
			ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead,
			Admission: &authority.AdmissionBinding{Kind: bindKind, ID: bindID, Generation: bindGen}}
		_, _, err = target.operator.Append(ctx, req)
		q29w2dCASStale(t, err, why)
	}
	staleComplete := func(bindKind, bindID string, bindGen uint64, why string) {
		h, err := target.operator.Head(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		req := &authority.AppendRequest{Kind: authority.KindLineageHandoffComplete, TenantID: tenant, Payload: completePayload,
			ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead,
			Admission: &authority.AdmissionBinding{Kind: bindKind, ID: bindID, Generation: bindGen}}
		_, _, err = target.operator.Append(ctx, req)
		q29w2dCASStale(t, err, why)
	}
	staleGrant("handoff", oldID, oldGen, "old lineage_grant under fresh recovery owner (refreshed head)")
	staleGrant("recovery", freshID, freshGen, "old lineage_grant payload under fresh owner's binding (mismatched-binding)")
	staleComplete("handoff", oldID, oldGen, "old lineage_handoff_complete under fresh recovery owner (refreshed head)")
	staleComplete("recovery", freshID, freshGen, "old lineage_handoff_complete payload under fresh owner's binding (mismatched-binding)")
	if n := q29w2dCountKindID(t, fx, authority.KindLineageGrant, "handoff_id", oldID); n != 1 {
		t.Fatalf("Q29W2D old lineage_grant count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindLineageHandoffComplete, "handoff_id", oldID); n != 1 {
		t.Fatalf("Q29W2D old lineage_handoff_complete count=%d want exactly 1", n)
	}
	_, freshProof := q29w2dCaptureEmpty(t, target, freshSvc, freshID, freshGen)
	q29w2dAttestCompleteReopen(t, target, freshSvc, freshID, freshGen, freshProof)
	lineageDrillSurfaces(t, target, surfaces, http.StatusOK)
	staleGrant("handoff", oldID, oldGen, "old lineage_grant retry after fresh clearance (refreshed head)")
	staleGrant("handoff", oldID, oldGen, "old lineage_grant duplicate retry after fresh clearance")
	staleComplete("handoff", oldID, oldGen, "old lineage_handoff_complete retry after fresh clearance (duplicate terminal)")
	if n := q29w2dCountKindID(t, fx, authority.KindLineageGrant, "handoff_id", oldID); n != 1 {
		t.Fatalf("Q29W2D old lineage_grant final count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindLineageHandoffComplete, "handoff_id", oldID); n != 1 {
		t.Fatalf("Q29W2D old lineage_handoff_complete final count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", freshID); n != 1 {
		t.Fatalf("Q29W2D fresh recovery_complete count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindFencePending, "op_id", oldID); n != 1 {
		t.Fatalf("Q29W2D old fence_pending count=%d want exactly 1", n)
	}
	t.Logf("Q29W2D armD handoff terminals GREEN (mismatched-binding grant+handoff_complete; duplicates x2/x1; counts exact)")
}

// --- Arm D: recovery_complete stale/duplicate exact (.5/.6) ------------

func q29w2dArmDRecoveryComplete(t *testing.T, r *drillRig) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	baseHead, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	baseCompleteTotal := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "", "")

	id1, gen1, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	_, proof1 := q29w2dCaptureEmpty(t, fx, svc, id1, gen1)
	q29w2dAttestCompleteReopen(t, fx, svc, id1, gen1, proof1)
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot != (authority.ControlSlot{}) || head.CompletionCount != baseHead.CompletionCount+1 {
		t.Fatalf("Q29W2D first completion did not clear the slot exactly once: %+v err=%v", head.ControlSlot, err)
	}
	payload := findTerminalPayload(t, fx, authority.KindRecoveryComplete, "recovery_id", id1)

	id2, gen2, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if gen2 != gen1+1 {
		t.Fatalf("Q29W2D fresh generation=%d want %d", gen2, gen1+1)
	}
	freshHead, err := fx.operator.Head(ctx, tenant)
	if err != nil || freshHead.ControlSlot.ID != id2 || freshHead.ControlSlot.Generation != gen2 {
		t.Fatalf("Q29W2D fresh owner readback mismatch: %+v err=%v", freshHead.ControlSlot, err)
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	stale := func(bindID string, bindGen uint64, why string) {
		h, err := fx.operator.Head(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		req := &authority.AppendRequest{Kind: authority.KindRecoveryComplete, TenantID: tenant, Payload: payload,
			ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead,
			Admission: &authority.AdmissionBinding{Kind: "recovery", ID: bindID, Generation: bindGen}}
		_, _, err = fx.operator.Append(ctx, req)
		q29w2dCASStale(t, err, why)
	}
	stale(id1, gen1, "old recovery_complete under fresh owner (refreshed head)")
	stale(id2, gen2, "old recovery_complete payload under fresh owner's binding (mismatched terminal)")
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id1); n != 1 {
		t.Fatalf("Q29W2D old recovery_complete count after stale retries=%d want exactly 1", n)
	}
	_, proof2 := q29w2dCaptureEmpty(t, fx, svc, id2, gen2)
	q29w2dAttestCompleteReopen(t, fx, svc, id2, gen2, proof2)
	head, err = fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot != (authority.ControlSlot{}) || head.CompletionCount != baseHead.CompletionCount+2 {
		t.Fatalf("Q29W2D second completion did not clear the slot exactly once: %+v err=%v", head.ControlSlot, err)
	}
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	stale(id1, gen1, "old recovery_complete retry 1 after fresh clearance (refreshed head)")
	stale(id1, gen1, "old recovery_complete retry 2 after fresh clearance (duplicate terminal)")
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id1); n != 1 {
		t.Fatalf("Q29W2D old recovery_complete final count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id2); n != 1 {
		t.Fatalf("Q29W2D fresh recovery_complete count=%d want exactly 1", n)
	}
	if n := q29w2dCountKindID(t, fx, authority.KindRecoveryComplete, "", ""); n != baseCompleteTotal+2 {
		t.Fatalf("Q29W2D total recovery_complete count=%d want baseline+2=%d", n, baseCompleteTotal+2)
	}
	t.Logf("Q29W2D armD recovery_complete GREEN (mismatched+duplicates; counts exact)")
}

func drillRowQ29W2Drill(t *testing.T, r *drillRig) string {
	q29w2dCustody(t)
	q29w2dArmAResolutionFirst(t, r)
	q29w2dArmARecoveryFirst(t, r)
	q29w2dArmBParkedWinner(t, r, "recovery")
	q29w2dArmBParkedWinner(t, r, "handoff")
	q29w2dArmCRawRecoveryWins(t, r)
	q29w2dArmCRawHandoffWinsAndStaleTerminals(t, r)
	q29w2dArmDRecoveryComplete(t, r)
	return "Q-29-W2DRILL: native arms A/C/D folded onto two-PostgreSQL + mTLS-AC drill topology; Arm A both orders true-concurrent same-coordinate CAS with cancel reason/counts and M/I/L/A successor-gate 503-under-owner + 200-after-exact-terminal (allow deltas asserted per surface); Arm B both orders parked winner at pending-fence marker holding boundary with loser proven PG Lock waiter then cas_stale precheck refusal and exactly one P0+P1 pair (service-ordering leg, honestly labeled; genuine AC dispatch is Arm C); Arm C both orders raw same-coordinate P0 CAS with loser P0 AC-dispatched 409 cas_stale and loser P1 refused at original+refreshed coordinates, handoff winner finished via service resume after source positive barrier with the pgB copy's own serving login serving M/I/L/A 200 (allow delta/bindings asserted) while source stays 503; Arm D exact duplicate/mismatched-binding terminals for recovery_complete, lineage_grant AND lineage_handoff_complete (fresh-owner mismatched binding + post-clearance duplicates x2) with per-owner counts exactly 1; native Q-29-W2 file untouched"
}
