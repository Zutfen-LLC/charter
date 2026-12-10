//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-29 wave-2 fixture (clauses .1-.6): TRUE concurrent same-coordinate CAS
// races that the executed Q-29 drill row does not supply.
//
// The earlier drill proved serial schedules: pp10RaceAdmissionCAS runs the
// winner to completion before the loser starts, and the recovery-first
// slice admits recovery before the ordinary resolver is ever staged. None
// of that is evidence of two concurrent same-coordinate append CAS
// attempts. This file adds, at the current head:
//
//   - Resolution vs admission, BOTH orders, with both append requests
//     simultaneously in flight at a transport barrier: each contender's
//     first append (cancel, or the fence P0) is held before AC dispatch
//     until BOTH classes have arrived; the winner class is then released
//     and completes while the loser request is still parked, and only
//     then is the loser dispatched to the AC CAS (.1/.2).
//   - Handoff vs admission, BOTH orders, parked-winner service races in
//     the FX F1/F2 shape: the winner service operation is parked in
//     flight at its pending-fence marker INSERT (an advisory trigger
//     park, FX mechanism) while holding the tenant boundary and before
//     its marker commits; the loser service operation is then started
//     and PROVEN queued as a PG Lock waiter (pg_stat_activity, by
//     application_name, on the boundary query) — concurrency is proven
//     by the waiter, not by serial queue order. The loser then refuses
//     at its exact product gate (handoff loser: local owned-slot
//     precheck; recovery loser: ErrControlSlotOwned/cas_stale) and
//     appends nothing (.3/.4).
//   - Raw same-coordinate fence-P0 CAS, both winner classes: both
//     contenders' P0 appends carry the identical pre-race
//     ExpectedSlot/ExpectedAuthorityHead from one Head snapshot and are
//     simultaneously in flight; the released winner's P0 lands, the
//     loser's P0 is refused cas_stale at the AC, the winner's P1 lands,
//     and the loser's P1 is refused both at its original coordinates and
//     after a refreshed-head rebuild (.3 at the AC CAS itself).
//   - Refreshed-head stale terminal retries after terminal clearance
//     and a fresh owner, plus exact duplicate-terminal counts: the old
//     recovery_complete (and, in the handoff arm, the old lineage_grant)
//     is re-appended with refreshed coordinates under the fresh owner
//     and again after the fresh owner clears; every retry refuses
//     cas_stale and the per-owner terminal counts stay exactly 1 (.5/.6).
//
// Validators read first (internal/authority/server.go Append/ingest and
// internal/records/fence_pending.go RunFenceAppend): fence kinds require
// the P0 pending companion whose recorded request the P1 must match
// exactly; an occupied slot refuses a foreign P0 (control slot not
// empty); stale ExpectedSlot/ExpectedAuthorityHead refuse cas_stale
// before ingest; a terminal record under a mismatched admission binding
// refuses cas_stale; matching terminals alone clear the slot. The
// service paths additionally serialize fence acquisition on the tenant
// boundary (records.AcquireTenantBoundary), which is why the
// fence-vs-fence service race is proven with a parked winner + PG waiter
// and the pure AC CAS race is proven with raw appends.
//
// This is a native (single owned database, in-process AC) fixture: it
// proves CAS/waiter/terminal semantics at this head, not A/B rollback or
// physical drain, which remain the drill row's topology.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

// q29w2Custody registers the machine-readable custody contract FIRST in
// each case (LIFO: it runs last and reflects the final failure state).
func q29w2Custody(t *testing.T, arm string) {
	t.Helper()
	t.Cleanup(func() {
		t.Logf(`Q29W2_CUSTODY {"arm":%q,"resources":["native-rig-temp-ac","fixture-schemas","dedicated-loser-pool","transport-barrier-or-pause"],"docker_ownership":"controller","cleanup_proven":false,"test_failed":%t,"controller_obligations":["capture-exact-owned-acquisitions","preserve-and-hash-evidence","remove-only-exact-owned-resources","verify-each-runtime-absence","fail-closed-on-unknown"],"note":"native tempdir AC custody is testing-cleanup owned; disposable database cleanup is the runner/controller obligation"}`, arm, t.Failed())
	})
}

func q29w2CASStale(t *testing.T, err error, what string) {
	t.Helper()
	var api *authority.APIError
	if !errors.As(err, &api) || api.Code != "cas_stale" {
		t.Fatalf("Q29W2 %s: want cas_stale APIError, got %v", what, err)
	}
	t.Logf("Q29W2 %s refused cas_stale: %v", what, err)
}

func q29w2Chain(t *testing.T, fx *pp10ContinuityFixture) []authority.Record {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

// q29w2CountKindID counts records of one kind whose named JSON payload
// field equals want (empty field counts every record of the kind).
func q29w2CountKindID(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind, field, want string) int {
	t.Helper()
	n := 0
	for _, rec := range q29w2Chain(t, fx) {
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

func q29w2CountCancel(t *testing.T, fx *pp10ContinuityFixture, intent string) int {
	t.Helper()
	n := 0
	for _, rec := range q29w2Chain(t, fx) {
		if rec.Kind != authority.KindCancel {
			continue
		}
		var p authority.CancelPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intent {
			n++
		}
	}
	return n
}

// --- transport barrier --------------------------------------------------

// q29w2Barrier holds the first append of each contended class before AC
// dispatch until the test releases that class. A fence_pending append is
// classed by its payload's control class (the P0 belongs to its owner
// class, mirroring pp10AppendOrder's mapping). Once a class gate is
// released, later appends of that class pass through immediately (the
// winner's P1 follows its P0).
type q29w2Barrier struct {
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

func q29w2NewBarrier(base http.RoundTripper, classes ...string) *q29w2Barrier {
	b := &q29w2Barrier{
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

func (b *q29w2Barrier) release(class string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.released[class] {
		b.released[class] = true
		close(b.gates[class])
	}
}

func (b *q29w2Barrier) RoundTrip(request *http.Request) (*http.Response, error) {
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
	class := q29w2ClassOf(req)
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

func q29w2ClassOf(req authority.AppendRequest) string {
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

// q29w2AwaitArrivals blocks until both contended classes have arrived at
// the barrier (both requests in flight simultaneously).
func q29w2AwaitArrivals(t *testing.T, b *q29w2Barrier, classes ...string) {
	t.Helper()
	seen := map[string]bool{}
	deadline := time.After(10 * time.Second)
	for len(seen) < len(classes) {
		select {
		case c := <-b.arrived:
			seen[c] = true
		case <-deadline:
			t.Fatalf("Q29W2 contenders never both reached the barrier: seen=%v want=%v", seen, classes)
		}
	}
}

func q29w2Status(b *q29w2Barrier, class string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.statuses[class]
}

// --- Arm A: resolution vs admission, both orders (.1/.2) ----------------

func TestPP10Q29W2ResolutionAdmissionRaceNative(t *testing.T) {
	for _, winner := range []string{"cancel", "recovery"} {
		t.Run(winner+"-first", func(t *testing.T) {
			q29w2Custody(t, "resolution-vs-admission-"+winner)
			r := newPP10NativeDrillRig(t)
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			intent := "q29w2-res-race-" + winner
			intentRecord := pp10AppendSyntheticIntent(t, fx, intent, "00000000-0000-4000-8000-000000000029")

			barrier := q29w2NewBarrier(r.transport, "cancel", "recovery")
			fx.serving = authority.NewClient(r.acURL, fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, barrier).WithLineage(fx.lineage)
			fx.operatorTransport.Use(barrier)
			t.Cleanup(func() { fx.operatorTransport.Use(r.transport) })
			lineageDrillStart(t, fx, fx.lineage)

			svc, err := recovery.NewService(fx.operator, fx.guarded)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
			defer cancel()

			readDone := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				readDone <- fx.http.send(ctx, "alice", http.MethodGet, surfaces[0].Path, "")
			}()
			// The ordinary resolver's cancel append must be in flight
			// (parked at the barrier) before the admission starts.
			q29w2AwaitArrivals(t, barrier, "cancel")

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
			q29w2AwaitArrivals(t, barrier, "recovery")
			// Both appends are now simultaneously in flight: neither
			// contender may have completed.
			select {
			case <-admDone:
				t.Fatal("Q29W2 admission completed while its P0 was still parked at the barrier")
			default:
			}
			select {
			case <-readDone:
				t.Fatal("Q29W2 resolver completed while its cancel was still parked at the barrier")
			default:
			}
			cancelReq := barrier.firstReq["cancel"]
			recReq := barrier.firstReq["recovery"]
			if cancelReq.Kind != authority.KindCancel || cancelReq.ExpectedSlot != recReq.ExpectedSlot || cancelReq.ExpectedAuthorityHead != recReq.ExpectedAuthorityHead {
				t.Fatalf("Q29W2 contenders do not carry identical CAS coordinates: cancel=%+v recovery=%+v", cancelReq, recReq)
			}
			t.Logf("Q29W2 %s-first same coordinates: slot=%d head=%d", winner, cancelReq.ExpectedSlot, cancelReq.ExpectedAuthorityHead)

			if winner == "cancel" {
				barrier.release("cancel")
				select {
				case resp := <-readDone:
					if resp.Code == http.StatusOK || strings.Contains(resp.Body.String(), "protected fixture body") {
						t.Fatalf("Q29W2 resolution-first resolver returned protected output: status=%d", resp.Code)
					}
				case <-time.After(15 * time.Second):
					t.Fatal("Q29W2 resolution-first read did not finish after cancel release")
				}
				if st := q29w2Status(barrier, "cancel"); st != http.StatusOK {
					t.Fatalf("Q29W2 winning cancel dispatch status=%d want 200", st)
				}
				// The admission is STILL parked; only now release it.
				barrier.release("recovery")
				var res admRes
				select {
				case res = <-admDone:
				case <-time.After(15 * time.Second):
					t.Fatal("Q29W2 losing admission never terminated")
				}
				if res.id != "" || res.gen != 0 {
					t.Fatalf("Q29W2 losing admission returned identity %q/%d", res.id, res.gen)
				}
				q29w2CASStale(t, res.err, "losing admission P0 after parked cancel won")
				if st := q29w2Status(barrier, "recovery"); st != http.StatusConflict {
					t.Fatalf("Q29W2 losing admission P0 dispatch status=%d want 409 cas_stale", st)
				}
				head, err := fx.operator.Head(ctx, fx.http.e.tenant)
				if err != nil || head.ControlSlot != (authority.ControlSlot{}) {
					t.Fatalf("Q29W2 losing admission installed an owner: %+v err=%v", head.ControlSlot, err)
				}
				if n := q29w2CountCancel(t, fx, intent); n != 1 {
					t.Fatalf("Q29W2 resolution-first terminal cancel count=%d want exactly 1", n)
				}
				fx.operatorTransport.Use(r.transport)
				// A deliberate NEW admission after the race: its capture
				// must include the raced terminal record exactly once.
				freshID, freshGen, err := svc.Admission(ctx, fx.http.e.tenant)
				if err != nil {
					t.Fatal(err)
				}
				capture := pp10CompleteEmptyRecovery(t, fx, svc, freshID, freshGen)
				captured := 0
				for _, record := range capture.Chain {
					if record.Kind == authority.KindCancel && record.Slot > intentRecord.Slot {
						captured++
					}
				}
				if captured != 1 {
					t.Fatalf("Q29W2 immutable capture contains raced cancel %d times, want exactly 1", captured)
				}
				if err := svc.Attest(ctx, fx.http.e.tenant, freshID, freshGen); err != nil {
					t.Fatal(err)
				}
				if err := svc.Complete(ctx, fx.http.e.tenant, freshID, freshGen); err != nil {
					t.Fatal(err)
				}
				if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", freshID); n != 1 {
					t.Fatalf("Q29W2 fresh recovery_complete count=%d want exactly 1", n)
				}
				return
			}

			// winner == recovery: release the admission while the cancel
			// request is still parked in flight.
			barrier.release("recovery")
			var res admRes
			select {
			case res = <-admDone:
			case <-time.After(15 * time.Second):
				t.Fatal("Q29W2 winning admission never completed")
			}
			if res.err != nil || res.id == "" || res.gen == 0 {
				t.Fatalf("Q29W2 winning admission result mismatch: %+v", res)
			}
			// The cancel is STILL parked; only now release it.
			barrier.release("cancel")
			select {
			case resp := <-readDone:
				if resp.Code != http.StatusServiceUnavailable {
					t.Fatalf("Q29W2 recovery-first losing release status=%d want 503", resp.Code)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("Q29W2 losing resolver never terminated")
			}
			if st := q29w2Status(barrier, "cancel"); st != http.StatusForbidden {
				t.Fatalf("Q29W2 losing cancel dispatch status=%d want 403 (fenced lineage)", st)
			}
			head, err := fx.operator.Head(ctx, fx.http.e.tenant)
			if err != nil || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != res.id || head.ControlSlot.Generation != res.gen {
				t.Fatalf("Q29W2 recovery winner owner mismatch: %+v err=%v", head.ControlSlot, err)
			}
			if len(head.UnresolvedIntents) != 1 || head.UnresolvedIntents[0] != intent {
				t.Fatalf("Q29W2 losing resolver disturbed the unresolved intent: %v", head.UnresolvedIntents)
			}
			if n := q29w2CountCancel(t, fx, intent); n != 0 {
				t.Fatalf("Q29W2 recovery-first cancel count=%d want exactly 0", n)
			}
			fx.operatorTransport.Use(r.transport)
			capture := pp10CompleteEmptyRecovery(t, fx, svc, res.id, res.gen)
			pp10ResolveByRecovery(t, fx, svc, intent, res.gen, capture)
			if err := svc.Attest(ctx, fx.http.e.tenant, res.id, res.gen); err != nil {
				t.Fatal(err)
			}
			if err := svc.Complete(ctx, fx.http.e.tenant, res.id, res.gen); err != nil {
				t.Fatal(err)
			}
			if n := q29w2CountCancel(t, fx, intent); n != 0 {
				t.Fatalf("Q29W2 recovery-first final cancel count=%d want exactly 0", n)
			}
			progress := 0
			for _, rec := range q29w2Chain(t, fx) {
				if rec.Kind != authority.KindReplayProgress {
					continue
				}
				var p authority.ReplayProgressPayload
				if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intent && p.Disposition == "subject_absent" {
					progress++
				}
			}
			if progress != 1 {
				t.Fatalf("Q29W2 recovery resolution progress count=%d want exactly 1", progress)
			}
			if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", res.id); n != 1 {
				t.Fatalf("Q29W2 recovery_complete count=%d want exactly 1", n)
			}
		})
	}
}

// --- Arm B: handoff vs admission, parked winner + PG waiter (.3/.4) -----

// q29w2ObserveWaiter mirrors fxF1Wait: it proves a backend of the named
// application is parked in a pg_stat_activity Lock wait on the boundary
// query and returns the blocking pid from the waiter's own
// pg_blocking_pids (the winner's boundary backend). Identifying the
// holder through the waiter avoids relation/xmax resolution entirely:
// both shapes returned no holder row on this image for the
// FOR NO KEY UPDATE holder, while pg_blocking_pids is authoritative.
// A vanished observation is retried (the boundary acquisition retries
// under lock_timeout), never credited.
func q29w2ObserveWaiter(t *testing.T, fx *pp10ContinuityFixture, app string) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var pid int32
		var query, waitEvent string
		var blockers []int32
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT pid,query,wait_event,pg_blocking_pids(pid) FROM pg_stat_activity WHERE application_name=$1 AND state='active' AND wait_event_type='Lock' AND query LIKE '%FOR NO KEY UPDATE%'`, app).Scan(&pid, &query, &waitEvent, &blockers)
		if err != nil {
			// No waiter row right now (not started yet, or a
			// lock_timeout retry gap): keep polling.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if len(blockers) == 0 {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		t.Logf("Q29W2 parked waiter pid=%d application=%s wait_type=Lock wait_event=%s query=%q blockers=%v", pid, app, waitEvent, query, blockers)
		return int(blockers[0])
	}
	t.Fatal("Q29W2 loser never observed as a boundary Lock waiter by application_name while the winner was parked")
	return 0
}

func q29w2LoserPool(t *testing.T, fx *pp10ContinuityFixture, class string) *pgxpool.Pool {
	t.Helper()
	cfg := fx.guarded.Config().Copy()
	cfg.MaxConns = 2
	cfg.MinConns = 1
	cfg.ConnConfig.RuntimeParams["application_name"] = "q29w2-" + class + "-loser"
	pool, err := pgxpool.NewWithConfig(fx.http.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestPP10Q29W2HandoffAdmissionParkedWinnerNative(t *testing.T) {
	for _, winner := range []string{"recovery", "handoff"} {
		t.Run(winner+"-wins", func(t *testing.T) {
			q29w2Custody(t, "handoff-vs-admission-"+winner)
			r := newPP10NativeDrillRig(t)
			fx := pp10SupplementFixture(t, r)
			ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
			defer cancel()
			tenant := fx.http.e.tenant
			pre, err := fx.operator.Head(ctx, tenant)
			if err != nil || pre.ControlSlot != (authority.ControlSlot{}) {
				t.Fatalf("Q29W2 parked-winner race requires the exact empty shared slot: %+v err=%v", pre.ControlSlot, err)
			}
			// Baseline fence counts (genesis/bootstrap may already carry
			// a lineage_fence): loser counts are asserted as unchanged.
			baseLineageFence := q29w2CountKindID(t, fx, authority.KindLineageFence, "", "")
			baseRecoveryAdmission := q29w2CountKindID(t, fx, authority.KindRecoveryAdmission, "", "")
			next, err := authority.GenerateLineageKey()
			if err != nil {
				t.Fatal(err)
			}
			// Both services ride SOURCE-image pools here: the fence
			// boundary is the tenants row of one image, and this arm
			// ends at fence ownership (no target ack writes), so the
			// loser must queue on the same boundary the winner holds.
			winnerPool := fx.guarded
			// Park the WINNER at its pending-fence marker INSERT (the
			// FX F1/F2 advisory-trigger mechanism), BEFORE the marker
			// commits: a loser that arrives now sees no durable marker
			// and no chain P0, so it proceeds to the tenant boundary
			// and queues there as a visible PG Lock waiter. (Parking
			// at the transport instead would leave the winner's
			// committed marker visible, and the loser's
			// adoptPendingFence would refuse it as a foreign fence
			// before ever reaching the boundary — proven in dev
			// iteration 3, where no boundary waiter ever appeared.)
			fx.http.exec(t, fmt.Sprintf(`CREATE FUNCTION q29w2_park_marker() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_advisory_xact_lock(%d, %d); RETURN NEW; END $$`, f02ParkKey1, f02ParkKey2))
			// Register the function drop FIRST so LIFO drops the
			// trigger before the function it calls.
			t.Cleanup(func() {
				if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION IF EXISTS q29w2_park_marker()`); err != nil {
					t.Errorf("Q29W2 drop park function: %v", err)
				}
			})
			fx.http.exec(t, `CREATE TRIGGER q29w2_park_marker_trg BEFORE INSERT ON synthetic_fence_pending FOR EACH ROW EXECUTE FUNCTION q29w2_park_marker()`)
			t.Cleanup(func() {
				if _, err := fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER IF EXISTS q29w2_park_marker_trg ON synthetic_fence_pending`); err != nil {
					t.Errorf("Q29W2 drop park trigger: %v", err)
				}
			})
			blocker, err := fx.http.records.Acquire(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var blockerOnce sync.Once
			var blockerErr error
			blockerBegun := false
			releaseBlocker := func() {
				blockerOnce.Do(func() {
					if blockerBegun {
						cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
						tag, err := blocker.Exec(cctx, "COMMIT")
						ccancel()
						if err != nil || tag.String() != "COMMIT" {
							conn := blocker.Hijack()
							closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
							closeErr := conn.Close(closeCtx)
							closeCancel()
							blockerErr = fmt.Errorf("Q29W2 blocker COMMIT tag=%s err=%v; connection close err=%v", tag.String(), err, closeErr)
							return
						}
					}
					blocker.Release()
				})
			}
			t.Cleanup(func() {
				releaseBlocker()
				if blockerErr != nil {
					t.Errorf("Q29W2 blocker cleanup: %v", blockerErr)
				}
			})
			if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
				t.Fatal(err)
			}
			blockerBegun = true
			if _, err := blocker.Exec(ctx, fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
				t.Fatal(err)
			}

			loserClass := "handoff"
			if winner == "handoff" {
				loserClass = "recovery"
			}
			loserPool := q29w2LoserPool(t, fx, loserClass)

			type winRes struct {
				id  string
				gen uint64
				err error
			}
			winDone := make(chan winRes, 1)
			if winner == "recovery" {
				svc, err := recovery.NewService(fx.operator, winnerPool)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					id, gen, err := svc.Admission(ctx, tenant)
					winDone <- winRes{id, gen, err}
				}()
			} else {
				svc, err := handoff.NewService(fx.operator, winnerPool)
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					err := svc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
					winDone <- winRes{err: err}
				}()
			}
			// The winner is parked in flight at its marker insert,
			// holding the tenant boundary; neither its P0 nor its P1
			// has been appended yet. Prove the park by the winner's
			// own advisory Lock wait on the marker insert. The whole
			// park must stay well inside the marker insert's 5s
			// bounded context (FenceMarkerInsertTimeout).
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
				t.Fatal("Q29W2 winner never parked at its pending-fence marker insert")
			}
			select {
			case res := <-winDone:
				t.Fatalf("Q29W2 winner completed before its marker park was observed: %+v", res)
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
			// Concurrency proof: the loser is a live PG Lock waiter on
			// the boundary while the winner is still parked in flight;
			// its blocking pid is the winner's boundary backend.
			blockerPid := q29w2ObserveWaiter(t, fx, "q29w2-"+loserClass+"-loser")
			_ = blockerPid
			select {
			case res := <-winDone:
				t.Fatalf("Q29W2 winner completed while parked and loser queued: %+v", res)
			default:
			}
			releaseBlocker()

			var wres winRes
			select {
			case wres = <-winDone:
			case <-time.After(15 * time.Second):
				t.Fatal("Q29W2 parked winner never completed after release")
			}
			var lerr error
			select {
			case lerr = <-loserDone:
			case <-time.After(15 * time.Second):
				t.Fatal("Q29W2 parked loser never terminated after winner release")
			}
			if lerr == nil {
				t.Fatal("Q29W2 loser succeeded against the parked winner's fence")
			}
			head, err := fx.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			if head.SlotHead != pre.SlotHead+2 {
				t.Fatalf("Q29W2 slot head=%d want pre+2=%d (exactly one P0+P1 pair landed)", head.SlotHead, pre.SlotHead+2)
			}
			if winner == "recovery" {
				if wres.err != nil || wres.id == "" || wres.gen != pre.CompletionCount+1 {
					t.Fatalf("Q29W2 recovery winner result mismatch: %+v pre=%+v", wres, pre)
				}
				if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != wres.id || head.ControlSlot.Generation != wres.gen {
					t.Fatalf("Q29W2 recovery winner owner mismatch: %+v", head.ControlSlot)
				}
				// Handoff loser: it passed its Head precheck while the
				// winner was parked pre-marker (slot still empty), queued
				// on the boundary, then RunFenceAppend's precheck refuses
				// the occupied slot as ErrControlSlotOwned wrapping the
				// exact cas_stale APIError — no append is ever issued.
				if !errors.Is(lerr, records.ErrControlSlotOwned) {
					t.Fatalf("Q29W2 handoff loser refusal=%v want ErrControlSlotOwned", lerr)
				}
				q29w2CASStale(t, lerr, "handoff loser at RunFenceAppend precheck")
				if n := q29w2CountKindID(t, fx, authority.KindLineageFence, "", ""); n != baseLineageFence {
					t.Fatalf("Q29W2 loser lineage_fence count=%d want baseline=%d (no loser fence landed)", n, baseLineageFence)
				}
				if n := q29w2CountKindID(t, fx, authority.KindRecoveryAdmission, "recovery_id", wres.id); n != 1 {
					t.Fatalf("Q29W2 winner recovery_admission count=%d want exactly 1", n)
				}
				if n := q29w2CountKindID(t, fx, authority.KindFencePending, "op_id", wres.id); n != 1 {
					t.Fatalf("Q29W2 winner fence_pending count=%d want exactly 1", n)
				}
				return
			}
			// winner == handoff: the fence lands, then the service
			// refuses for absent positive drain evidence and retains
			// the fence as closed owner.
			if wres.err == nil || !strings.Contains(fmt.Sprint(wres.err), "positive drain evidence required") {
				t.Fatalf("Q29W2 handoff winner result=%v want positive-drain-required refusal after fence", wres.err)
			}
			if head.ControlSlot.Kind != "handoff" || head.ControlSlot.ID == "" || head.ControlSlot.Generation != pre.AuthorityHead+1 {
				t.Fatalf("Q29W2 handoff winner owner mismatch: %+v pre-head=%d", head.ControlSlot, pre.AuthorityHead)
			}
			// Recovery loser: RunFenceAppend's Head precheck refuses
			// the occupied slot as ErrControlSlotOwned wrapping the
			// exact cas_stale APIError; no P0 is appended.
			if !errors.Is(lerr, records.ErrControlSlotOwned) {
				t.Fatalf("Q29W2 recovery loser refusal=%v want ErrControlSlotOwned", lerr)
			}
			q29w2CASStale(t, lerr, "recovery loser against parked handoff winner")
			if n := q29w2CountKindID(t, fx, authority.KindRecoveryAdmission, "", ""); n != baseRecoveryAdmission {
				t.Fatalf("Q29W2 loser recovery_admission count=%d want baseline=%d (no loser fence landed)", n, baseRecoveryAdmission)
			}
			if n := q29w2CountKindID(t, fx, authority.KindLineageFence, "handoff_id", head.ControlSlot.ID); n != 1 {
				t.Fatalf("Q29W2 winner lineage_fence count=%d want exactly 1", n)
			}
			if n := q29w2CountKindID(t, fx, authority.KindFencePending, "op_id", head.ControlSlot.ID); n != 1 {
				t.Fatalf("Q29W2 winner fence_pending count=%d want exactly 1", n)
			}
		})
	}
}

// --- Arm C: raw same-coordinate fence-P0 CAS, both orders (.3) ----------

func TestPP10Q29W2RawFencePendingCASNative(t *testing.T) {
	for _, winner := range []string{"recovery", "handoff"} {
		t.Run(winner+"-p0-wins", func(t *testing.T) {
			q29w2Custody(t, "raw-fence-pending-cas-"+winner)
			r := newPP10NativeDrillRig(t)
			fx := pp10SupplementFixture(t, r)
			ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
			defer cancel()
			tenant := fx.http.e.tenant
			pre, err := fx.operator.Head(ctx, tenant)
			if err != nil || pre.ControlSlot != (authority.ControlSlot{}) {
				t.Fatalf("Q29W2 raw CAS requires the exact empty shared slot: %+v err=%v", pre.ControlSlot, err)
			}
			recID, hofID := "q29w2rawrec01", "q29w2rawhof01"
			recGen := pre.CompletionCount + 1
			hofGen := pre.AuthorityHead + 1
			recP1 := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant,
				Payload:      mustPP10JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: recID, Generation: recGen, PriorLineage: pre.ActiveLineage}),
				ExpectedSlot: pre.SlotHead + 2, ExpectedAuthorityHead: pre.AuthorityHead,
				Admission: &authority.AdmissionBinding{Kind: "recovery", ID: recID, Generation: recGen}}
			hofP1 := &authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant,
				Payload:      mustPP10JSON(t, authority.LineageFencePayload{HandoffID: hofID, Generation: hofGen, PriorLineage: pre.ActiveLineage, Reason: "q29w2 raw CAS", ActorID: "guarded-operator"}),
				ExpectedSlot: pre.SlotHead + 2, ExpectedAuthorityHead: pre.AuthorityHead,
				Admission: &authority.AdmissionBinding{Kind: "handoff", ID: hofID, Generation: hofGen}}
			recP0 := &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant,
				Payload:      mustPP10JSON(t, authority.FencePendingPayload{ControlClass: "recovery", OpID: recID, Generation: recGen, Request: *recP1}),
				ExpectedSlot: pre.SlotHead + 1, ExpectedAuthorityHead: pre.AuthorityHead}
			hofP0 := &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant,
				Payload:      mustPP10JSON(t, authority.FencePendingPayload{ControlClass: "handoff", OpID: hofID, Generation: hofGen, Request: *hofP1}),
				ExpectedSlot: pre.SlotHead + 1, ExpectedAuthorityHead: pre.AuthorityHead}

			barrier := q29w2NewBarrier(r.transport, "recovery", "handoff")
			fx.operatorTransport.Use(barrier)
			t.Cleanup(func() { fx.operatorTransport.Use(r.transport) })

			// Baseline fence counts: the fixture genesis/bootstrap may
			// already carry a lineage_fence, so exactness is asserted
			// as baseline+1 for the winner and baseline for the loser.
			baseWinKind := q29w2CountKindID(t, fx, authority.KindRecoveryAdmission, "", "")
			baseLoseKind := q29w2CountKindID(t, fx, authority.KindLineageFence, "", "")
			if winner == "handoff" {
				baseWinKind, baseLoseKind = baseLoseKind, baseWinKind
			}

			type appendRes struct {
				rec *authority.Record
				err error
			}
			recDone := make(chan appendRes, 1)
			hofDone := make(chan appendRes, 1)
			// Both P0 appends share ONE operator client (one nonce
			// track): the winner goroutine is started and PROVEN
			// arrived at the barrier first, so its proof nonce is
			// strictly below the loser's; dispatch order then cannot
			// invert into a nonce replay refusal masking the CAS.
			winDone, loseDone := recDone, hofDone
			winP0, loseP0 := recP0, hofP0
			winP1, loseP1 := recP1, hofP1
			winClass, loseClass := "recovery", "handoff"
			winID, winGen := recID, recGen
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
			q29w2AwaitArrivals(t, barrier, winClass)
			go func() {
				rec, _, err := fx.operator.Append(ctx, loseP0)
				loseDone <- appendRes{rec, err}
			}()
			// Both P0s are simultaneously in flight with identical CAS
			// coordinates taken from the single pre-race Head.
			q29w2AwaitArrivals(t, barrier, loseClass)
			for _, class := range []string{"recovery", "handoff"} {
				first := barrier.firstReq[class]
				if first.Kind != authority.KindFencePending || first.ExpectedSlot != pre.SlotHead+1 || first.ExpectedAuthorityHead != pre.AuthorityHead {
					t.Fatalf("Q29W2 %s P0 does not carry the shared same coordinate: %+v", class, first)
				}
			}
			barrier.release(winClass)
			var wres appendRes
			select {
			case wres = <-winDone:
			case <-time.After(10 * time.Second):
				t.Fatal("Q29W2 winning P0 never returned")
			}
			if wres.err != nil || wres.rec == nil || wres.rec.Slot != pre.SlotHead+1 {
				t.Fatalf("Q29W2 winning P0 result mismatch: %+v err=%v", wres.rec, wres.err)
			}
			// The loser P0 is still parked; dispatch it now — the AC
			// must refuse it at the exact slot CAS.
			barrier.release(loseClass)
			var lres appendRes
			select {
			case lres = <-loseDone:
			case <-time.After(10 * time.Second):
				t.Fatal("Q29W2 losing P0 never returned")
			}
			q29w2CASStale(t, lres.err, "losing raw P0 at the shared slot CAS")
			if st := q29w2Status(barrier, loseClass); st != http.StatusConflict {
				t.Fatalf("Q29W2 losing P0 dispatch status=%d want 409", st)
			}
			// Winner P1 lands at the next slot under the pending content.
			if _, _, err := fx.operator.Append(ctx, winP1); err != nil {
				t.Fatalf("Q29W2 winning P1 refused: %v", err)
			}
			head, err := fx.operator.Head(ctx, tenant)
			if err != nil || head.ControlSlot.Kind != winClass || head.ControlSlot.ID != winID || head.ControlSlot.Generation != winGen || head.SlotHead != pre.SlotHead+2 {
				t.Fatalf("Q29W2 raw winner owner mismatch: %+v err=%v", head.ControlSlot, err)
			}
			// Loser P1 at its ORIGINAL coordinates, then refreshed-head
			// coordinates: both refused cas_stale; a refreshed head
			// cannot revive stale fence ownership.
			_, _, err = fx.operator.Append(ctx, loseP1)
			q29w2CASStale(t, err, "loser P1 at original coordinates")
			refreshed := *loseP1
			refreshed.ExpectedSlot = head.SlotHead + 1
			refreshed.ExpectedAuthorityHead = head.AuthorityHead
			_, _, err = fx.operator.Append(ctx, &refreshed)
			q29w2CASStale(t, err, "loser P1 at refreshed-head coordinates")
			if n := q29w2CountKindID(t, fx, authority.KindFencePending, "op_id", winID); n != 1 {
				t.Fatalf("Q29W2 winning fence_pending count=%d want exactly 1", n)
			}
			winKind, loseKind := authority.KindRecoveryAdmission, authority.KindLineageFence
			if winner == "handoff" {
				winKind, loseKind = authority.KindLineageFence, authority.KindRecoveryAdmission
			}
			if n := q29w2CountKindID(t, fx, winKind, "", ""); n != baseWinKind+1 {
				t.Fatalf("Q29W2 winner fence count=%d want baseline+1=%d", n, baseWinKind+1)
			}
			if n := q29w2CountKindID(t, fx, loseKind, "", ""); n != baseLoseKind {
				t.Fatalf("Q29W2 loser fence count=%d want baseline=%d (no loser fence landed)", n, baseLoseKind)
			}
			if winner != "recovery" {
				// Terminal completion of the raw handoff winner is the
				// D-handoff arm's subject (service-driven drain); this
				// arm ends at exact fence ownership.
				t.Log("Q29W2 raw handoff winner left fenced by design; completion covered by the stale-retry handoff arm")
				return
			}
			fx.operatorTransport.Use(r.transport)
			svc, err := recovery.NewService(fx.operator, fx.guarded)
			if err != nil {
				t.Fatal(err)
			}
			pp10CompleteEmptyRecovery(t, fx, svc, recID, recGen)
			if err := svc.Attest(ctx, tenant, recID, recGen); err != nil {
				t.Fatal(err)
			}
			if err := svc.Complete(ctx, tenant, recID, recGen); err != nil {
				t.Fatal(err)
			}
			head, err = fx.operator.Head(ctx, tenant)
			if err != nil || head.ControlSlot != (authority.ControlSlot{}) {
				t.Fatalf("Q29W2 raw recovery winner did not clear its slot on completion: %+v err=%v", head.ControlSlot, err)
			}
			if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", recID); n != 1 {
				t.Fatalf("Q29W2 raw recovery_complete count=%d want exactly 1", n)
			}
		})
	}
}

// --- Arm D: refreshed-head stale terminal retries + exact counts (.5/.6) -

func TestPP10Q29W2StaleTerminalRetryNative(t *testing.T) {
	t.Run("recovery-complete", func(t *testing.T) {
		q29w2Custody(t, "stale-recovery-complete")
		r := newPP10NativeDrillRig(t)
		fx := pp10SupplementFixture(t, r)
		ctx := fx.http.ctx
		tenant := fx.http.e.tenant
		svc, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		id1, gen1, err := svc.Admission(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		pp10CompleteEmptyRecovery(t, fx, svc, id1, gen1)
		if err := svc.Attest(ctx, tenant, id1, gen1); err != nil {
			t.Fatal(err)
		}
		if err := svc.Complete(ctx, tenant, id1, gen1); err != nil {
			t.Fatal(err)
		}
		head, err := fx.operator.Head(ctx, tenant)
		if err != nil || head.ControlSlot != (authority.ControlSlot{}) || head.CompletionCount != 1 {
			t.Fatalf("Q29W2 first completion did not clear the slot exactly once: %+v err=%v", head.ControlSlot, err)
		}
		payload := findTerminalPayload(t, fx, authority.KindRecoveryComplete, "recovery_id", id1)

		// Fresh owner, then refreshed-head retries of the OLD terminal.
		id2, gen2, err := svc.Admission(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if gen2 != gen1+1 {
			t.Fatalf("Q29W2 fresh generation=%d want %d", gen2, gen1+1)
		}
		freshHead, err := fx.operator.Head(ctx, tenant)
		if err != nil || freshHead.ControlSlot.ID != id2 || freshHead.ControlSlot.Generation != gen2 {
			t.Fatalf("Q29W2 fresh owner readback mismatch: %+v err=%v", freshHead.ControlSlot, err)
		}
		stale := func(bindID string, bindGen uint64, why string) {
			h, err := fx.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			req := &authority.AppendRequest{Kind: authority.KindRecoveryComplete, TenantID: tenant, Payload: payload,
				ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead,
				Admission: &authority.AdmissionBinding{Kind: "recovery", ID: bindID, Generation: bindGen}}
			_, _, err = fx.operator.Append(ctx, req)
			q29w2CASStale(t, err, why)
		}
		stale(id1, gen1, "old recovery_complete under fresh owner (refreshed head)")
		stale(id2, gen2, "old recovery_complete payload under fresh owner's binding (mismatched terminal)")
		if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id1); n != 1 {
			t.Fatalf("Q29W2 old recovery_complete count after stale retries=%d want exactly 1", n)
		}
		// Clear the fresh owner, then retry the old terminal twice more
		// against the empty slot: a binding without an owned slot
		// refuses cas_stale every time; no duplicate terminal lands.
		pp10CompleteEmptyRecovery(t, fx, svc, id2, gen2)
		if err := svc.Attest(ctx, tenant, id2, gen2); err != nil {
			t.Fatal(err)
		}
		if err := svc.Complete(ctx, tenant, id2, gen2); err != nil {
			t.Fatal(err)
		}
		head, err = fx.operator.Head(ctx, tenant)
		if err != nil || head.ControlSlot != (authority.ControlSlot{}) || head.CompletionCount != 2 {
			t.Fatalf("Q29W2 second completion did not clear the slot exactly once: %+v err=%v", head.ControlSlot, err)
		}
		stale(id1, gen1, "old recovery_complete retry 1 after fresh clearance (refreshed head)")
		stale(id1, gen1, "old recovery_complete retry 2 after fresh clearance (duplicate terminal)")
		if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id1); n != 1 {
			t.Fatalf("Q29W2 old recovery_complete final count=%d want exactly 1", n)
		}
		if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", id2); n != 1 {
			t.Fatalf("Q29W2 fresh recovery_complete count=%d want exactly 1", n)
		}
		if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "", ""); n != 2 {
			t.Fatalf("Q29W2 total recovery_complete count=%d want exactly 2", n)
		}
	})

	t.Run("handoff-grant", func(t *testing.T) {
		q29w2Custody(t, "stale-lineage-grant")
		r := newPP10NativeDrillRig(t)
		r.copyURL = os.Getenv("CHARTER_TEST_DATABASE_URL")
		fx := pp10SupplementFixture(t, r)
		surfaces := pp10AllSurfaces(t, fx)
		ctx := fx.http.ctx
		tenant := fx.http.e.tenant
		next, err := authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		target := lineageDrillCopy(t, r, fx, next)
		defer lineageDrillCloseCopy(target)
		handoffSvc, err := handoff.NewService(fx.operator, target.guarded)
		if err != nil {
			t.Fatal(err)
		}
		if err := handoffSvc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{}); err == nil {
			t.Fatal("Q29W2 handoff setup completed without drain evidence")
		}
		head, err := fx.operator.Head(ctx, tenant)
		if err != nil || head.ControlSlot.Kind != "handoff" {
			t.Fatalf("Q29W2 handoff fence owner mismatch: %+v err=%v", head.ControlSlot, err)
		}
		oldID, oldGen := head.ControlSlot.ID, head.ControlSlot.Generation
		proof := pp10PositiveBarrier(t, fx, oldID, oldGen)
		source := lineageDrillSource(t, fx)
		evidence, bindErr := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
			SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
			TargetImage: lineageDrillSysID(t, target), ControlID: oldID, ControlKind: "handoff",
			Generation: oldGen, Lineage: fx.lineage.Digest(),
		})
		if bindErr != nil {
			t.Fatalf("Q29W2 handoff source/target drain binding: %v", bindErr)
		}
		if err := handoffSvc.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
			t.Fatalf("Q29W2 handoff completion with drain evidence: %v", err)
		}
		// NOTE: no lineageDrillStart(target) here. The positive barrier
		// sets the serving role NOLOGIN by design, and in this native
		// same-cluster copy topology the source and copy images share
		// that cluster-global role — re-composing the target gated
		// stack would fail login (28000) until requalified. The
		// cross-cluster drill owns independent roles and proves the
		// target-200 surface leg; this arm's .5 assertions (terminal
		// clearance, fresh owner, stale grant refusal, exact counts)
		// ride the guarded/operator paths and do not need it.
		active, err := target.operator.Head(ctx, tenant)
		if err != nil || active.ActiveLineage != next.Digest() || active.ControlSlot.Kind != "" {
			t.Fatalf("Q29W2 handoff terminal readback mismatch: %+v err=%v", active, err)
		}
		_ = surfaces
		grantRecord, grantPayload := findLineageGrant(t, fx, oldID, oldGen)

		// Fresh recovery owner on the target image, then refreshed-head
		// retries of the OLD lineage_grant.
		freshSvc, err := recovery.NewService(target.operator, target.guarded)
		if err != nil {
			t.Fatal(err)
		}
		freshID, freshGen, err := freshSvc.Admission(ctx, tenant)
		if err != nil {
			t.Fatalf("Q29W2 fresh recovery owner after handoff clearance: %v", err)
		}
		staleGrant := func(why string) {
			h, err := target.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			req := &authority.AppendRequest{Kind: authority.KindLineageGrant, TenantID: tenant, Payload: grantPayload,
				Position: grantRecord.Position, GoverningDigest: grantRecord.GoverningDigest,
				ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead,
				Admission: &authority.AdmissionBinding{Kind: "handoff", ID: oldID, Generation: oldGen}}
			_, _, err = target.operator.Append(ctx, req)
			q29w2CASStale(t, err, why)
		}
		staleGrant("old lineage_grant under fresh recovery owner (refreshed head)")
		pp10CompleteEmptyRecovery(t, target, freshSvc, freshID, freshGen)
		if err := freshSvc.Attest(ctx, tenant, freshID, freshGen); err != nil {
			t.Fatal(err)
		}
		if err := freshSvc.Complete(ctx, tenant, freshID, freshGen); err != nil {
			t.Fatal(err)
		}
		staleGrant("old lineage_grant retry after fresh clearance (refreshed head)")
		staleGrant("old lineage_grant duplicate retry after fresh clearance")
		if n := q29w2CountKindID(t, fx, authority.KindLineageGrant, "handoff_id", oldID); n != 1 {
			t.Fatalf("Q29W2 old lineage_grant count=%d want exactly 1", n)
		}
		if n := q29w2CountKindID(t, fx, authority.KindLineageHandoffComplete, "handoff_id", oldID); n != 1 {
			t.Fatalf("Q29W2 old lineage_handoff_complete count=%d want exactly 1", n)
		}
		if n := q29w2CountKindID(t, fx, authority.KindRecoveryComplete, "recovery_id", freshID); n != 1 {
			t.Fatalf("Q29W2 fresh recovery_complete count=%d want exactly 1", n)
		}
	})
}
