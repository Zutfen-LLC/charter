//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// F04 ordering rows: the F03 pending-fence marker row lives inside the T1
// rollback domain (migration 0023 / internal/records/fence_pending.go). These
// rows exercise the finding's schedule at unchanged production bytes: the
// marker row is committed and a genuine signed recovery-admission (or handoff
// lineage-fence) request is dispatched but held at the transport before the AC
// processes it; the controller stops (no operator request may advance the
// nonce frontier); PostgreSQL is physically restored to the pre-marker image
// (the drill's q08 snapshot/rollback markers) while the AC, configuration and
// lineage custody stay untouched; the same lineage resumes; an ordinary
// protected release passes its marker-free recheck and is parked before its
// allow-audit commit; the held request is delivered; the fence record lands.
//
// The asserted invariant is the one the correction must establish: no
// allow-audit commit and no resolver Phase-1 commit may land under the fence.
// At the unchanged reviewed head these assertions fail — that is the required
// RED outcome; the same bytes pass after the two-layer correction.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"F04-RESTORE-FENCE", f04RestoreFenceRow},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"F04-handoff", f04RestoreHandoffRow},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"F04-resolver", f04RestoreResolverRow},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"F04-B3-DRAIN-FIRST", f04B3DrainFirstRow},
	)
}

// f04HeldRequest is a real, already-signed append captured at the transport
// before its HTTP dispatch, together with the exact bytes needed to re-issue
// it later (a delayed delivery of the very same signed request).
type f04HeldRequest struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
}

// f04HoldTransport captures the first matching append (by kind) and holds it
// before dispatch. While a request is held, cancellation of its context
// returns the context error to the caller (the controller stops). After the
// first capture the transport refuses every further request locally — the
// controller process is gone, so nothing it might have attempted afterwards
// (classification reads, retries) ever reaches the AC; the AC's per-key nonce
// high-water therefore never advances past the held request, which stays
// deliverable. The delivery itself is performed by the test through the base
// transport with the captured bytes (the delayed request finally arriving).
type f04HoldTransport struct {
	base      http.RoundTripper
	kind      authority.Kind
	captured  atomic.Bool
	mu        sync.Mutex
	held      f04HeldRequest
	arrived   chan authority.AppendRequest
	released  chan struct{}
	delivered chan struct{}
}

func (p *f04HoldTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == "/append" && !p.captured.Load() {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		var probe struct {
			Kind authority.Kind `json:"kind"`
		}
		if json.Unmarshal(body, &probe) == nil && probe.Kind == p.kind {
			var appendRequest authority.AppendRequest
			if json.Unmarshal(body, &appendRequest) == nil {
				p.captured.Store(true)
				p.mu.Lock()
				p.held = f04HeldRequest{Method: request.Method, URL: request.URL.String(), Header: request.Header.Clone(), Body: body}
				p.mu.Unlock()
				select {
				case p.arrived <- appendRequest:
				default:
				}
				select {
				case <-p.released:
					return p.base.RoundTrip(request)
				case <-request.Context().Done():
					return nil, request.Context().Err()
				}
			}
		}
	}
	// The controller process is stopped: nothing further from it reaches the
	// AC (classification reads, retries and any later operator request all
	// fail locally, leaving the AC's nonce high-water untouched).
	if p.captured.Load() {
		return nil, fmt.Errorf("f04: controller stopped; request not delivered")
	}
	return p.base.RoundTrip(request)
}

// deliver re-issues the exact captured signed request through the base
// transport with its own context: the delayed request finally reaches the AC.
func (p *f04HoldTransport) deliver() (*http.Response, error) {
	p.mu.Lock()
	held := p.held
	p.mu.Unlock()
	if len(held.Body) == 0 {
		return nil, fmt.Errorf("f04: no held request")
	}
	req, err := http.NewRequestWithContext(context.Background(), held.Method, held.URL, io.NopCloser(bytes.NewReader(held.Body)))
	if err != nil {
		return nil, err
	}
	req.Header = held.Header.Clone()
	resp, err := p.base.RoundTrip(req)
	select {
	case p.delivered <- struct{}{}:
	default:
	}
	return resp, err
}

// f04InstallHold switches the fixture's operator transport to the hold.
func f04InstallHold(t *testing.T, fx *pp10ContinuityFixture, base http.RoundTripper, kind authority.Kind) *f04HoldTransport {
	t.Helper()
	hold := &f04HoldTransport{base: base, kind: kind, arrived: make(chan authority.AppendRequest, 1), released: make(chan struct{}), delivered: make(chan struct{}, 2)}
	fx.operatorTransport.Use(hold)
	t.Cleanup(func() { fx.operatorTransport.Use(base) })
	return hold
}

// f04MarkerRows reports the tenant's pending-fence marker rows through the
// superuser fixture pool.
func f04MarkerRows(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_fence_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&n); err != nil {
		t.Fatalf("f04 marker read: %v", err)
	}
	return n
}

// f04ParkTrigger installs (pre-snapshot) the park trigger on the audit tables
// so the restored image still parks an ordinary release at its allow-audit
// INSERT. The advisory only blocks while another session holds it; the
// blocker session is acquired separately after the restore.
func f04ParkTrigger(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	fx.http.exec(t, `CREATE OR REPLACE FUNCTION f04_park_allow() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.outcome = 'allow' THEN
    PERFORM pg_advisory_xact_lock(`+fmt.Sprint(f02ParkKey1)+`, `+fmt.Sprint(f02ParkKey2)+`);
  END IF;
  RETURN NEW;
END $$`)
	for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
		fx.http.exec(t, `CREATE TRIGGER f04_park_allow BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION f04_park_allow()`)
		tbl := table
		t.Cleanup(func() {
			_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP TRIGGER IF EXISTS f04_park_allow ON "+tbl)
		})
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP FUNCTION IF EXISTS f04_park_allow()")
	})
}

// f04ParkGrantUpdate parks a resolver Phase-1 mutation at its UPDATE through a
// BEFORE UPDATE trigger taking the same park advisory. Installed pre-snapshot
// so the restored image retains it.
func f04ParkGrantUpdate(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	fx.http.exec(t, `CREATE OR REPLACE FUNCTION f04_park_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(`+fmt.Sprint(f02ParkKey1)+`, `+fmt.Sprint(f02ParkKey2)+`);
  RETURN NEW;
END $$`)
	for _, table := range []string{"synthetic_membership_grants", "synthetic_read_grants"} {
		fx.http.exec(t, `CREATE TRIGGER f04_park_update BEFORE UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION f04_park_update()`)
		tbl := table
		t.Cleanup(func() {
			_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP TRIGGER IF EXISTS f04_park_update ON "+tbl)
		})
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP FUNCTION IF EXISTS f04_park_update()")
	})
}

// f04ParkBlocker acquires (post-restore) the park advisory so the parked
// transaction cannot pass its advisory acquisition until released.
func f04ParkBlocker(t *testing.T, fx *pp10ContinuityFixture) (release func(), pid int) {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	cfg.RuntimeParams["application_name"] = "charter_test_f04_park"
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("f04 park blocker connect: %v", err)
	}
	var released bool
	release = func() {
		if released {
			return
		}
		released = true
		_, _ = conn.Exec(context.Background(), "COMMIT")
		_ = conn.Close(context.Background())
	}
	t.Cleanup(release)
	if _, err := conn.Exec(context.Background(), "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(context.Background(), "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(context.Background(), fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
		t.Fatalf("f04 park advisory: %v", err)
	}
	return release, pid
}

// f04WaitWindowOutcome waits until the ordinary window is deterministically
// parked on the park advisory (the pre-correction shape: the recheck passed
// and the transaction reached its allow-audit INSERT) OR the window has
// already completed with a sanitized refusal (the corrected shape: the
// chain-anchored pending-slot gate closes the read before any allow insert).
// Returns (true, nil) when parked; (false, resp) when the window already
// refused (the response is handed to the caller — it is consumed here).
func f04WaitWindowOutcome(t *testing.T, fx *pp10ContinuityFixture, blockerPID int, readDone <-chan *httptest.ResponseRecorder) (bool, *httptest.ResponseRecorder) {
	t.Helper()
	deadline := time.Now().Add(45 * time.Second)
	for {
		select {
		case resp := <-readDone:
			if resp.Code != http.StatusServiceUnavailable {
				t.Fatalf("f04: the window completed with status=%d before delivery (want a parked window or a 503 refusal)", resp.Code)
			}
			return false, resp
		default:
		}
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND pid<>$1 AND state='active' AND wait_event_type='Lock' AND wait_event='advisory'`, blockerPID)
		if err == nil {
			var n int
			if rows.Next() {
				_ = rows.Scan(&n)
			}
			rows.Close()
			if n > 0 {
				return true, nil
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("f04: the ordinary window neither parked nor refused")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// f04DriveAdmission starts the recovery admission with a cancellable context
// and returns the join. The admission's append is captured by the installed
// hold transport.
func f04DriveAdmission(t *testing.T, fx *pp10ContinuityFixture) (result func() (string, uint64, error), cancel func(), finished <-chan struct{}) {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("f04 recovery service: %v", err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	type outcome struct {
		id  string
		gen uint64
		err error
	}
	out := make(chan outcome, 1)
	fin := make(chan struct{})
	go func() {
		defer close(fin)
		id, gen, aerr := svc.Admission(ctx, fx.http.e.tenant)
		out <- outcome{id, gen, aerr}
	}()
	result = func() (string, uint64, error) {
		select {
		case r := <-out:
			return r.id, r.gen, r.err
		case <-time.After(25 * time.Second):
			t.Fatal("f04: admission never terminated")
			return "", 0, nil
		}
	}
	return result, cancel, fin
}

// f04ObserveFenceLanded reads the chain (operator client — safe after the
// delivery) and reports whether the exact fence record landed at the expected
// slot with the control slot owned.
func f04ObserveFenceLanded(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind, expectedSlot uint64) bool {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("f04 head readback: %v", err)
	}
	if head.ControlSlot.Kind == "" {
		return false
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatalf("f04 chain readback: %v", err)
	}
	for i := range chain {
		if chain[i].Kind == kind && chain[i].Slot == expectedSlot {
			return true
		}
	}
	return false
}

// f04DeliverAndObserve delivers the held request and observes the landing.
func f04DeliverAndObserve(t *testing.T, fx *pp10ContinuityFixture, hold *f04HoldTransport, kind authority.Kind, expectedSlot uint64) {
	t.Helper()
	go func() {
		resp, derr := hold.deliver()
		if derr != nil {
			t.Logf("f04 delivery transport error: %v", derr)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		t.Logf("f04 delivered request: status=%d body=%s", resp.StatusCode, string(body))
	}()
	select {
	case <-hold.delivered:
	case <-time.After(25 * time.Second):
		t.Fatal("f04: the retained request was never delivered")
	}
	// The delayed request has landed; the stopped controller's transport
	// stand-in is no longer needed — route the operator client directly so
	// the observation reads reach the AC.
	fx.operatorTransport.Use(hold.base)
	if !f04ObserveFenceLanded(t, fx, authority.KindRecoveryAdmission, expectedSlot) && kind == authority.KindRecoveryAdmission {
		t.Fatal("f04: the delivered admission did not land on the chain at its expected slot")
	}
	if !f04ObserveFenceLanded(t, fx, authority.KindLineageFence, expectedSlot) && kind == authority.KindLineageFence {
		t.Fatal("f04: the delivered lineage fence did not land on the chain at its expected slot")
	}
}

// f04RestoreFenceRow is the primary F04 row: recovery admission, protected
// release window, row-lock boundary path, physical data-directory restore.
func f04RestoreFenceRow(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	before := pp10SurfaceAllows(t, fx, surface)
	// Step 1: the park trigger must be inside the restorable image, and the
	// snapshot must predate the admission's marker row.
	f04ParkTrigger(t, fx)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	// Step 2+3: drive a genuine admission; its signed request is held before
	// the AC processes it.
	headBefore, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("f04 head before admission: %v", err)
	}
	expectedSlot := headBefore.SlotHead + 1
	hold := f04InstallHold(t, fx, r.transport, authority.KindRecoveryAdmission)
	join, cancel, fin := f04DriveAdmission(t, fx)
	defer func() { f04JoinFin(fin) }()
	select {
	case req := <-hold.arrived:
		// Pre-correction the admission itself expects slot k; after the
		// correction the barrier record P0 occupies k and the admission P1
		// expects k+1. Either is a genuine held admission for this schedule.
		if req.TenantID != fx.http.e.tenant || (req.ExpectedSlot != expectedSlot && req.ExpectedSlot != expectedSlot+1) {
			t.Fatalf("f04 held admission request identity: tenant=%s slot=%d want slot %d or %d", req.TenantID, req.ExpectedSlot, expectedSlot, expectedSlot+1)
		}
		expectedSlot = req.ExpectedSlot
	case <-time.After(25 * time.Second):
		t.Fatal("f04: the signed admission request never reached the transport")
	}
	// Step 4: stop the controller (its post-stop reads never reach the AC, so
	// the retained request stays deliverable: no nonce advancement, no
	// terminal disposition).
	cancel()
	id, _, aerr := join()
	if aerr == nil {
		t.Fatalf("f04: admission unexpectedly succeeded while its request was held (id=%s)", id)
	}
	if n := f04MarkerRows(t, fx); n != 1 {
		t.Fatalf("f04: marker rows after controller stop = %d, want 1 (retained)", n)
	}
	// Step 5: physical restore to the pre-marker image (AC untouched).
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	if n := f04MarkerRows(t, fx); n != 0 {
		t.Fatalf("f04: marker rows after restore = %d, want 0 (rolled back)", n)
	}
	// Step 7+8: the ordinary protected release either passes its marker-free
	// recheck and parks before its allow-audit commit (the pre-correction
	// shape) or is already refused by the chain-anchored pending-slot gate
	// (the corrected shape).
	release, blockerPID := f04ParkBlocker(t, fx)
	ctx, cancelRead := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelRead()
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		readDone <- fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	}()
	parked, refusedResp := f04WaitWindowOutcome(t, fx, blockerPID, readDone)
	// Step 9: deliver the retained signed request; the fence record lands.
	f04DeliverAndObserve(t, fx, hold, authority.KindRecoveryAdmission, expectedSlot)
	var resp *httptest.ResponseRecorder
	if refusedResp != nil {
		// The corrected shape: the window already refused at its recheck;
		// the delivered request lands into a closed tenant.
		release()
		resp = refusedResp
	} else {
		// Only now may the parked release proceed to its allow-audit
		// commit — which must be refused under the landed fence.
		release()
		select {
		case resp = <-readDone:
		case <-time.After(25 * time.Second):
			t.Fatal("f04: the parked release never terminated")
		}
	}
	after := pp10SurfaceAllows(t, fx, surface)
	demonstrated := map[string]any{
		"schedule":                   "marker committed + signed admission held -> controller stopped -> physical restore -> release recheck marker-free -> parked -> request delivered -> fence landed",
		"window_parked":              parked,
		"fence_slot":                 expectedSlot,
		"fence_kind":                 "recovery_admission",
		"release_status_observed":    resp.Code,
		"allow_rows_before":          before,
		"allow_rows_after":           after,
		"admission_error_after_stop": fmt.Sprintf("%v", aerr),
	}
	// THE INVARIANT (fails at the unchanged head — the required RED; passes
	// after the correction).
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("F04: the ordinary release committed under the landed fence (status=%d, want 503 sanitized refusal)", resp.Code)
	}
	if after != before {
		t.Errorf("F04: an allow-audit row landed under the landed fence (%d -> %d)", before, after)
	}
	note, _ := json.Marshal(demonstrated)
	return string(note)
}

// f04RestoreHandoffRow is the handoff lineage-fence variant.
func f04RestoreHandoffRow(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	before := pp10SurfaceAllows(t, fx, surface)
	f04ParkTrigger(t, fx)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	headBefore, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("f04 head before handoff fence: %v", err)
	}
	expectedSlot := headBefore.SlotHead + 1
	hold := f04InstallHold(t, fx, r.transport, authority.KindLineageFence)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	fin := make(chan struct{})
	defer func() { f04JoinFin(fin) }()
	go func() {
		defer close(fin)
		// A guarded handoff: the lineage fence append is captured by the
		// hold transport; the handoff cannot proceed past it.
		if herr := fx.handoff.Handoff(ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{}); herr != nil {
			t.Logf("f04 handoff stopped with: %v", herr)
		}
	}()
	select {
	case req := <-hold.arrived:
		if req.TenantID != fx.http.e.tenant || (req.ExpectedSlot != expectedSlot && req.ExpectedSlot != expectedSlot+1) {
			t.Fatalf("f04 held lineage fence identity: tenant=%s slot=%d want slot %d or %d", req.TenantID, req.ExpectedSlot, expectedSlot, expectedSlot+1)
		}
		expectedSlot = req.ExpectedSlot
	case <-time.After(25 * time.Second):
		t.Fatal("f04: the signed lineage fence request never reached the transport")
	}
	cancel()
	<-fin
	if n := f04MarkerRows(t, fx); n != 1 {
		t.Fatalf("f04: marker rows after handoff controller stop = %d, want 1", n)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	if n := f04MarkerRows(t, fx); n != 0 {
		t.Fatalf("f04: marker rows after restore = %d, want 0", n)
	}
	release, blockerPID := f04ParkBlocker(t, fx)
	readCtx, cancelRead := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelRead()
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		readDone <- fx.http.send(readCtx, "alice", http.MethodGet, surface.Path, "")
	}()
	parked, refusedResp := f04WaitWindowOutcome(t, fx, blockerPID, readDone)
	f04DeliverAndObserve(t, fx, hold, authority.KindLineageFence, expectedSlot)
	release()
	var resp *httptest.ResponseRecorder
	if refusedResp != nil {
		resp = refusedResp
	} else {
		select {
		case resp = <-readDone:
		case <-time.After(25 * time.Second):
			t.Fatal("f04: the parked release never terminated (handoff)")
		}
	}
	after := pp10SurfaceAllows(t, fx, surface)
	demonstrated := map[string]any{
		"schedule":                "handoff lineage fence: marker + held signed request -> stop -> restore -> marker-free recheck -> parked -> delivery -> fence landed",
		"window_parked":           parked,
		"fence_slot":              expectedSlot,
		"fence_kind":              "lineage_fence",
		"release_status_observed": resp.Code,
		"allow_rows_before":       before,
		"allow_rows_after":        after,
	}
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("F04-handoff: the ordinary release committed under the landed fence (status=%d, want 503)", resp.Code)
	}
	if after != before {
		t.Errorf("F04-handoff: an allow-audit row landed under the landed fence (%d -> %d)", before, after)
	}
	note, _ := json.Marshal(demonstrated)
	return string(note)
}

// f04RestoreResolverRow is the resolver Phase-1 window variant: an unresolved
// revoke intent (Phase 0 and Phase 1 done, Phase 2 faulted; the restore then
// erases the Phase-1 mutation and the pending row, leaving the §6.1
// shape: unresolved intent on the chain over an unapplied image) plus the
// marker/rollback schedule. The auto-resolution re-drive must not commit its
// Phase-1 mutation under the fence that lands inside its window.
func f04RestoreResolverRow(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	target := surfaces[0]
	f04ParkGrantUpdate(t, fx)
	f04ParkTrigger(t, fx)
	// Step 1: snapshot BEFORE the revoke and the admission.
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	// A revoke with a fault after Phase 1: the intent is on the chain
	// (unresolved — no authority record), the Phase-1 mutation and pending
	// row are committed locally.
	previous := records.TransitionFault
	defer func() { records.TransitionFault = previous }()
	records.TransitionFault = func(afterPhase int) bool { return afterPhase == 1 }
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(target.Grant), "", http.StatusServiceUnavailable)
	records.TransitionFault = nil
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("f04 resolver head: %v", err)
	}
	if len(head.UnresolvedIntents) != 1 {
		t.Fatalf("f04 resolver: unresolved intents=%d, want 1", len(head.UnresolvedIntents))
	}
	expectedSlot := head.SlotHead + 1
	// Step 2+3+4: admission with its request held; controller stopped.
	hold := f04InstallHold(t, fx, r.transport, authority.KindRecoveryAdmission)
	join, cancel, fin := f04DriveAdmission(t, fx)
	defer func() { f04JoinFin(fin) }()
	select {
	case req := <-hold.arrived:
		if req.TenantID != fx.http.e.tenant {
			t.Fatalf("f04 held admission identity: tenant=%s", req.TenantID)
		}
		if req.ExpectedSlot == expectedSlot || req.ExpectedSlot == expectedSlot+1 {
			expectedSlot = req.ExpectedSlot
		}
	case <-time.After(25 * time.Second):
		t.Fatal("f04 resolver: the signed admission request never reached the transport")
	}
	cancel()
	if _, _, aerr := join(); aerr == nil {
		t.Fatal("f04 resolver: admission unexpectedly succeeded while its request was held")
	}
	// Step 5: the restore erases the marker AND the revoke's Phase-1
	// mutation: the intent is unresolved over an unapplied image (§6.1).
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	if n := f04MarkerRows(t, fx); n != 0 {
		t.Fatalf("f04 resolver: marker rows after restore = %d, want 0", n)
	}
	var revokedBefore *time.Time
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target.Grant).Scan(&revokedBefore); err != nil {
		t.Fatalf("f04 resolver grant read: %v", err)
	}
	if revokedBefore != nil {
		t.Fatal("f04 resolver: the restored image unexpectedly still shows the revoke")
	}
	// Step 7+8: the release attempt is refused (C6, the unresolved intent)
	// and its synchronous auto-resolution pass re-drives the intent; the
	// Phase-1 UPDATE parks on the grant trigger.
	release, blockerPID := f04ParkBlocker(t, fx)
	ctx, cancelRead := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelRead()
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		readDone <- fx.http.send(ctx, "alice", http.MethodGet, target.Path, "")
	}()
	// The resolver's re-drive either parks at its Phase-1 mutation (the
	// pre-correction shape) or the synchronous resolution pass is skipped by
	// the in-transaction control-slot check and the window refuses outright
	// (the corrected shape).
	_, refusedResp := f04WaitWindowOutcome(t, fx, blockerPID, readDone)
	// Step 9: deliver the retained request; the fence lands inside the
	// resolver's window.
	f04DeliverAndObserve(t, fx, hold, authority.KindRecoveryAdmission, expectedSlot)
	release()
	if refusedResp != nil {
		t.Logf("f04 resolver release outcome: %d (refused at the recheck)", refusedResp.Code)
	} else {
		select {
		case resp := <-readDone:
			t.Logf("f04 resolver release outcome: %d", resp.Code)
		case <-time.After(25 * time.Second):
			t.Fatal("f04 resolver: the parked window never terminated")
		}
	}
	var revokedAt *time.Time
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target.Grant).Scan(&revokedAt); err != nil {
		t.Fatalf("f04 resolver grant read: %v", err)
	}
	demonstrated := map[string]any{
		"schedule":             "unresolved revoke intent + marker/rollback schedule -> resolver re-drive parked at Phase-1 -> admission delivered -> Phase-1 observed",
		"phase1_revoked_set":   revokedAt != nil,
		"fence_slot":           expectedSlot,
		"window_refused_early": refusedResp != nil,
	}
	// THE INVARIANT: no resolver Phase-1 commit under the fence.
	if revokedAt != nil {
		t.Errorf("F04-resolver: the resolver Phase-1 mutation committed under the landed fence (revoked_at=%v)", revokedAt)
	}
	note, _ := json.Marshal(demonstrated)
	return string(note)
}

// f04B3DrainFirstRow exercises the same ordering with either the physical
// restore or a native marker-loss surrogate. The latter is not drill evidence.
func f04B3DrainFirstRow(t *testing.T, r *drillRig) string {
	t.Helper()
	var fx *pp10ContinuityFixture
	var base http.RoundTripper
	if r == nil {
		fx = newPP10ContinuityFixture(t)
		base = authority.UnixTransport(fx.listener.Addr().String())
	} else {
		fx = newPP10DrillFixture(t, r, r.lineage)
		base = r.transport
	}
	surfaces := pp10AllSurfaces(t, fx)
	// Preserve a separate prior grant state while exercising the I surface.
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(surfaces[0].Grant), "", http.StatusNoContent)
	var revokedAt *time.Time
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, surfaces[0].Grant).Scan(&revokedAt); err != nil || revokedAt == nil {
		t.Fatalf("B3 prior grant state: revoked_at=%v err=%v", revokedAt, err)
	}
	surface := surfaces[1]
	before := pp10SurfaceAllows(t, fx, surface)
	if before != 0 {
		t.Fatalf("B3 initial allows=%d, want 0", before)
	}
	f04ParkTrigger(t, fx)
	if r != nil {
		drillSignal(t, r, "q08-snapshot", "")
		drillWait(t, r, "q08-snapshot")
	}
	headBefore, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	p0Slot := headBefore.SlotHead + 1
	hold := f04InstallHold(t, fx, base, authority.KindFencePending)
	join, cancel, fin := f04DriveAdmission(t, fx)
	defer f04JoinFin(fin)
	defer cancel()
	select {
	case req := <-hold.arrived:
		if req.TenantID != fx.http.e.tenant || req.ExpectedSlot != p0Slot {
			t.Fatalf("B3 held P0 identity: tenant=%s slot=%d want=%d", req.TenantID, req.ExpectedSlot, p0Slot)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("B3 pending append never reached transport")
	}
	cancel()
	if _, _, err := join(); err == nil {
		t.Fatal("B3 held admission unexpectedly succeeded")
	}
	if n := f04MarkerRows(t, fx); n != 1 {
		t.Fatalf("B3 retained marker count=%d, want 1", n)
	}
	schedule := "marker-loss surrogate DELETE -> window parked -> P0 delivered -> window committed -> fresh admission -> post-fence refusal"
	if r == nil {
		if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, `DELETE FROM synthetic_fence_pending WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
			t.Fatalf("B3 marker surrogate delete: %v", err)
		}
	} else {
		schedule = "physical restore -> window parked -> P0 delivered -> window committed -> fresh admission -> post-fence refusal"
		drillSignal(t, r, "q08-rollback", "")
		drillWait(t, r, "q08-rollback")
	}
	if n := f04MarkerRows(t, fx); n != 0 {
		t.Fatalf("B3 marker count after loss=%d, want 0", n)
	}
	release, pid := f04ParkBlocker(t, fx)
	ctx, cancelRead := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelRead()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "") }()
	parked, _ := f04WaitWindowOutcome(t, fx, pid, done)
	if !parked {
		t.Fatal("B3 window refused instead of parking")
	}
	f04DeliverAndObserve(t, fx, hold, authority.KindFencePending, p0Slot)
	if !f04ObserveFenceLanded(t, fx, authority.KindFencePending, p0Slot) {
		t.Fatal("B3 pending record did not land at expected slot")
	}
	pendingHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || pendingHead.ControlSlot.Stage != "pending" {
		t.Fatalf("B3 pending control slot: head=%+v err=%v", pendingHead, err)
	}
	release()
	var resp *httptest.ResponseRecorder
	select {
	case resp = <-done:
	case <-time.After(25 * time.Second):
		t.Fatal("B3 drain-first window did not finish")
	}
	after := pp10SurfaceAllows(t, fx, surface)
	if resp.Code != http.StatusOK || resp.Body.String() != inspectionEventBytes || after != 1 {
		t.Fatalf("B3 drain-first status=%d body=%q allows=%d", resp.Code, resp.Body.String(), after)
	}
	var afterRevoked *time.Time
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, surfaces[0].Grant).Scan(&afterRevoked); err != nil || afterRevoked == nil || !afterRevoked.Equal(*revokedAt) {
		t.Fatalf("B3 prior grant state changed: revoked_at=%v err=%v", afterRevoked, err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	admitCtx, cancelAdmit := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelAdmit()
	id, generation, err := svc.Admission(admitCtx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("B3 fresh admission: %v", err)
	}
	p1Slot := p0Slot + 1
	if !f04ObserveFenceLanded(t, fx, authority.KindRecoveryAdmission, p1Slot) {
		t.Fatal("B3 admission did not land at the next slot")
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatalf("B3 admission state: head=%+v err=%v", head, err)
	}
	releasePost, postPID := f04ParkBlocker(t, fx)
	postDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { postDone <- fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "") }()
	_, post := f04WaitWindowOutcome(t, fx, postPID, postDone)
	releasePost()
	if post == nil {
		select {
		case post = <-postDone:
		case <-time.After(25 * time.Second):
			t.Fatal("B3 post-fence window did not finish")
		}
	}
	postAllows := pp10SurfaceAllows(t, fx, surface)
	if post.Code != http.StatusServiceUnavailable || post.Body.String() != "{\"error\":\"unavailable\"}\n" || postAllows != after {
		t.Fatalf("B3 post-fence status=%d body=%q allows=%d want=%d", post.Code, post.Body.String(), postAllows, after)
	}
	note, _ := json.Marshal(map[string]any{
		"schedule": schedule, "drain_first_status": resp.Code, "drain_first_allows": after,
		"p0_slot": p0Slot, "p1_slot": p1Slot, "post_fence_status": post.Code, "post_fence_allows": postAllows,
	})
	t.Logf("B3 drain-first body=%s results=%s", resp.Body.String(), note)
	return string(note)
}

func TestF04B3DrainFirstLocal(t *testing.T) { f04B3DrainFirstRow(t, nil) }

func f04JoinFin(fin <-chan struct{}) {
	select {
	case <-fin:
	case <-time.After(15 * time.Second):
	}
}

// TestF04MarkerLossLocal is the native diagnostic surrogate: the same
// schedule with a marker-row DELETE in place of the physical restore. It
// proves the window logic in-process; it is NOT qualification evidence (the
// finding requires the real restore).
func TestF04MarkerLossLocal(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	before := pp10SurfaceAllows(t, fx, surface)
	headBefore, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	expectedSlot := headBefore.SlotHead + 1
	base := authority.UnixTransport(fx.listener.Addr().String())
	hold := f04InstallHold(t, fx, base, authority.KindRecoveryAdmission)
	join, cancel, fin := f04DriveAdmission(t, fx)
	defer func() { f04JoinFin(fin) }()
	select {
	case req := <-hold.arrived:
		if req.TenantID != fx.http.e.tenant {
			t.Fatalf("held admission identity: tenant=%s", req.TenantID)
		}
		if req.ExpectedSlot == expectedSlot || req.ExpectedSlot == expectedSlot+1 {
			expectedSlot = req.ExpectedSlot
		}
	case <-time.After(25 * time.Second):
		t.Fatal("the signed admission request never reached the transport")
	}
	cancel()
	if _, _, aerr := join(); aerr == nil {
		t.Fatal("admission unexpectedly succeeded while its request was held")
	}
	if n := f04MarkerRows(t, fx); n != 1 {
		t.Fatalf("marker rows = %d, want 1", n)
	}
	// The rollback surrogate: delete the marker row directly.
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, `DELETE FROM synthetic_fence_pending WHERE tenant_id=$1`, fx.http.e.tenant); err != nil {
		t.Fatalf("marker surrogate delete: %v", err)
	}
	if n := f04MarkerRows(t, fx); n != 0 {
		t.Fatalf("marker rows after surrogate delete = %d, want 0", n)
	}
	releasePark, blockerPID := f02ParkAllowInserts(t, fx)
	readDone := make(chan *httptest.ResponseRecorder, 1)
	ctx, cancelRead := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancelRead()
	go func() {
		readDone <- fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	}()
	_, refusedResp := f04WaitWindowOutcome(t, fx, blockerPID, readDone)
	f04DeliverAndObserve(t, fx, hold, authority.KindRecoveryAdmission, expectedSlot)
	var resp *httptest.ResponseRecorder
	if refusedResp != nil {
		resp = refusedResp
	} else {
		releasePark()
		select {
		case resp = <-readDone:
		case <-time.After(25 * time.Second):
			t.Fatal("the parked release never terminated")
		}
	}
	after := pp10SurfaceAllows(t, fx, surface)
	t.Logf("F04 SURROGATE status=%d allows %d->%d (the unchanged head commits: the RED; the corrected head must refuse)", resp.Code, before, after)
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("F04 surrogate: the release committed under the landed fence (status=%d, want 503)", resp.Code)
	}
	if after != before {
		t.Errorf("F04 surrogate: an allow row landed under the landed fence (%d -> %d)", before, after)
	}
}
