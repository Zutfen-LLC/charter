//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// F03 regressions: ambiguous authority-append outcomes escaping tenant
// serialization. The AC's HTTP client has a finite timeout and the server's
// /append handler never consults the request context, so a genuine signed
// recovery-admission or lineage-fence append can linearize AFTER its caller
// has already returned a transport failure and released the PostgreSQL
// serialization boundary (recovery Admission's deferred release and the
// handoff fence's unconditional release both did exactly that). These tests
// park the append at the transport — retaining the request across the
// caller's failure, never destroying it on cancellation — return an
// ambiguous failure to the controller, prove the boundary was released,
// admit ordinary work, and then deliver the retained append to the REAL AC.
//
// The transport helper never selects on the caller's context to drop a
// captured request: that is exactly the mock shape the finding warns would
// mask the defect.

// f03Request is one retained append request: method, URL, headers and the
// exact body bytes, sufficient to re-issue it against the real AC.
type f03Request struct {
	method, url string
	header      http.Header
	body        []byte
}

// f03DelayedAppend interposes on the operator transport. Append requests of
// the target fence kind are captured and held: before failNow they park
// (the controller is blocked inside its AC round trip with the tenant
// boundary held); after failNow every arrival is failed to its caller with
// the ambiguous error while STILL being retained. deliverOne re-issues the
// oldest retained request through the real transport with a background
// context — the delayed append genuinely lands (real peer verification,
// CAS, fsync and read-back) and its acknowledgment is discarded. allow()
// un-latches failing so later attempts pass through (restart/re-drive
// shapes). loseAck sends the first captured request for real and returns
// the ambiguous error to the caller with the response discarded (the
// durable-append-with-lost-acknowledgment case).
type f03DelayedAppend struct {
	base    http.RoundTripper
	kind    authority.Kind
	arrived chan struct{}
	fail    chan struct{}
	failErr error
	loseAck bool
	// failReads makes the latched state also fail the operator client's
	// read requests (/head, /chain, /record): the controller cannot classify
	// its append's fate, modeling a controller that crashed after the
	// original landed but before resolving it.
	failReads bool
	// holdHeads parks the operator's first /head request: the controller
	// holds the tenant boundary while its head read is parked, so the test
	// can destroy the boundary session before the marker is committed.
	holdHeads    bool
	headArrived  chan struct{}
	releaseHeads chan struct{}
	pass         atomic.Bool
	once         sync.Once
	mu           sync.Mutex
	retained     []f03Request
}

func (p *f03DelayedAppend) failNow() { p.once.Do(func() { close(p.fail) }) }
func (p *f03DelayedAppend) allow()   { p.pass.Store(true) }

func (p *f03DelayedAppend) retainedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.retained)
}

func (p *f03DelayedAppend) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Method != http.MethodPost {
		return p.base.RoundTrip(request)
	}
	if p.holdHeads && request.URL.Path == "/head" {
		select {
		case p.headArrived <- struct{}{}:
		default:
		}
		<-p.releaseHeads
	}
	latched := false
	select {
	case <-p.fail:
		latched = true
	default:
	}
	if latched && p.failReads && !p.pass.Load() && request.URL.Path != "/append" {
		fail := p.failErr
		if fail == nil {
			fail = context.DeadlineExceeded
		}
		return nil, fmt.Errorf("f03 read withheld: %w", fail)
	}
	if request.URL.Path != "/append" {
		return p.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	_ = request.Body.Close()
	request.Body = io.NopCloser(bytes.NewReader(body))
	var probe struct {
		Kind authority.Kind `json:"kind"`
	}
	if json.Unmarshal(body, &probe) != nil || probe.Kind != p.kind {
		return p.base.RoundTrip(request)
	}
	p.mu.Lock()
	p.retained = append(p.retained, f03Request{request.Method, request.URL.String(), request.Header.Clone(), body})
	lose := p.loseAck && len(p.retained) == 1
	p.mu.Unlock()
	select {
	case p.arrived <- struct{}{}:
	default:
	}
	if lose {
		// Really send this one and discard the acknowledgment: the append
		// is durable while the caller sees a transport failure.
		req, rerr := http.NewRequestWithContext(context.Background(), request.Method, request.URL.String(), bytes.NewReader(body))
		if rerr != nil {
			return nil, rerr
		}
		req.Header = request.Header.Clone()
		resp, serr := p.base.RoundTrip(req)
		if serr != nil {
			return nil, serr
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		fail := p.failErr
		if fail == nil {
			fail = context.DeadlineExceeded
		}
		return nil, fmt.Errorf("f03 lost acknowledgment: %w", fail)
	}
	select {
	case <-p.fail:
		if p.pass.Load() {
			return p.base.RoundTrip(request)
		}
		fail := p.failErr
		if fail == nil {
			fail = context.DeadlineExceeded
		}
		return nil, fail
	default:
	}
	// Parked before failNow: the controller holds the tenant boundary while
	// its append is in flight. The caller's context is deliberately NOT
	// consulted — the retained request must survive caller cancellation.
	<-p.fail
	if p.pass.Load() {
		return p.base.RoundTrip(request)
	}
	fail := p.failErr
	if fail == nil {
		fail = context.DeadlineExceeded
	}
	return nil, fail
}

// deliverOne re-issues the oldest retained request through the real AC
// transport with a background context and returns the response status.
func (p *f03DelayedAppend) deliverOne() (int, error) {
	p.mu.Lock()
	if len(p.retained) == 0 {
		p.mu.Unlock()
		return 0, errors.New("no retained append")
	}
	x := p.retained[0]
	p.retained = p.retained[1:]
	p.mu.Unlock()
	req, err := http.NewRequestWithContext(context.Background(), x.method, x.url, bytes.NewReader(x.body))
	if err != nil {
		return 0, err
	}
	req.Header = x.header
	resp, err := p.base.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("delayed append HTTP %d: %s", resp.StatusCode, b)
	}
	return resp.StatusCode, nil
}

func f03Install(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind) *f03DelayedAppend {
	t.Helper()
	base := authority.UnixTransport(fx.listener.Addr().String())
	p := &f03DelayedAppend{base: base, kind: kind, arrived: make(chan struct{}, 1), fail: make(chan struct{}),
		headArrived: make(chan struct{}, 1), releaseHeads: make(chan struct{})}
	fx.operatorTransport.Use(p)
	t.Cleanup(func() {
		p.failNow()
		p.allow()
		select {
		case <-p.releaseHeads:
		default:
			close(p.releaseHeads)
		}
		fx.operatorTransport.Use(base)
	})
	return p
}

func f03Arrived(t *testing.T, p *f03DelayedAppend) {
	t.Helper()
	select {
	case <-p.arrived:
	case <-time.After(20 * time.Second):
		t.Fatal("fence authority append never reached the transport")
	}
}

func f03WaitErr(t *testing.T, c <-chan error) error {
	t.Helper()
	select {
	case e := <-c:
		return e
	case <-time.After(20 * time.Second):
		t.Fatal("control-owner worker did not return")
		return nil
	}
}

// f03Empty asserts through the SERVING client (its own peer identity, so
// the operator nonce high-water is untouched while the original append is
// retained) that no fence has landed and nonexecution is NOT established.
func f03Empty(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	h, e := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if e != nil {
		var api *authority.APIError
		if !errors.As(e, &api) || api.Head == nil {
			t.Fatalf("serving head unavailable: %v", e)
		}
		h = *api.Head
	}
	if h.ControlSlot.Kind != "" && h.ControlSlot.Stage != "pending" {
		t.Fatalf("control slot has an active fence: %+v", h.ControlSlot)
	}
}

// f03MarkerCount reads the durable pending-fence marker population for the
// fixture tenant (raw SQL: the table is protocol state). On a tree without
// the protocol the table is absent: the count is reported as -1 (pure
// diagnostics — every marker assertion lives in the protocol-present
// validation tests, which skip on such trees).
func f03MarkerCount(t *testing.T, fx *pp10ContinuityFixture) (n int, kind string) {
	t.Helper()
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx,
		`SELECT count(*), coalesce(max(kind),'') FROM synthetic_fence_pending WHERE tenant_id=$1`,
		fx.http.e.tenant).Scan(&n, &kind); err != nil {
		return -1, ""
	}
	return n, kind
}

func f03DenyAuditCount(t *testing.T, fx *pp10ContinuityFixture) (deny, unknown int) {
	t.Helper()
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx,
		`SELECT count(*) FILTER (WHERE outcome='deny'), count(*) FILTER (WHERE outcome='unknown') FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action IN ('admission','refusal')`,
		fx.http.e.tenant).Scan(&deny, &unknown); err != nil {
		t.Fatal(err)
	}
	return deny, unknown
}

func f03Admission(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture, p *f03DelayedAppend) <-chan error {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	launched, finished := f02TrackWorker(t, "admission", p.failNow)
	done := make(chan error, 1)
	go func() {
		close(launched)
		defer close(finished)
		_, _, e := svc.Admission(ctx, fx.http.e.tenant)
		done <- e
	}()
	return done
}

func f03Handoff(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture, p *f03DelayedAppend) (<-chan error, *authority.LineageKey) {
	t.Helper()
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	launched, finished := f02TrackWorker(t, "handoff", p.failNow)
	done := make(chan error, 1)
	go func() {
		close(launched)
		defer close(finished)
		done <- fx.handoff.Handoff(ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
	}()
	return done, next
}

// f03ResolveDelayed delivers the retained fence append and resolves its
// fate on both protocol generations. When the delivery lands (200) the fence
// linearized directly — the pre-fix RED shape. When the server refuses the
// delayed original as a nonce replay (401: the resolution retries displaced
// its nonce below the operator high-water, so those exact bytes can never
// execute — a deterministic, irrevocable nonexecution), the re-drive closure
// resolves the retained marker: its retry lands the marker's exact request
// and clears it. Either way the fence ends up durably landed with the
// expected control-slot class, and the caller's invariant assertions apply.
func f03ResolveDelayed(t *testing.T, fx *pp10ContinuityFixture, p *f03DelayedAppend, slot string, redrive func() error) {
	t.Helper()
	code, err := p.deliverOne()
	if err == nil && code == http.StatusOK {
		f03AssertLanded(t, fx, p, slot)
		return
	}
	if code != http.StatusUnauthorized {
		t.Fatalf("delayed fence append was neither landed nor nonce-refused: code=%d err=%v", code, err)
	}
	t.Logf("observed: delayed original nonce-refused (resolution retries displaced it); resolving via re-drive")
	p.allow()
	if rerr := redrive(); rerr != nil {
		t.Logf("re-drive returned %v (post-fence drain expectations are expected for the handoff)", rerr)
	}
	f03AssertLanded(t, fx, p, slot)
}

// f03AssertLanded asserts the fence genuinely linearized on the AC (real
// durability) with the expected control-slot class. The operator client is
// only used AFTER the fence landed, so the delivered request's nonce is
// still above the operator high-water.
func f03AssertLanded(t *testing.T, fx *pp10ContinuityFixture, p *f03DelayedAppend, slot string) {
	t.Helper()
	h, e := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if e != nil {
		t.Fatal(e)
	}
	if h.ControlSlot.Kind != slot {
		t.Fatalf("landed control slot=%q want %q", h.ControlSlot.Kind, slot)
	}
	chain, e := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, r := range chain {
		if r.Kind == p.kind {
			found = true
			if p.kind == authority.KindRecoveryAdmission {
				var v authority.RecoveryAdmissionPayload
				if json.Unmarshal(r.Payload, &v) != nil || v.RecoveryID != h.ControlSlot.ID || v.Generation != h.ControlSlot.Generation {
					t.Fatal("landed admission payload mismatch")
				}
			}
		}
	}
	if !found {
		t.Fatalf("landed chain missing %s record", p.kind)
	}
}

// f03ReleaseParked reports whether the ordinary release transaction is
// deterministically parked at its allow-audit INSERT (blocked by this
// test's blocker connection), observed by identity through the unmasked
// fixture pool.
func f03ReleaseParked(t *testing.T, fx *pp10ContinuityFixture, probe f02PoolProbe, blockerPID int) bool {
	t.Helper()
	var parked int
	err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity a
		WHERE a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='advisory' AND a.pid<>pg_backend_pid()
		AND a.usename=$2 AND a.query LIKE 'INSERT INTO synthetic_%' AND $1 = ANY(pg_blocking_pids(a.pid))`,
		blockerPID, probe.serveUser).Scan(&parked)
	return err == nil && parked > 0
}

// f03StageRelease waits until the ordinary release is either parked at its
// allow-audit insert (the pre-fix shape: its gate evaluation already passed
// with no fence visible) or has returned a response (the post-fix shape:
// refused under the durable pending-fence marker before its gate
// evaluation). Both shapes are deterministic; neither uses sleeps for
// synchronization.
func f03StageRelease(t *testing.T, fx *pp10ContinuityFixture, readDone <-chan *httptest.ResponseRecorder, probe f02PoolProbe, blockerPID int) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case resp := <-readDone:
			return resp, false
		default:
		}
		if f03ReleaseParked(t, fx, probe, blockerPID) {
			return nil, true
		}
		time.Sleep(20 * time.Millisecond)
	}
	f02DumpActive(t, fx)
	t.Fatal("ordinary release neither parked at its allow insert nor returned")
	return nil, false
}

// f03Unresolved reports whether err is the protocol's distinct unresolved
// outcome (matched by message shape; the sentinel symbol is production
// state this file deliberately does not depend on, so the same test bytes
// compile and run on the pre-fix tree).
func f03Unresolved(err error) bool {
	return err != nil && bytes.Contains([]byte(err.Error()), []byte("unresolved"))
}

// f03ReleaseCase stages the maintainer-named interleaving for one
// control-owner class and boundary shape: the fence append is parked at the
// transport; an ambiguous transport failure is returned to the controller;
// the controller's PostgreSQL serialization boundary is released (proven by
// the ordinary release acquiring the row and reaching its staged point);
// the delayed append is then delivered to the real AC. The intended
// invariant: no protected allow commit may land while the fence append's
// fate was unresolved, and none after it landed — the release must refuse
// with a sanitized body, no allow row, and (for the admission) no
// definitive deny audit for an ambiguous outcome.
func f03ReleaseCase(t *testing.T, kind authority.Kind, bypass bool) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	before := pp10SurfaceAllows(t, fx, surface)
	probe := f02NewPoolProbe(t, fx)
	launched, finished := f02TrackWorker(t, "release")
	unpark, allowBlockerPID := f02ParkAllowInserts(t, fx)
	var resolve func()
	if bypass {
		resolve = f02PreparedHolder(t, fx)
	}
	p := f03Install(t, fx, kind)
	var done <-chan error
	var handoffNext *authority.LineageKey
	if kind == authority.KindRecoveryAdmission {
		done = f03Admission(fx.http.ctx, t, fx, p)
	} else {
		done, handoffNext = f03Handoff(fx.http.ctx, t, fx, p)
	}
	f03Arrived(t, p)
	f03Empty(t, fx)
	if kind == authority.KindRecoveryAdmission {
		chain, e := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, r := range chain {
			if r.Kind == kind {
				t.Fatal("admission already on chain before the ambiguity")
			}
		}
	}
	// The re-drive resolves a retained marker after the delayed original is
	// nonce-refused: for the admission a fresh service returns the landed
	// marker identity as success; for the handoff the re-run re-owns the
	// landed fence and stops at the (expected) positive-drain refusal.
	redrive := func() error {
		if kind == authority.KindRecoveryAdmission {
			svc, err := recovery.NewService(fx.operator, fx.guarded)
			if err != nil {
				t.Fatal(err)
			}
			_, _, aerr := svc.Admission(fx.http.ctx, fx.http.e.tenant)
			return aerr
		}
		return fx.handoff.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), handoffNext.Digest(), handoff.DrainEvidence{})
	}
	// Return the ambiguous transport failure to the controller without
	// establishing nonexecution.
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("ambiguous fence append returned success")
	}
	if resolve != nil {
		resolve()
	}
	// The controller's serialization boundary has been released: the
	// ordinary release acquires the tenant row (it could not while the
	// boundary held it) and reaches its staged point — parked at its
	// allow-audit insert after a passed gate evaluation (pre-fix), or
	// already refused (post-fix).
	read := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		close(launched)
		defer close(finished)
		read <- fx.http.send(fx.http.ctx, "alice", http.MethodGet, surface.Path, "")
	}()
	resp, parked := f03StageRelease(t, fx, read, probe, allowBlockerPID)
	slot := "recovery"
	if kind == authority.KindLineageFence {
		slot = "handoff"
	}
	if parked {
		// Pre-fix shape: the release passed its gate evaluation with no
		// fence visible; nonexecution is still not established, and the
		// delayed append lands inside the release's window.
		f03Empty(t, fx)
		f03ResolveDelayed(t, fx, p, slot, redrive)
		unpark()
		select {
		case resp = <-read:
		case <-time.After(15 * time.Second):
			t.Fatal("parked release never terminated")
		}
	} else {
		// Post-fix shape: refused under the marker. The delayed append
		// still lands — and the tenant must remain closed.
		f03ResolveDelayed(t, fx, p, slot, redrive)
		unpark()
		resp2 := fx.http.send(fx.http.ctx, "alice", http.MethodGet, surface.Path, "")
		if resp2.Code != http.StatusServiceUnavailable {
			t.Errorf("second release after the late-landed fence returned code=%d, want 503", resp2.Code)
		}
	}
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("release returned code=%d, want 503 (sanitized refusal)", resp.Code)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
		t.Errorf("release committed %d allow rows across the ambiguous/landed fence, want 0", delta)
	}
	if kind == authority.KindRecoveryAdmission && !bypass {
		deny, unknown := f03DenyAuditCount(t, fx)
		if deny != 0 {
			t.Errorf("ambiguous admission recorded %d definitive deny audit rows, want 0", deny)
		}
		n, mkind := f03MarkerCount(t, fx)
		t.Logf("observed audit state: deny=%d unknown=%d markers=%d kind=%s", deny, unknown, n, mkind)
	}
}

func TestF03AmbiguousAdmissionEscapesSerialization(t *testing.T) {
	f03ReleaseCase(t, authority.KindRecoveryAdmission, false)
}

func TestF03AmbiguousLineageFenceEscapesSerialization(t *testing.T) {
	f03ReleaseCase(t, authority.KindLineageFence, false)
}

func TestF03AmbiguousBypassPathEscapesSerialization(t *testing.T) {
	f03ReleaseCase(t, authority.KindRecoveryAdmission, true)
}

// TestF03AmbiguousResolverPhaseOneEscapesSerialization stages the same
// ambiguity for the resolver's authority-sensitive Phase 1 window: a signed
// unresolved intent exists (a revocation interrupted after its Phase 0
// append), the admission append's outcome is ambiguous, the boundary is
// released, and the resolver runs. Pre-fix, the resolver re-drives the
// intent and parks at its Phase-1 pending INSERT after its authority
// recheck passed with no fence visible; the admission append then lands and
// the pending row commits — a prohibited Phase 1 commit. Post-fix the
// resolver skips (no Phase-1 re-drive while the marker is unresolved) and
// no pending row ever lands.
func TestF03AmbiguousResolverPhaseOneEscapesSerialization(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	// Interrupt the revocation after its Phase 0 intent append: the signed
	// intent is durable on the chain, no pending row, no authority record.
	fx.http.exec(t, `CREATE FUNCTION f03_abort_phase1() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture phase1 interruption'; END $$`)
	fx.http.exec(t, `CREATE TRIGGER f03_abort_phase1 BEFORE UPDATE ON synthetic_authority_position FOR EACH ROW EXECUTE FUNCTION f03_abort_phase1()`)
	fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+surface.Grant+"/revoke", "", http.StatusServiceUnavailable)
	fx.http.exec(t, `DROP TRIGGER f03_abort_phase1 ON synthetic_authority_position`)
	fx.http.exec(t, `DROP FUNCTION f03_abort_phase1()`)
	h, e := fx.serving.Head(ctx, tenant)
	if e != nil || len(h.UnresolvedIntents) != 1 {
		t.Fatalf("phase0 intent missing: head=%+v err=%v", h, e)
	}
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatal(err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("admission returned success under an ambiguous append")
	}
	// Park the resolver at its Phase-1 pending INSERT (pre-fix) or observe
	// it finish without inserting (post-fix).
	fx.http.exec(t, `CREATE FUNCTION f03_park_pending() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(743402,918275); RETURN NEW; END $$`)
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION IF EXISTS f03_park_pending()`)
	})
	fx.http.exec(t, `CREATE TRIGGER f03_park_pending BEFORE INSERT ON synthetic_authority_pending FOR EACH ROW EXECUTE FUNCTION f03_park_pending()`)
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(context.Background(), `DROP TRIGGER IF EXISTS f03_park_pending ON synthetic_authority_pending`)
	})
	block, e := fx.http.records.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var once sync.Once
	// unpark is idempotent; it is registered both for the normal flow and
	// with the resolver's bounded join below, so an early failure releases
	// the parked resolver before the join runs.
	unpark := func() { once.Do(func() { _, _ = block.Exec(context.Background(), "COMMIT"); block.Release() }) }
	t.Cleanup(unpark)
	var pid int
	if e = block.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); e != nil {
		t.Fatal(e)
	}
	if _, e = block.Exec(ctx, "BEGIN"); e != nil {
		t.Fatal(e)
	}
	if _, e = block.Exec(ctx, "SELECT pg_advisory_xact_lock(743402,918275)"); e != nil {
		t.Fatal(e)
	}
	probe := f02NewPoolProbe(t, fx)
	resolverLaunched, resolverFinished := f02TrackWorker(t, "resolver", unpark)
	resolverDone := make(chan struct{}, 1)
	go func() {
		close(resolverLaunched)
		defer close(resolverFinished)
		defer func() { resolverDone <- struct{}{} }()
		inspection.ResolveOutstanding(ctx, tenant)
	}()
	parked := false
	staged := false
	deadline := time.Now().Add(10 * time.Second)
	for !staged {
		select {
		case <-resolverDone:
			parked = false
			staged = true
		default:
		}
		if staged {
			break
		}
		if f03ReleaseParked(t, fx, probe, pid) {
			parked = true
			staged = true
			break
		}
		select {
		case <-resolverDone:
			parked = false
			staged = true
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			f02DumpActive(t, fx)
			t.Fatal("resolver neither parked at its pending insert nor finished")
		}
	}
	redrive := func() error {
		svc, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		_, _, aerr := svc.Admission(ctx, tenant)
		return aerr
	}
	if parked {
		// Pre-fix: the resolver's recheck passed with no fence visible; the
		// admission then lands inside the resolver's Phase-1 window.
		f03Empty(t, fx)
		f03ResolveDelayed(t, fx, p, "recovery", redrive)
		unpark()
		select {
		case <-resolverDone:
		case <-time.After(15 * time.Second):
			t.Fatal("parked resolver never terminated")
		}
	} else {
		// Post-fix: the resolver skipped (no Phase-1 commit). The delayed
		// admission still lands and the resolver must stay closed under it.
		f03ResolveDelayed(t, fx, p, "recovery", redrive)
		unpark()
		inspection.ResolveOutstanding(ctx, tenant)
	}
	pending, _ := f02AuthorityState(t, fx)
	t.Logf("observed: admission landed with resolver %s; pending rows=%d", map[bool]string{true: "parked at synthetic_authority_pending", false: "skipped under the marker"}[parked], pending)
	if pending != 0 {
		t.Errorf("resolver committed %d pending rows across the ambiguous/landed fence, want 0", pending)
	}
	if revoked := f02GrantRevoked(t, fx, surface.Grant); revoked {
		t.Error("resolver applied the revoked grant across the ambiguous/landed fence")
	}
}

// TestF03CaptureAndFenceAmbiguityDoesNotOpenTenant is coverage-only: a lost
// CaptureAndFence acknowledgment cannot reopen a tenant already protected
// by its landed recovery admission (the landed admission's control slot
// fences ordinary windows; the capture's own ambiguity is a liveness
// matter, not a serialization escape).
func TestF03CaptureAndFenceAmbiguityDoesNotOpenTenant(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	svc, e := recovery.NewService(fx.operator, fx.guarded)
	if e != nil {
		t.Fatal(e)
	}
	id, gen, e := svc.Admission(ctx, tenant)
	if e != nil {
		t.Fatal(e)
	}
	_, e = svc.Drain(ctx, tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"fixture_assumption":"protocol-only-not-physical-proof"}`)})
	if e != nil {
		t.Fatal(e)
	}
	p := f03Install(t, fx, authority.KindRecoveryFence)
	launched, finished := f02TrackWorker(t, "capture", p.failNow)
	done := make(chan error, 1)
	go func() {
		close(launched)
		defer close(finished)
		_, e := svc.CaptureAndFence(ctx, tenant, id, gen)
		done <- e
	}()
	f03Arrived(t, p)
	p.failNow()
	if e := f03WaitErr(t, done); e == nil {
		t.Fatal("capture returned success under an ambiguous append")
	}
	before := pp10SurfaceAllows(t, fx, surface)
	for i := 0; i < 2; i++ {
		if i == 1 {
			if _, e := p.deliverOne(); e != nil {
				t.Logf("delayed capture fence delivery: %v (the landed admission already fences)", e)
			}
			f03AssertLanded(t, fx, p, "recovery")
		}
		resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
		if resp.Code != http.StatusServiceUnavailable {
			t.Errorf("coverage-only release %d code=%d want 503", i, resp.Code)
		}
		if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
			t.Errorf("coverage-only release %d committed %d allow rows", i, delta)
		}
	}
}

// f03ProtocolPresent reports whether the durable pending-fence protocol is
// available on this tree; the validation-matrix tests below are protocol
// coverage and skip on trees without it (the pre-fix RED replay tree).
func f03ProtocolPresent(t *testing.T, fx *pp10ContinuityFixture) bool {
	t.Helper()
	var present bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx,
		`SELECT to_regclass('synthetic_fence_pending') IS NOT NULL`).Scan(&present); err != nil {
		t.Fatal(err)
	}
	if !present {
		t.Skip("durable pending-fence protocol absent on this tree")
	}
	return true
}

// TestF03DefinitiveRejectionReopensTenant: a definitively refused fence
// append (CAS lost to the pending-completion forwarding's record) clears
// its marker, records the definitive denial, and the tenant reopens for
// ordinary work.
func TestF03DefinitiveRejectionReopensTenant(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	// Pending work from an interrupted revocation (Phase 1 committed).
	records.TransitionFault = func(afterPhase int) bool { return afterPhase == 1 }
	t.Cleanup(func() { records.TransitionFault = nil })
	fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+surface.Grant+"/revoke", "", http.StatusServiceUnavailable)
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatal(err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	// The prepared-holder bypass shape: while the admission's append is
	// parked, the boundary holds only the recheck advisory, so the boundary-
	// free forwarding pass can land the pending record and acknowledge it
	// (a row-locked boundary would block the acknowledgment instead).
	resolveHolder := f02PreparedHolder(t, fx)
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	resolveHolder()
	// The boundary-free forwarding pass lands the pending record while the
	// admission's append is held (Q-28's designed stale-append refusal).
	resolveLaunched, resolveFinished := f02TrackWorker(t, "resolver")
	go func() {
		close(resolveLaunched)
		defer close(resolveFinished)
		inspection.ResolveOutstanding(ctx, tenant)
	}()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if pending, _ := f02AuthorityState(t, fx); pending == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pending, _ := f02AuthorityState(t, fx); pending != 0 {
		t.Fatal("pending forwarding never resolved the interrupted revocation")
	}
	// Fail the parked append to its caller: the resolution reads the
	// authenticated chain, observes the forwarding's conflicting record at
	// the append's expected slot and concludes irrevocable nonexecution
	// (the marker is cleared and the refusal is definitive).
	p.failNow()
	aerr := f03WaitErr(t, done)
	if aerr == nil {
		t.Fatal("definitively refused admission returned success")
	}
	if f03Unresolved(aerr) {
		t.Fatalf("definitive refusal misclassified as unresolved: %v", aerr)
	}
	// The held original bytes are terminally refused server-side too: either
	// the CAS is stale against the forwarding's record (409), or the
	// resolution retries displaced the original's nonce below the operator
	// high-water and the server refuses the replay (401) — both are
	// irrevocable refusals of those exact bytes.
	if code, err := p.deliverOne(); err == nil || (code != http.StatusConflict && code != http.StatusUnauthorized) {
		t.Fatalf("delayed admission append was not definitively refused: code=%d err=%v", code, err)
	} else {
		t.Logf("observed: delayed original refused with HTTP %d (terminal)", code)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("definitively refused admission left %d pending markers, want 0", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 1 {
		t.Errorf("definitive refusal audit rows=%d, want 1", deny)
	}
	if !f02GrantRevoked(t, fx, surface.Grant) {
		t.Error("forwarded revocation did not apply")
	}
	// The tenant reopens: an ordinary release on a still-valid surface (the
	// revoked grant's own surface legitimately 404s) succeeds.
	other := surfaces[1]
	resp := fx.http.send(ctx, "alice", http.MethodGet, other.Path, "")
	if resp.Code != http.StatusOK {
		t.Errorf("release after definitive rejection code=%d, want 200", resp.Code)
	}
}

// TestF03LostAcknowledgmentResolvesExecuted: a durable append whose
// acknowledgment was lost resolves positively — the controller observes the
// exact record on the chain and reports success, never a refusal.
func TestF03LostAcknowledgmentResolvesExecuted(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	p.loseAck = true
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow() // subsequent attempts pass through (the retry must reach the AC)
	if err := f03WaitErr(t, done); err != nil {
		t.Fatalf("lost-acknowledgment admission did not resolve to success: %v", err)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("resolved admission left %d pending markers, want 0", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 0 {
		t.Errorf("lost-acknowledgment admission recorded %d deny rows, want 0", deny)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" {
		t.Fatalf("control slot=%+v, want an owned recovery admission", head.ControlSlot)
	}
	before := pp10SurfaceAllows(t, fx, surface)
	resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("release under the landed admission code=%d, want 503", resp.Code)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
		t.Errorf("release under the landed admission committed %d allow rows", delta)
	}
}

// TestF03ControllerCancellationAndRestartAdoptsMarker: caller cancellation
// during the append is ambiguous (never nonexecution); the unresolved
// marker holds the tenant closed, and a restarted controller adopts the
// marker by exact identity and resolves it to success.
func TestF03ControllerCancellationAndRestartAdoptsMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	p.failErr = context.Canceled
	admissionCtx, cancelAdmission := context.WithCancel(ctx)
	t.Cleanup(cancelAdmission)
	done := f03Admission(admissionCtx, t, fx, p)
	f03Arrived(t, p)
	// Controller cancellation while the append is parked: the transport
	// deliberately keeps the retained request alive across cancellation.
	cancelAdmission()
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("cancelled admission returned success")
	}
	// The retained append was never delivered: nonexecution is NOT
	// established, the marker is retained, and the tenant stays closed.
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "recovery" {
		t.Fatalf("pending marker=%d kind=%q, want 1 recovery", n, kind)
	}
	deny, unknown := f03DenyAuditCount(t, fx)
	if deny != 0 || unknown == 0 {
		t.Errorf("cancelled admission audit deny=%d unknown=%d, want 0/1", deny, unknown)
	}
	before := pp10SurfaceAllows(t, fx, surface)
	resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("release during the unresolved window code=%d, want 503", resp.Code)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
		t.Errorf("release during the unresolved window committed %d allow rows", delta)
	}
	// Restart: a fresh service adopts the pending marker by exact identity
	// and its resolution retry lands (the original is still retained).
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	p.allow()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, aerr := svc.Admission(ctx, tenant)
	if aerr != nil {
		t.Fatalf("restart did not adopt the pending marker: %v", aerr)
	}
	if id != markerOpID {
		t.Fatalf("adopted admission id=%q, want the marker's exact identity %q", id, markerOpID)
	}
	if gen == 0 {
		t.Fatal("adopted admission generation missing")
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("adopted marker not cleared: %d remain", n)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the adopted recovery admission", head.ControlSlot)
	}
}

// TestF03BoundarySessionLossKeepsMarkerClosed: losing the PostgreSQL
// lock-owning session (controller death) during the unresolved window does
// not open the tenant — the durable marker fences — and the late-landing
// append keeps it closed until a re-drive resolves the marker.
func TestF03BoundarySessionLossKeepsMarkerClosed(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surface := pp10AllSurfaces(t, fx)[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	// The admission is parked inside its AC round trip, holding the tenant
	// row boundary on a guarded session. Terminate that session.
	boundaryPID := 0
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && boundaryPID == 0 {
		_ = fx.http.e.st.DB.QueryRow(ctx, `SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
			WHERE l.relation='tenants'::regclass AND l.granted AND a.state='idle in transaction'
			AND a.application_name='charter_test_guarded' LIMIT 1`).Scan(&boundaryPID)
		if boundaryPID == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if boundaryPID == 0 {
		f02DumpActive(t, fx)
		t.Fatal("boundary session not found")
	}
	if _, err := fx.http.e.st.DB.Exec(ctx, `SELECT pg_terminate_backend($1)`, boundaryPID); err != nil {
		t.Fatal(err)
	}
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("session-lost admission returned success")
	}
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "recovery" {
		t.Fatalf("marker after session loss=%d kind=%q, want 1 recovery", n, kind)
	}
	before := pp10SurfaceAllows(t, fx, surface)
	for i := 0; i < 2; i++ {
		if i == 1 {
			// The delayed original is nonce-refused (the resolution retries
			// displaced it); the re-drive resolves the retained marker.
			var markerOpID string
			if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
				t.Fatal(err)
			}
			redrive := func() error {
				svc, err := recovery.NewService(fx.operator, fx.guarded)
				if err != nil {
					t.Fatal(err)
				}
				id, _, aerr := svc.Admission(ctx, tenant)
				if aerr == nil && id != markerOpID {
					t.Fatalf("re-drive after session loss resolved the wrong identity: %q", id)
				}
				return aerr
			}
			f03ResolveDelayed(t, fx, p, "recovery", redrive)
			if n, _ := f03MarkerCount(t, fx); n != 0 {
				t.Errorf("re-drive after session loss left %d markers", n)
			}
		}
		resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
		if resp.Code != http.StatusServiceUnavailable {
			t.Errorf("release %d after boundary-session loss code=%d, want 503", i, resp.Code)
		}
		if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
			t.Errorf("release %d after boundary-session loss committed %d allow rows", i, delta)
		}
	}
}

// TestF03ForeignPendingMarkerRefusesAdoption: an unresolved handoff fence
// append owns the tenant; the recovery admission must refuse (foreign
// control class, exact retry and recovery ownership) without touching the
// marker.
func TestF03ForeignPendingMarkerRefusesAdoption(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindLineageFence)
	done, _ := f03Handoff(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("ambiguous handoff returned success")
	}
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "handoff" {
		t.Fatalf("handoff marker=%d kind=%q, want 1 handoff", n, kind)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	_, _, aerr := svc.Admission(ctx, tenant)
	if aerr == nil {
		t.Fatal("adoption of a foreign marker returned success")
	}
	if !bytes.Contains([]byte(aerr.Error()), []byte("another control class")) {
		t.Fatalf("foreign marker refusal did not name the ownership rule: %v", aerr)
	}
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "handoff" {
		t.Fatalf("foreign marker disturbed: %d kind=%q", n, kind)
	}
}

// TestF03UnrelatedTenantUnaffected: while this tenant's fence append is
// unresolved, an unrelated tenant's ordinary release proceeds normally.
func TestF03UnrelatedTenantUnaffected(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("ambiguous admission returned success")
	}
	if n, _ := f03MarkerCount(t, fx); n != 1 {
		t.Fatalf("unresolved marker=%d, want 1", n)
	}
	// A second, unrelated tenant (its own schema, fixtures and AC tenant)
	// serves ordinary work while this tenant is closed.
	fxB := newPP10ContinuityFixture(t)
	surfaceB := pp10AllSurfaces(t, fxB)[0]
	beforeB := pp10SurfaceAllows(t, fxB, surfaceB)
	respB := fxB.http.send(fxB.http.ctx, "alice", http.MethodGet, surfaceB.Path, "")
	if respB.Code != http.StatusOK {
		t.Errorf("unrelated tenant release code=%d, want 200", respB.Code)
	}
	if delta := pp10SurfaceAllows(t, fxB, surfaceB) - beforeB; delta != 1 {
		t.Errorf("unrelated tenant allow delta=%d, want 1", delta)
	}
	if n, _ := f03MarkerCount(t, fx); n != 1 {
		t.Fatalf("unrelated tenant activity disturbed this tenant's marker: %d", n)
	}
}

// TestF03FreshTransitionRefusedUnderMarker: a fresh governing transition
// (a grant revocation) must refuse while a control-owner fence append is
// unresolved — no new intent, no pending row, no mutation — and must stay
// refused after the late admission lands. Pre-fix this is a fifth intended
// RED: the unresolved admission gated nothing.
func TestF03FreshTransitionRefusedUnderMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("ambiguous admission returned success")
	}
	if n, _ := f03MarkerCount(t, fx); n == 0 {
		t.Fatal("unresolved marker absent although the protocol is present")
	}
	// The revocation (a fresh governing transition) must refuse under the
	// unresolved marker: no mutation, no pending row, no new intent.
	pendingBefore, _ := f02AuthorityState(t, fx)
	head, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	unresolvedBefore := len(head.UnresolvedIntents)
	resp := fx.http.send(ctx, "erin", http.MethodPost, membershipBase+"grants/"+surface.Grant+"/revoke", "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("revocation under the unresolved marker code=%d, want 503", resp.Code)
	}
	pendingAfter, _ := f02AuthorityState(t, fx)
	if pendingAfter != pendingBefore {
		t.Errorf("revocation under the unresolved marker left %d new pending rows", pendingAfter-pendingBefore)
	}
	head, err = fx.serving.Head(ctx, tenant)
	if err != nil {
		var api *authority.APIError
		if !errors.As(err, &api) || api.Head == nil {
			t.Fatal(err)
		}
		head = *api.Head
	}
	if len(head.UnresolvedIntents) != unresolvedBefore {
		t.Errorf("revocation under the unresolved marker left %d new intents", len(head.UnresolvedIntents)-unresolvedBefore)
	}
	if revoked := f02GrantRevoked(t, fx, surface.Grant); revoked {
		t.Error("revocation applied under the unresolved marker")
	}
	// The landing/re-drive tail is protocol coverage: on a tree without
	// the protocol the intended RED assertions above stand on their own.
	if n, _ := f03MarkerCount(t, fx); n < 0 {
		return
	}
	// After the late admission lands the transition stays refused.
	f03EmptyOrLanded(t, fx)
	if n, _ := f03MarkerCount(t, fx); n >= 1 {
		redrive := func() error {
			svc, err := recovery.NewService(fx.operator, fx.guarded)
			if err != nil {
				t.Fatal(err)
			}
			_, _, aerr := svc.Admission(ctx, tenant)
			return aerr
		}
		f03ResolveDelayed(t, fx, p, "recovery", redrive)
	} else {
		f03AssertLanded(t, fx, p, "recovery")
	}
	resp = fx.http.send(ctx, "erin", http.MethodPost, membershipBase+"grants/"+surfaces[1].Grant+"/revoke", "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("revocation under the landed admission code=%d, want 503", resp.Code)
	}
}

// f03EmptyOrLanded asserts the control slot is empty OR owned by the expected
// class (the pre-fix tree can land the fence directly).
func f03EmptyOrLanded(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	h, e := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if e != nil {
		t.Fatal(e)
	}
	if h.ControlSlot.Kind != "" && h.ControlSlot.Kind != "recovery" {
		t.Fatalf("unexpected control slot: %+v", h.ControlSlot)
	}
}

// TestF03BoundaryLossBeforeMarkerAbortsAppend: the boundary's lock-owning
// session is destroyed BETWEEN acquisition and the marker insert (the head
// read is parked across the kill). The controller must detect the loss (the
// boundary probe), NOT issue the append into an ordinary window whose
// marker-free recheck already passed, retain the marker, and a re-drive must
// resolve it under a fresh boundary. Pre-fix this is a sixth intended RED:
// the append was issued after the boundary was already gone.
func TestF03BoundaryLossBeforeMarkerAbortsAppend(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	p.holdHeads = true
	done := f03Admission(ctx, t, fx, p)
	select {
	case <-p.headArrived:
	case <-time.After(20 * time.Second):
		t.Fatal("admission head read never reached the transport")
	}
	// The boundary is held while the head read is parked: destroy it.
	boundaryPID := 0
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && boundaryPID == 0 {
		_ = fx.http.e.st.DB.QueryRow(ctx, `SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
			WHERE l.relation='tenants'::regclass AND l.granted AND a.state='idle in transaction'
			AND a.application_name='charter_test_guarded' LIMIT 1`).Scan(&boundaryPID)
		if boundaryPID == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if boundaryPID == 0 {
		f02DumpActive(t, fx)
		t.Fatal("boundary session not found")
	}
	if _, err := fx.http.e.st.DB.Exec(ctx, `SELECT pg_terminate_backend($1)`, boundaryPID); err != nil {
		t.Fatal(err)
	}
	close(p.releaseHeads)
	// Post-fix: the controller aborts BEFORE the append (unresolved, marker
	// retained, nothing captured). Pre-fix: the append is issued (the
	// defect) and the controller later returns the injected failure.
	select {
	case errA := <-done:
		if errA == nil {
			t.Fatal("boundary-lost admission returned success")
		}
		if !f03Unresolved(errA) {
			t.Errorf("boundary loss before the marker did not abort fail-closed: %v", errA)
		}
	case <-p.arrived:
		t.Logf("observed: fence append issued although the boundary session was already lost")
		p.failNow()
		if err := f03WaitErr(t, done); err == nil {
			t.Fatal("boundary-lost admission returned success")
		}
		t.Errorf("fence append was issued after the boundary session was lost (no probe)")
	case <-time.After(20 * time.Second):
		t.Fatal("boundary-lost admission never terminated")
	}
	if got := p.retainedCount(); got != 0 {
		t.Errorf("boundary-lost admission issued %d fence appends, want 0", got)
	}
	if n, kind := f03MarkerCount(t, fx); n > 0 && (n != 1 || kind != "recovery") {
		t.Fatalf("marker after pre-append boundary loss=%d kind=%q, want 1 recovery", n, kind)
	}
	if n, _ := f03MarkerCount(t, fx); n < 0 {
		// Protocol absent (pre-fix tree): the intended RED assertions above
		// stand; the closed-tenant tail is protocol coverage.
		return
	}
	// The tenant is closed under the retained marker; the re-drive resolves.
	before := pp10SurfaceAllows(t, fx, surface)
	resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("release after pre-append boundary loss code=%d, want 503", resp.Code)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
		t.Errorf("release after pre-append boundary loss committed %d allow rows", delta)
	}
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	// Latch first so the re-drive's retry passes through (an unlatched
	// transport parks captured appends until failNow).
	p.failNow()
	p.allow()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if id, _, aerr := svc.Admission(ctx, tenant); aerr != nil || id != markerOpID {
		t.Fatalf("re-drive after pre-append boundary loss did not resolve the marker: id=%q err=%v", id, aerr)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("re-drive left %d markers", n)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the re-driven admission", head.ControlSlot)
	}
}

// TestF03ConcurrentAdoptionResolvesUnderBoundary: a second controller
// arriving while the original still holds the tenant boundary is REFUSED
// (the adoption takes a fresh boundary first, so an in-flight original and
// an adopter can never both issue same-identity appends — the adoption
// serializes behind the boundary). After the original fails unresolved and
// releases its boundary, the re-drive lands the exact identity and reports
// the marker's own operation id, never a denial; the retained original,
// delivered late, is terminally nonce-refused.
func TestF03ConcurrentAdoptionResolvesUnderBoundary(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	doneA := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	// A second controller arrives while the original still holds the
	// boundary (its append is parked): the adoption must fail closed
	// WITHOUT issuing any append.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if id, _, aerr := svc.Admission(ctx, tenant); aerr == nil || id != "" {
		t.Fatalf("adoption proceeded while the original held the boundary: id=%q err=%v", id, aerr)
	} else if !f03BoundaryHeld(aerr) {
		t.Errorf("concurrent adoption failure was not a boundary refusal: %v", aerr)
	}
	if got := p.retainedCount(); got != 1 {
		t.Errorf("concurrent adoption issued %d fence appends, want only the original", got)
	}
	// The original fails ambiguously and releases its boundary.
	p.failNow()
	if err := f03WaitErr(t, doneA); err == nil {
		t.Fatal("ambiguous admission returned success")
	} else if !f03Unresolved(err) {
		t.Fatalf("ambiguous admission did not fail unresolved: %v", err)
	}
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "recovery" {
		t.Fatalf("marker=%d kind=%q, want 1 recovery", n, kind)
	}
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	// The re-drive takes the now-free boundary, lands the exact identity
	// (its retry carries the freshest nonce) and reports the marker's own
	// identity as an executed admission.
	p.allow()
	if id, gen, aerr := svc.Admission(ctx, tenant); aerr != nil || id != markerOpID || gen == 0 {
		t.Fatalf("re-drive did not land the exact identity: id=%q gen=%d err=%v", id, gen, aerr)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("executed re-drive left %d markers, want 0", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 0 {
		t.Errorf("executed re-drive recorded %d deny rows, want 0", deny)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the executed recovery admission", head.ControlSlot)
	}
	if got := f03AdmissionID(t, fx); got != markerOpID {
		t.Errorf("chain admission identity=%q, want %q", got, markerOpID)
	}
	// The retained original, delivered late, is terminally refused: the
	// re-drive's requests (and its classify reads) displaced its nonce.
	if code, err := p.deliverOne(); err == nil && code == http.StatusCreated {
		t.Errorf("late original was accepted although the identity already landed: code=%d", code)
	} else {
		t.Logf("observed: late original terminally refused: code=%d err=%v", code, err)
	}
}

// f03AdmissionID reads the landed admission identity from the chain.
func f03AdmissionID(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].Kind == authority.KindRecoveryAdmission {
			var v authority.RecoveryAdmissionPayload
			if json.Unmarshal(chain[i].Payload, &v) == nil {
				return v.RecoveryID
			}
		}
	}
	return ""
}

// TestF03CrashAfterLandedOriginalAdoptsExecuted: the original append lands
// (lost acknowledgment) while the controller cannot read the chain (its
// reads are withheld), so it dies unresolved with the marker retained —
// the crash shape. The re-drive reads the marker back from PostgreSQL and
// must recognize the landed record by exact identity (the marker's request
// bytes round-trip byte-preservingly) and report the executed admission.
func TestF03CrashAfterLandedOriginalAdoptsExecuted(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	p.loseAck = true
	p.failReads = true
	done := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("crash-shaped admission returned success")
	} else if !f03Unresolved(err) {
		t.Fatalf("crash-shaped admission did not fail unresolved: %v", err)
	}
	// The original landed durably, but the controller could not verify it.
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "recovery" {
		t.Fatalf("crash-shaped marker=%d kind=%q, want 1 recovery", n, kind)
	}
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	// PROOF that the original actually landed BEFORE any re-drive: with
	// reads restored, the chain already carries the exact identity, so the
	// adoption below can only recognize it — a fresh landing would have
	// nothing to find.
	p.allow()
	if got := f03AdmissionID(t, fx); got != markerOpID {
		t.Fatalf("original did not land before the re-drive: chain admission identity=%q, want %q", got, markerOpID)
	}
	// Restart with reads restored: the adoption must find the landed record.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, aerr := svc.Admission(ctx, tenant)
	if aerr != nil {
		t.Fatalf("re-drive did not recognize the landed original by exact identity: %v", aerr)
	}
	if id != markerOpID {
		t.Fatalf("re-drive identity=%q, want the marker's exact identity %q", id, markerOpID)
	}
	if gen == 0 {
		t.Fatal("adopted generation missing")
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("adopted marker not cleared: %d remain", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 0 {
		t.Errorf("landed original produced %d deny rows, want 0", deny)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the crash-recovered admission", head.ControlSlot)
	}
}

// TestF03PoolSaturationFailsClosed: with a single-connection guarded pool,
// the boundary transaction holds the only connection, so the marker insert
// cannot acquire a second one. The bounded insert must time out fail-closed
// (no marker, no append, the tenant stays open) instead of deadlocking.
func TestF03PoolSaturationFailsClosed(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	f03ProtocolPresent(t, fx)
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	login := "charter_syn_sat_" + hex.EncodeToString(b[:])
	password := "sat-" + hex.EncodeToString(b[:])
	fx.http.exec(t, "CREATE ROLE "+pgx.Identifier{login}.Sanitize()+" LOGIN PASSWORD '"+password+"'")
	fx.http.exec(t, "GRANT charter_synthetic_recovery TO "+pgx.Identifier{login}.Sanitize())
	fx.http.exec(t, "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+pgx.Identifier{login}.Sanitize())
	u, err := url.Parse(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(login, password)
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_guarded"
	cfg.MaxConns = 1
	tiny, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tiny.Close)
	svc, err := recovery.NewService(fx.operator, tiny)
	if err != nil {
		t.Fatal(err)
	}
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	launched, finished := f02TrackWorker(t, "saturated admission", p.failNow)
	done := make(chan error, 1)
	go func() {
		close(launched)
		defer close(finished)
		_, _, e := svc.Admission(ctx, fx.http.e.tenant)
		done <- e
	}()
	// The bounded marker insert times out against the caller-held only
	// connection, so the admission fails closed WITHOUT ever issuing the
	// fence append: nothing may arrive at the transport.
	if err := f03WaitErr(t, done); err == nil {
		t.Fatal("saturated-pool admission returned success")
	}
	if got := p.retainedCount(); got != 0 {
		t.Errorf("saturated-pool admission captured %d appends, want 0", got)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("saturated-pool admission left %d markers, want 0", n)
	}
	// The tenant never closed: ordinary work proceeds.
	before := pp10SurfaceAllows(t, fx, surface)
	resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	if resp.Code != http.StatusOK {
		t.Errorf("release after saturated-pool refusal code=%d, want 200", resp.Code)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 1 {
		t.Errorf("release after saturated-pool refusal allow delta=%d, want 1", delta)
	}
}

// TestF03TypedRefusalWithoutConflictRetainsMarker: the original's append is
// refused with a TYPED error while the tenant's chain shows neither the
// exact record nor an irrevocable conflict (its nonce was displaced by an
// unrelated refused request). A refusal of one ATTEMPT is not proof of
// nonexecution of the OPERATION — the marker must be retained (never
// cleared, never a denial audit) while a same-identity re-drive can still
// land it.
func TestF03TypedRefusalWithoutConflictRetainsMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	doneA := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	// Bump the operator's nonce high-water with an unrelated REFUSED
	// append (a CAS view far above the head), issued directly on the base
	// transport so the capture does not hold it: the operator proof is
	// verified — the nonce is counted — but the CAS refuses it, so no
	// record lands and this tenant's chain does not move. The captured
	// original (an older nonce) will then be nonce-refused with neither
	// execution nor conflict.
	h, herr := fx.operator.Head(ctx, tenant)
	if herr != nil {
		t.Fatal(herr)
	}
	base := authority.UnixTransport(fx.listener.Addr().String())
	fx.operatorTransport.Use(base)
	_, _, bumpErr := fx.operator.Append(ctx, &authority.AppendRequest{
		Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: json.RawMessage(`{}`),
		ExpectedSlot: h.SlotHead + 5, ExpectedAuthorityHead: h.AuthorityHead,
	})
	fx.operatorTransport.Use(p.base)
	if bumpErr == nil {
		t.Fatal("the nonce-bumping probe unexpectedly landed")
	}
	// Release the original: the server refuses it synchronously (401, a
	// typed refusal) with no record on the chain.
	p.allow()
	p.failNow()
	errA := f03WaitErr(t, doneA)
	if errA == nil {
		t.Fatal("nonce-refused admission returned success")
	}
	if !f03Unresolved(errA) {
		t.Errorf("nonce-refused original misclassified as a definitive refusal: %v", errA)
	}
	if n, _ := f03MarkerCount(t, fx); n != 1 {
		t.Errorf("marker after the typed refusal without conflict=%d, want 1 (retained)", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 0 {
		t.Errorf("refused-without-conflict admission recorded %d deny rows, want 0", deny)
	}
	// The same-identity re-drive lands the operation afterwards.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	if id, _, aerr := svc.Admission(ctx, tenant); aerr != nil || id != markerOpID {
		t.Fatalf("re-drive did not land the refused operation by exact identity: id=%q err=%v", id, aerr)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("landed re-drive left %d markers, want 0", n)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the landed recovery admission", head.ControlSlot)
	}
}

// TestF03AdoptionBlockedByOrdinaryWindow: the original's boundary session
// dies before its marker commits; an ordinary release window acquires the
// freed locks, passes its marker-free recheck and parks mid-window; the
// marker then commits and the ORIGINAL aborts (no append). The ADOPTER
// must not land the fence inside that window: it takes a fresh tenant
// boundary first, and the parked ordinary window HOLDS that boundary, so
// the adoption's append linearizes only after the window's commit — the
// ordinary-wins order, with the window's allow row committed BEFORE the
// fence lands and no allow row afterwards.
func TestF03AdoptionBlockedByOrdinaryWindow(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	p.holdHeads = true
	// Park the release's allow-audit INSERT: an ordinary window that
	// reaches its commit row blocks on this advisory inside its
	// transaction, holding the tenant row lock.
	fx.http.exec(t, `CREATE FUNCTION f03_park_allow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(743403,918276); RETURN NEW; END $$`)
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(context.Background(), `DROP FUNCTION IF EXISTS f03_park_allow()`)
	})
	fx.http.exec(t, "CREATE TRIGGER f03_park_allow BEFORE INSERT ON "+surface.AuditTable+" FOR EACH ROW EXECUTE FUNCTION f03_park_allow()")
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(context.Background(), "DROP TRIGGER IF EXISTS f03_park_allow ON "+surface.AuditTable)
	})
	blockAllow, e := fx.http.records.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var allowOnce sync.Once
	unparkAllow := func() {
		allowOnce.Do(func() { _, _ = blockAllow.Exec(context.Background(), "COMMIT"); blockAllow.Release() })
	}
	t.Cleanup(unparkAllow)
	if _, e = blockAllow.Exec(ctx, "BEGIN"); e != nil {
		t.Fatal(e)
	}
	if _, e = blockAllow.Exec(ctx, "SELECT pg_advisory_xact_lock(743403,918276)"); e != nil {
		t.Fatal(e)
	}
	// The admission parks at its head read while holding the boundary.
	doneA := f03Admission(ctx, t, fx, p)
	select {
	case <-p.headArrived:
	case <-time.After(20 * time.Second):
		t.Fatal("admission head read never reached the transport")
	}
	// Destroy the boundary session: the row lock is released.
	boundaryPID := 0
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && boundaryPID == 0 {
		_ = fx.http.e.st.DB.QueryRow(ctx, `SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
			WHERE l.relation='tenants'::regclass AND l.granted AND a.state='idle in transaction'
			AND a.application_name='charter_test_guarded' LIMIT 1`).Scan(&boundaryPID)
		if boundaryPID == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if boundaryPID == 0 {
		f02DumpActive(t, fx)
		t.Fatal("boundary session not found")
	}
	if _, err := fx.http.e.st.DB.Exec(ctx, `SELECT pg_terminate_backend($1)`, boundaryPID); err != nil {
		t.Fatal(err)
	}
	// Release the parked head on every path (including failure) BEFORE
	// the bounded worker joins in cleanup run.
	var headOnce sync.Once
	releaseHead := func() { headOnce.Do(func() { close(p.releaseHeads) }) }
	defer releaseHead()
	// The ordinary window: it acquires the freed row, passes its
	// marker-free recheck, and parks at its allow-audit INSERT (blocked on
	// the trigger's advisory lock).
	before := pp10SurfaceAllows(t, fx, surface)
	releaseDone := make(chan int, 1)
	go func() {
		resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
		releaseDone <- resp.Code
	}()
	deadline = time.Now().Add(10 * time.Second)
	parkedWindow := false
	for time.Now().Before(deadline) && !parkedWindow {
		var waiting int
		_ = fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted=false AND pid IS NOT NULL`).Scan(&waiting)
		if waiting > 0 {
			parkedWindow = true
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !parkedWindow {
		releaseHead()
		t.Fatal("ordinary window never parked at its allow-audit commit")
	}
	// Release the head: the original commits the marker, its boundary probe
	// fails, and it aborts WITHOUT issuing the append.
	releaseHead()
	if err := f03WaitErr(t, doneA); err == nil {
		t.Fatal("boundary-lost admission returned success")
	} else if !f03Unresolved(err) {
		t.Fatalf("boundary-lost admission did not fail unresolved: %v", err)
	}
	if got := p.retainedCount(); got != 0 {
		t.Fatalf("boundary-lost admission issued %d fence appends, want 0", got)
	}
	if n, kind := f03MarkerCount(t, fx); n > 0 && (n != 1 || kind != "recovery") {
		t.Fatalf("marker after pre-append boundary loss=%d kind=%q, want 1 recovery", n, kind)
	}
	// The adoption starts while the ordinary window still holds the row:
	// its fresh boundary must BLOCK on the window, not resolve past it.
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	f03WaiterCensus(t, fx, "adoption start")
	adoptDone := make(chan error, 1)
	adoptID := make(chan string, 1)
	go func() {
		id, _, aerr := svc.Admission(ctx, tenant)
		adoptID <- id
		adoptDone <- aerr
	}()
	// Wait until the adoption's boundary is genuinely queued behind the
	// ordinary window's row lock: the adoption's boundary runs on the
	// guarded pool (its own application name), and the ordinary window is
	// the only live holder of the tenants row, so an ungranted lock held
	// by a guarded session IS the queued boundary (identity-bound by
	// role, not sleep-based).
	deadline = time.Now().Add(10 * time.Second)
	blocked := false
	for time.Now().Before(deadline) && !blocked {
		var waiters int
		_ = fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
			WHERE l.granted=false AND l.pid IS NOT NULL AND a.application_name='charter_test_guarded'`).Scan(&waiters)
		if waiters > 0 {
			blocked = true
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !blocked {
		f03WaiterCensus(t, fx, "poll failed")
		unparkAllow()
		t.Fatal("adoption boundary never queued behind the ordinary window's row lock")
	}
	select {
	case errAdopt := <-adoptDone:
		t.Fatalf("adoption resolved while the ordinary window held the boundary: %v", errAdopt)
	default:
	}
	// Let the ordinary window commit: the adoption's append can only land
	// AFTER this commit (its boundary is queued behind the window's row).
	unparkAllow()
	select {
	case code := <-releaseDone:
		if code != http.StatusOK {
			t.Errorf("ordinary window code=%d, want 200 (no fence had landed)", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("ordinary window never committed")
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 1 {
		t.Errorf("ordinary window allow delta=%d, want 1", delta)
	}
	// Now the adoption acquires the free boundary, lands the fence AFTER
	// the ordinary window's commit, and resolves the marker by exact
	// identity. Latch the transport open first so the adoption's retry
	// passes through (an unlatched capture would park it).
	p.failNow()
	p.allow()
	if err := f03WaitErr(t, adoptDone); err != nil {
		t.Fatalf("adoption did not resolve the marker after the window committed: %v", err)
	}
	if id := <-adoptID; id != markerOpID {
		t.Fatalf("adoption identity=%q, want the marker's exact identity %q", id, markerOpID)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("adoption left %d markers, want 0", n)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the re-driven admission", head.ControlSlot)
	}
	// No ordinary window may commit an allow row after the fence landed.
	post := pp10SurfaceAllows(t, fx, surface)
	resp := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
	if resp.Code != http.StatusServiceUnavailable {
		t.Errorf("post-fence release code=%d, want 503", resp.Code)
	}
	if got := pp10SurfaceAllows(t, fx, surface); got != post {
		t.Errorf("post-fence release committed %d allow rows, want 0", got-post)
	}
}

// f03BoundaryHeld reports whether an adoption failure is the boundary
// refusal (a live ordinary window or fence holds the tenant).
func f03BoundaryHeld(err error) bool {
	return err != nil && strings.Contains(err.Error(), "boundary")
}

// f03WaiterCensus prints the lock waiters of the guarded pool sessions.
func f03WaiterCensus(t *testing.T, fx *pp10ContinuityFixture, where string) {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT l.pid, l.locktype, coalesce(l.transactionid::text,''),
		coalesce(a.state,''), coalesce(a.wait_event_type,''), coalesce(a.wait_event,'')
		FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid
		WHERE l.granted=false AND l.pid IS NOT NULL AND a.application_name='charter_test_guarded'
		AND l.pid<>pg_backend_pid() ORDER BY l.pid LIMIT 20`)
	if err != nil {
		t.Logf("%s: census failed: %v", where, err)
		return
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var pid int
		var lt, tid, state, wet, we string
		if err := rows.Scan(&pid, &lt, &tid, &state, &wet, &we); err == nil {
			lines = append(lines, fmt.Sprintf("pid=%d %s tx=%s state=%s wait=%s/%s", pid, lt, tid, state, wet, we))
		}
	}
	t.Logf("%s (%d rows): %s", where, len(lines), strings.Join(lines, " || "))
}

// TestF03LateOriginalLandsAfterUnresolvedReturn: the original controller
// fails unresolved with its append's fate unknown, and the retained
// original is then delivered BEFORE any re-drive. The controller's own
// resolution reads advanced the operator's monotonic nonce high-water, so
// the delivery MUST be terminally refused (a late original can never land
// after the controller has read the chain once); the re-drive then lands
// the exact identity itself. The marker is resolved by exact identity with
// zero denial audits. The complementary branch — an original that lands
// BEFORE any resolution read — is covered by
// TestF03CrashAfterLandedOriginalAdoptsExecuted.
func TestF03LateOriginalLandsAfterUnresolvedReturn(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	f03ProtocolPresent(t, fx)
	p := f03Install(t, fx, authority.KindRecoveryAdmission)
	doneA := f03Admission(ctx, t, fx, p)
	f03Arrived(t, p)
	p.failNow()
	if err := f03WaitErr(t, doneA); err == nil {
		t.Fatal("ambiguous admission returned success")
	} else if !f03Unresolved(err) {
		t.Fatalf("ambiguous admission did not fail unresolved: %v", err)
	}
	if n, kind := f03MarkerCount(t, fx); n != 1 || kind != "recovery" {
		t.Fatalf("marker=%d kind=%q, want 1 recovery", n, kind)
	}
	var markerOpID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT op_id FROM synthetic_fence_pending WHERE tenant_id=$1`, tenant).Scan(&markerOpID); err != nil {
		t.Fatal(err)
	}
	// Deliver the retained original now, after the unresolved return and
	// before any re-drive request exists. The controller's resolution
	// reads (chain and head) advanced the operator identity's monotonic
	// nonce high-water past the retained request's own nonce, so the
	// delivery MUST be refused with the nonce-specific 401 (a 409 would
	// require authentication to have succeeded, and an invalid-proof
	// refusal would not be displacement): a late original can never LAND
	// after the controller has read the chain once. Together with
	// TestF03CrashAfterLandedOriginalAdoptsExecuted (an original that
	// lands BEFORE any resolution read is adopted by exact identity) this
	// closes the space: pre-resolution landings are adopted;
	// post-resolution deliveries are terminally refused and re-driven.
	code, derr := p.deliverOne()
	if code != http.StatusUnauthorized {
		t.Fatalf("late original delivery was not refused by the nonce law: code=%d err=%v (a 409 would require authentication to have SUCCEEDED, contradicting the displacement)", code, derr)
	}
	if derr == nil || !strings.Contains(derr.Error(), "nonce") {
		t.Fatalf("late original refusal did not identify the nonce law (an invalid proof is not displacement): code=%d err=%v", code, derr)
	}
	// The re-drive resolves the marker by exact identity either way: by
	// adopting the landed original, or by landing the identity itself.
	p.allow()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if id, gen, aerr := svc.Admission(ctx, tenant); aerr != nil || id != markerOpID || gen == 0 {
		t.Fatalf("re-drive did not resolve the marker by exact identity: id=%q gen=%d err=%v", id, gen, aerr)
	}
	if n, _ := f03MarkerCount(t, fx); n != 0 {
		t.Errorf("resolved marker left %d rows, want 0", n)
	}
	deny, _ := f03DenyAuditCount(t, fx)
	if deny != 0 {
		t.Errorf("late-original resolution recorded %d deny rows, want 0", deny)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != markerOpID {
		t.Fatalf("control slot=%+v, want the marker's exact admission", head.ControlSlot)
	}
	if got := f03AdmissionID(t, fx); got != markerOpID {
		t.Errorf("chain admission identity=%q, want %q", got, markerOpID)
	}
}
