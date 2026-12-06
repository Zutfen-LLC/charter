//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

// F02 regressions: the prepared-holder fence path. When an in-doubt PREPARED
// transaction holds the tenants row, a control-owner fence (recovery
// admission or handoff lineage fence) proceeds without the row lock, holding
// only the per-tenant recheck advisory lock across its authority append.
// These tests prove, deterministically (no sleeps, no latency reliance), that
// an ordinary protected release and an ordinary fresh transition cannot
// commit under a fence that landed through that path: the ordinary window
// must serialize with the fence by construction.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// f02AppendPause holds append requests of one kind at the transport so the
// fence's authority append stays in flight (not yet at the AC) while the
// test controls the schedule. All AC semantics remain real.
type f02AppendPause struct {
	base    http.RoundTripper
	kind    authority.Kind
	arrived chan struct{}
	release chan struct{}
}

func (p *f02AppendPause) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path == "/append" {
		body, err := io.ReadAll(request.Body)
		if err == nil {
			request.Body = io.NopCloser(bytes.NewReader(body))
			var probe struct {
				Kind authority.Kind `json:"kind"`
			}
			if json.Unmarshal(body, &probe) == nil && probe.Kind == p.kind {
				select {
				case p.arrived <- struct{}{}:
				default:
				}
				select {
				case <-p.release:
				case <-request.Context().Done():
					return nil, request.Context().Err()
				}
			}
		}
	}
	return p.base.RoundTrip(request)
}

// f02ParkKey is a two-key advisory lock (distinct from every production
// advisory key) used to park an ordinary transaction deterministically at
// its allow-audit INSERT.
const f02ParkKey1, f02ParkKey2 = 743402, 918273

// f02PreparedHolder opens a dedicated connection, takes the tenants row
// lock and PREPAREs the transaction, leaving in-doubt state that owns the
// row until the test resolves it.
func f02PreparedHolder(t *testing.T, fx *pp10ContinuityFixture) (resolve func()) {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	cfg.RuntimeParams["application_name"] = "f02_prepared_holder"
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Register the connection close immediately so any later setup or
	// test failure cannot leak it; the resolve path reuses the same
	// idempotent close.
	var connClosed bool
	closeConn := func() {
		if connClosed {
			return
		}
		connClosed = true
		_ = conn.Close(context.Background())
	}
	t.Cleanup(closeConn)
	ctx := context.Background()
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	gid := "f02_prepared_" + hex.EncodeToString(rnd[:])
	if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE", fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, "PREPARE TRANSACTION '"+gid+"'"); err != nil {
		t.Fatal(err)
	}
	cleanup := func() error {
		_, err := fx.http.e.st.DB.Exec(ctx, "ROLLBACK PREPARED '"+gid+"'")
		return err
	}
	t.Cleanup(func() { _ = cleanup() })
	var resolved bool
	return func() {
		if resolved {
			return
		}
		resolved = true
		if err := cleanup(); err != nil {
			t.Logf("ROLLBACK PREPARED %s failed: %v", gid, err)
		}
		closeConn()
	}
}

// fenceKindOf maps a fence controller name to the authority kind its
// append carries.
func fenceKindOf(name string) authority.Kind {
	if name == "handoff" {
		return authority.KindLineageFence
	}
	return authority.KindRecoveryAdmission
}

// f02ParkAllowInserts installs a BEFORE INSERT trigger on the three
// per-release audit tables that takes the test-held park advisory lock
// before an allow row lands, so an ordinary release transaction parks
// deterministically between its gate evaluation and its committed allow
// audit.
func f02ParkAllowInserts(t *testing.T, fx *pp10ContinuityFixture) (unblock func()) {
	t.Helper()
	fx.http.exec(t, `CREATE OR REPLACE FUNCTION f02_park_allow() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.outcome = 'allow' THEN
    PERFORM pg_advisory_xact_lock(`+fmt.Sprint(f02ParkKey1)+`, `+fmt.Sprint(f02ParkKey2)+`);
  END IF;
  RETURN NEW;
END $$`)
	for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
		fx.http.exec(t, `CREATE TRIGGER f02_park_allow BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION f02_park_allow()`)
		// Register each trigger's removal immediately after its creation
		// so a failure during setup cannot leave earlier triggers behind.
		tbl := table
		t.Cleanup(func() {
			_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP TRIGGER IF EXISTS f02_park_allow ON "+tbl)
		})
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP FUNCTION IF EXISTS f02_park_allow()")
	})
	blocker, err := fx.http.records.Acquire(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Register the blocker release immediately after acquiring the
	// connection, so a failure between BEGIN and the advisory
	// acquisition cannot leak it. The release is idempotent.
	var releasedOnce bool
	release := func() {
		if releasedOnce {
			return
		}
		releasedOnce = true
		_, _ = blocker.Exec(context.Background(), "COMMIT")
		blocker.Release()
	}
	t.Cleanup(release)
	ctx := context.Background()
	if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(ctx, fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
		t.Fatal(err)
	}
	return release
}

// f02WaitParkedRelease blocks until the ordinary release transaction is
// deterministically parked: either at its allow-audit INSERT inside the
// trigger (pre-fix) or on the tenant's recheck advisory lock before its
// gate evaluation (post-fix). Both shapes are observable as an advisory
// wait in pg_stat_activity through the unmasked superuser fixture pool.
func f02WaitParkedRelease(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder) {
	t.Helper()
	seen := map[string]bool{}
	trace := func() {
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT pid, state, coalesce(wait_event_type,'-'), coalesce(wait_event,'-'), left(query,90) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND state<>'idle' ORDER BY pid`)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var pid int
			var state, wet, we, query string
			if err := rows.Scan(&pid, &state, &wet, &we, &query); err != nil {
				return
			}
			key := fmt.Sprintf("%d|%s|%s|%s", pid, state, wet, query)
			if !seen[key] {
				seen[key] = true
				t.Logf("TRACE pid=%d state=%s wait=%s/%s query=%q", pid, state, wet, we, query)
			}
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		trace()
		select {
		case resp := <-done:
			f02DumpActive(t, fx)
			t.Fatalf("release completed before parking (code=%d body=%s)", resp.Code, resp.Body.String())
		default:
		}
		// The parked observation is bound to this test's own parties: the
		// pre-fix park is the allow-audit INSERT blocked by THIS test's
		// blocker connection (its advisory-acquisition query is the
		// blocker); the post-fix park is the recheck advisory wait
		// blocked by the fence's advisory-holding transaction. An
		// unrelated concurrent session cannot satisfy the poll.
		var parked, rowWait int
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT
			(SELECT count(*) FROM pg_stat_activity a WHERE a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='advisory' AND a.pid<>pg_backend_pid()
				AND ((a.query LIKE 'INSERT INTO synthetic_%'
					AND EXISTS (SELECT 1 FROM pg_stat_activity b WHERE b.pid = ANY(pg_blocking_pids(a.pid))
						AND b.query LIKE '%pg_advisory_xact_lock(743402, 918273)%'))
				OR (a.query LIKE '%pg_advisory_xact_lock(hashtextextended%'
					AND EXISTS (SELECT 1 FROM pg_stat_activity b WHERE b.pid = ANY(pg_blocking_pids(a.pid))
						AND b.query LIKE '%pg_advisory_xact_lock(hashtextextended%')))),
			(SELECT count(*) FROM pg_stat_activity WHERE state='active' AND wait_event_type='Lock' AND wait_event<>'advisory' AND pid<>pg_backend_pid()
				AND query LIKE 'SELECT true FROM tenants%')`).Scan(&parked, &rowWait)
		if err == nil && parked > 0 {
			return
		}
		if err == nil && rowWait > 0 {
			f02DumpActive(t, fx)
			t.Fatal("ordinary release blocked on the tenants row: the prepared holder was not resolved")
		}
		time.Sleep(20 * time.Millisecond)
	}
	f02DumpActive(t, fx)
	t.Fatal("ordinary release transaction never reached its deterministic park point")
}

// f02JoinWorker boundedly joins a test worker goroutine during cleanup:
// the parks and held appends are released first (their own cleanups run
// before this one), so a worker that has not terminated within the
// bounded wait is reported rather than silently leaked.
func f02JoinWorker(t *testing.T, name string, finished <-chan struct{}) {
	t.Helper()
	select {
	case <-finished:
	case <-time.After(15 * time.Second):
		t.Errorf("%s worker did not terminate during cleanup", name)
	}
}

// f02DumpActive prints the observable activity and lock state of the
// fixture database so a missed park point is diagnosable from the log.
func f02DumpActive(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	rows, err := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT pid, state, coalesce(wait_event_type,'-'), coalesce(wait_event,'-'), left(query,120) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND state<>'idle' ORDER BY pid`)
	if err == nil {
		for rows.Next() {
			var pid int
			var state, wet, we, query string
			if err := rows.Scan(&pid, &state, &wet, &we, &query); err == nil {
				t.Logf("activity pid=%d state=%s wait=%s/%s query=%q", pid, state, wet, we, query)
			}
		}
		rows.Close()
	}
	lrows, lerr := fx.http.e.st.DB.Query(fx.http.ctx, `SELECT locktype, coalesce(classid::text,'-'), coalesce(objid::text,'-'), granted, coalesce(pid::text,'NULL') FROM pg_locks WHERE granted=false OR (locktype='advisory' AND classid<>0)`)
	if lerr == nil {
		for lrows.Next() {
			var lt, classid, objid, granted, pid string
			if err := lrows.Scan(&lt, &classid, &objid, &granted, &pid); err == nil {
				t.Logf("lock type=%s classid=%s objid=%s granted=%s pid=%s", lt, classid, objid, granted, pid)
			}
		}
		lrows.Close()
	}
}

// f02FenceController describes the two control-owner fences exercised by
// the regressions.
type f02FenceController struct {
	name  string
	start func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool, finished <-chan struct{})
}

var f02Controllers = []f02FenceController{
	{
		name: "admission",
		start: func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool, finished <-chan struct{}) {
			svc, err := recovery.NewService(fx.operator, fx.guarded)
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				id  string
				gen uint64
				err error
			}
			done := make(chan result, 1)
			fin := make(chan struct{})
			go func() {
				defer close(fin)
				id, gen, aerr := svc.Admission(ctx, fx.http.e.tenant)
				done <- result{id, gen, aerr}
			}()
			return func() bool {
				select {
				case r := <-done:
					if r.err != nil {
						t.Logf("admission failed: %v", r.err)
						return false
					}
					head, herr := fx.operator.Head(ctx, fx.http.e.tenant)
					if herr != nil {
						t.Logf("head after admission: %v", herr)
						return false
					}
					return head.ControlSlot.Kind == "recovery" && head.ControlSlot.ID == r.id
				case <-time.After(15 * time.Second):
					t.Fatal("admission never terminated")
					return false
				}
			}, fin
		},
	},
	{
		name: "handoff",
		start: func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool, finished <-chan struct{}) {
			next, err := authority.GenerateLineageKey()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			fin := make(chan struct{})
			go func() {
				defer close(fin)
				done <- fx.handoff.Handoff(ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
			}()
			return func() bool {
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("handoff completed without positive drain evidence")
					}
					if !strings.Contains(err.Error(), "positive drain evidence") {
						t.Logf("unexpected handoff failure: %v", err)
					}
					head, herr := fx.operator.Head(ctx, fx.http.e.tenant)
					if herr != nil {
						t.Logf("head after handoff: %v", herr)
						return false
					}
					return head.ControlSlot.Kind == "handoff"
				case <-time.After(15 * time.Second):
					t.Fatal("handoff never terminated")
					return false
				}
			}, fin
		},
	},
}

// TestF02PreparedPathReleaseRefusesUnderLandedFence stages the required
// interleaving: a PREPARED in-doubt transaction holds the tenants row; the
// control-owner fence classifies prepared state and its authority append
// is held at the transport; the prepared holder resolves; a late ordinary
// protected release then runs. On the uncorrected path the release
// acquires the row, passes its gate evaluation while the fence append is
// still held, and parks at its allow-audit insert; the fence append then
// LANDS inside that window — the defect. On the corrected path the
// release parks earlier, on the tenant recheck advisory lock BEFORE its
// gate evaluation; the fence append lands while the release is held
// there, and the release must then refuse (no allow row, sanitized
// body): a release whose window began before the fence may never commit
// its allow audit after the fence landed (the Q-24 ordering invariant,
// "zero tenant allow commits after the ownership point").
func TestF02PreparedPathReleaseRefusesUnderLandedFence(t *testing.T) {
	syntheticErrorDetail = func(err error) { t.Logf("SANITIZED-503 underlying: %v", err) }
	t.Cleanup(func() { syntheticErrorDetail = nil })
	records.SetGateStateDebug(func(state records.GateState, tenant, detail string) {
		t.Logf("GATE-CLOSED state=%s tenant=%s detail=%s", state, tenant, detail)
	})
	t.Cleanup(func() { records.SetGateStateDebug(func(records.GateState, string, string) {}) })
	for _, controller := range f02Controllers {
		t.Run(controller.name, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			surfaces := pp10AllSurfaces(t, fx)
			surface := surfaces[0]
			before := pp10SurfaceAllows(t, fx, surface)
			// The release worker's finish signal and its bounded join are
			// registered before any park helper so the join runs LAST:
			// the parks' own cleanups release the worker's blockers first.
			readFinished := make(chan struct{})
			t.Cleanup(func() { f02JoinWorker(t, "release worker", readFinished) })
			releasePark := f02ParkAllowInserts(t, fx)

			resolveHolder := f02PreparedHolder(t, fx)
			base := authority.UnixTransport(fx.listener.Addr().String())
			pause := &f02AppendPause{
				base:    base,
				kind:    fenceKindOf(controller.name),
				arrived: make(chan struct{}, 1),
				release: make(chan struct{}),
			}
			fx.operatorTransport.Use(pause)
			t.Cleanup(func() { fx.operatorTransport.Use(base) })

			ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
			defer cancel()
			fenceApplied, controllerFinished := controller.start(ctx, t, fx)
			t.Cleanup(func() { f02JoinWorker(t, controller.name+" controller", controllerFinished) })
			pauseReleased := false
			defer func() {
				if !pauseReleased {
					close(pause.release)
				}
			}()
			select {
			case <-pause.arrived:
			case <-time.After(20 * time.Second):
				t.Fatal("fence authority append never reached the transport")
			}
			// The prepared holder resolves; the late release acquires the row.
			resolveHolder()
			readDone := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				defer close(readFinished)
				readDone <- fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
			}()
			f02WaitParkedRelease(t, fx, readDone)
			// While the fence append is still held, the release must not
			// have completed: no allow commit can land under an in-flight
			// fence append (post-fix it waits on the recheck advisory
			// lock; pre-fix it is parked at its allow-audit insert).
			select {
			case resp := <-readDone:
				t.Fatalf("release completed while the fence append was still held (code=%d)", resp.Code)
			default:
			}
			// The fence append lands while the release is inside its window.
			pauseReleased = true
			close(pause.release)
			if !fenceApplied() {
				t.Fatal("fence did not land through the prepared-holder path")
			}
			// Only now may the parked release proceed to its allow-audit
			// commit — which must be refused under the landed fence.
			releasePark()
			var resp *httptest.ResponseRecorder
			select {
			case resp = <-readDone:
			case <-time.After(15 * time.Second):
				t.Fatal("parked release never terminated")
			}
			if resp.Code != http.StatusServiceUnavailable {
				t.Errorf("release under a landed %s fence returned code=%d, want 503 (sanitized refusal)", controller.name, resp.Code)
			}
			if delta := pp10SurfaceAllows(t, fx, surface) - before; delta != 0 {
				t.Errorf("release committed %d allow rows under the landed fence (gate evaluation was earlier)", delta)
			}
		})
	}
}

// TestF02PreparedPathFreshTransitionRefusesUnderLandedFence stages the
// same interleaving for an ordinary fresh governing transition (a grant
// revocation) under BOTH control owners. A BEFORE UPDATE trigger on
// synthetic_authority_position parks the transition deterministically at
// its Phase 1 boundary, so the pre-fix tree demonstrates the exact
// maintainer-named frontier: the ordinary intent is durable on the chain
// (observed through the operator client) while Phase 1 is uncommitted and
// the fence append is still held; the held append then loses its CAS to
// the durable intent, so no fence lands — the fresh-transition defect
// hypothesis is behaviorally refuted by the append CAS. The post-fix tree
// parks the transition earlier, on the recheck advisory lock before its
// gate evaluation, and the required ordering holds: the transition
// refuses under the landed fence with no mutation, no pending row and no
// new intent.
func TestF02PreparedPathFreshTransitionRefusesUnderLandedFence(t *testing.T) {
	syntheticErrorDetail = func(err error) { t.Logf("SANITIZED-503 underlying: %v", err) }
	t.Cleanup(func() { syntheticErrorDetail = nil })
	for _, controller := range f02Controllers {
		t.Run(controller.name, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			records.SetGateStateDebug(func(state records.GateState, tenant, detail string) {
				t.Logf("GATE-CLOSED state=%s detail=%s", state, detail)
			})
			// Restore the package-global diagnostic callback before the
			// subtest ends: it captures this subtest's *testing.T, and a
			// later gate evaluation in another test must never log into a
			// completed test.
			t.Cleanup(func() { records.SetGateStateDebug(func(records.GateState, string, string) {}) })
			surfaces := pp10AllSurfaces(t, fx)
			member := surfaces[0]
			revokedBefore := f02GrantRevoked(t, fx, member.Grant)
			pendingBefore, positionBefore := f02AuthorityState(t, fx)
			// The transition worker's finish signal and its bounded join
			// are registered before any park helper so the join runs
			// LAST: the parks' own cleanups release the worker's blockers
			// first.
			revokeFinished := make(chan struct{})
			t.Cleanup(func() { f02JoinWorker(t, "transition worker", revokeFinished) })

			// Park the transition at its Phase 1 boundary (the
			// position UPDATE) so the intent-durable-before-Phase-1
			// frontier is observable on the pre-fix tree.
			parkPark := f02ParkPhaseOne(t, fx)

			resolveHolder := f02PreparedHolder(t, fx)
			base := authority.UnixTransport(fx.listener.Addr().String())
			pause := &f02AppendPause{base: base, kind: fenceKindOf(controller.name), arrived: make(chan struct{}, 1), release: make(chan struct{})}
			fx.operatorTransport.Use(pause)
			t.Cleanup(func() { fx.operatorTransport.Use(base) })

			ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
			defer cancel()
			fenceApplied, controllerFinished := controller.start(ctx, t, fx)
			t.Cleanup(func() { f02JoinWorker(t, controller.name+" controller", controllerFinished) })
			pauseReleased := false
			defer func() {
				if !pauseReleased {
					close(pause.release)
				}
			}()
			select {
			case <-pause.arrived:
			case <-time.After(20 * time.Second):
				t.Fatal("fence authority append never reached the transport")
			}
			resolveHolder()
			revokeDone := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				defer close(revokeFinished)
				revokeDone <- fx.http.send(ctx, "erin", http.MethodPost, membershipBase+"grants/"+member.Grant+"/revoke", "")
			}()
			// Post-fix the transition parks on the recheck advisory lock
			// before its gate evaluation; pre-fix it reaches and parks at
			// Phase 1 (intent already durable). Observe the frontier on
			// whichever park point is reached.
			parkKind := f02WaitTransitionParked(t, fx, revokeDone)
			// The frontier observation must succeed and is asserted per
			// park point. It uses the lineage-authenticated serving
			// client: its nonce stream is independent of the operator
			// client whose append is parked mid-flight (the AC enforces
			// one monotonic operator nonce stream — any operator-keyed
			// request during the hold would invalidate the held
			// append's proof).
			head, ferr := fx.serving.Head(ctx, fx.http.e.tenant)
			if ferr != nil {
				t.Fatalf("FRONTIER observation: serving head unavailable: %v", ferr)
			}
			switch parkKind {
			case "phase1":
				// Pre-fix tree: the ordinary intent is durable on the
				// chain while Phase 1 is uncommitted and the fence
				// append is still held — exactly the maintainer-named
				// frontier.
				if len(head.UnresolvedIntents) != 1 {
					t.Fatalf("FRONTIER at the Phase 1 park: unresolved intents=%v, want exactly the durable ordinary intent", head.UnresolvedIntents)
				}
				t.Logf("FRONTIER at the Phase 1 park: durable ordinary intent %v", head.UnresolvedIntents[0])
			case "advisory":
				// Post-fix tree: the transition has not passed the
				// advisory lock, so no intent exists.
				if len(head.UnresolvedIntents) != 0 {
					t.Fatalf("FRONTIER at the advisory park: unresolved intents=%v, want none (the transition has not passed the advisory lock)", head.UnresolvedIntents)
				}
				t.Logf("FRONTIER at the advisory park: no intent (the transition has not passed the advisory lock)")
			}
			pauseReleased = true
			close(pause.release)
			if !fenceApplied() {
				t.Fatal("fence did not land through the prepared-holder path")
			}
			var resp *httptest.ResponseRecorder
			select {
			case resp = <-revokeDone:
			case <-time.After(15 * time.Second):
				t.Fatal("revocation never terminated")
			}
			if resp.Code != http.StatusServiceUnavailable {
				t.Errorf("fresh transition under a landed %s fence returned code=%d, want 503 (sanitized refusal)", controller.name, resp.Code)
			}
			if revoked := f02GrantRevoked(t, fx, member.Grant); revoked != revokedBefore {
				t.Error("fresh transition mutated the grant row under the landed fence")
			}
			pending, position := f02AuthorityState(t, fx)
			if pending != pendingBefore {
				t.Errorf("fresh transition left a pending row under the landed fence: before=%d after=%d", pendingBefore, pending)
			}
			if position != positionBefore {
				t.Errorf("fresh transition advanced the authority position under the landed fence: before=%d after=%d", positionBefore, position)
			}
			// The serving lineage's own Head is refused under the active
			// fence (fenced lineage); the operator client observes the
			// control state.
			head, err := fx.operator.Head(ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if len(head.UnresolvedIntents) != 0 {
				t.Errorf("fresh transition appended an intent under the landed fence: %v", head.UnresolvedIntents)
			}
			parkPark()
		})
	}
}

// f02ParkPhaseOne parks an ordinary transition at its Phase 1 boundary:
// a BEFORE UPDATE trigger on synthetic_authority_position takes a
// test-held advisory lock, so the transition stops deterministically
// after its Phase 0 intent append is durable and before its Phase 1
// commit. The returned release function unparks it (idempotent).
func f02ParkPhaseOne(t *testing.T, fx *pp10ContinuityFixture) (release func()) {
	t.Helper()
	ctx := fx.http.ctx
	exec := func(q string) {
		t.Helper()
		if _, err := fx.http.e.st.DB.Exec(ctx, q); err != nil {
			t.Fatalf("phase-one park fixture (%s): %v", q, err)
		}
	}
	exec(`CREATE OR REPLACE FUNCTION f02_park_phase_one() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(743402, 918274);
  RETURN NEW;
END $$`)
	t.Cleanup(func() { _, _ = fx.http.e.st.DB.Exec(ctx, `DROP FUNCTION IF EXISTS f02_park_phase_one()`) })
	exec(`CREATE TRIGGER f02_park_phase_one BEFORE UPDATE ON synthetic_authority_position FOR EACH ROW EXECUTE FUNCTION f02_park_phase_one()`)
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(ctx, `DROP TRIGGER IF EXISTS f02_park_phase_one ON synthetic_authority_position`)
	})
	blocker, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Register the blocker release immediately after acquiring the
	// connection, so a failure between BEGIN and the advisory
	// acquisition cannot leak it. The release is idempotent.
	var released bool
	release = func() {
		if released {
			return
		}
		released = true
		_, _ = blocker.Exec(ctx, "COMMIT")
		blocker.Release()
	}
	t.Cleanup(release)
	if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(ctx, "SELECT pg_advisory_xact_lock(743402, 918274)"); err != nil {
		t.Fatal(err)
	}
	return release
}

// f02WaitTransitionParked waits until the fresh transition has either
// parked at its recheck advisory lock (the post-fix park point, before
// gate evaluation) or at its Phase 1 position UPDATE (the pre-fix park
// point, after the intent is durable), and reports which park point was
// reached. Completion before any park and a missed deadline are test
// failures.
func f02WaitTransitionParked(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatal("fresh transition completed without parking at either park point")
		default:
		}
		// The parked observation is bound to this test's own parties: the
		// Phase 1 park is the position UPDATE blocked by THIS test's
		// blocker connection (the 743402/918274 advisory); the post-fix
		// park is the recheck advisory wait blocked by the fence's
		// advisory-holding transaction. An unrelated concurrent session
		// cannot satisfy the poll.
		var phaseOne, advisory int
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT
			count(*) FILTER (WHERE a.query LIKE 'UPDATE synthetic_authority_position%'
				AND EXISTS (SELECT 1 FROM pg_stat_activity b WHERE b.pid = ANY(pg_blocking_pids(a.pid))
					AND b.query LIKE '%pg_advisory_xact_lock(743402, 918274)%')),
			count(*) FILTER (WHERE a.query LIKE '%pg_advisory_xact_lock(hashtextextended%'
				AND EXISTS (SELECT 1 FROM pg_stat_activity b WHERE b.pid = ANY(pg_blocking_pids(a.pid))
					AND b.query LIKE '%pg_advisory_xact_lock(hashtextextended%'))
			FROM pg_stat_activity a
			WHERE a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='advisory' AND a.pid<>pg_backend_pid()`).Scan(&phaseOne, &advisory)
		if err == nil {
			if phaseOne > 0 {
				return "phase1"
			}
			if advisory > 0 {
				return "advisory"
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fresh transition neither parked (advisory or Phase 1) nor completed before the deadline")
	return ""
}

func f02GrantRevoked(t *testing.T, fx *pp10ContinuityFixture, grant string) bool {
	t.Helper()
	var revoked *time.Time
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, grant).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked != nil
}

func f02AuthorityState(t *testing.T, fx *pp10ContinuityFixture) (pending, position int) {
	t.Helper()
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT (SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1), (SELECT position FROM synthetic_authority_position WHERE tenant_id=$1)`, fx.http.e.tenant).Scan(&pending, &position); err != nil {
		t.Fatal(err)
	}
	return
}

// TestF02PreparedPathPreFenceCompletionPreserved exercises the ordinary-
// commit-first order: a release that completes its whole window BEFORE the
// control-owner fence starts remains legal — the allow row binds the
// pre-fence governing state, the fence then lands normally, and both
// effects coexist. Legal pre-fence completion is preserved by the
// correction.
func TestF02PreparedPathPreFenceCompletionPreserved(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	surface := surfaces[0]
	pp10SurfaceRead(t, fx, surface, 200)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx := fx.http.ctx
	id, _, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("admission after a completed release: %v", err)
	}
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id {
		t.Fatalf("admission did not take the control slot: %+v", head.ControlSlot)
	}
	if n := pp10SurfaceAllows(t, fx, surface); n != 1 {
		t.Fatalf("pre-fence allow rows=%d want=1 (the ordering release)", n)
	}
}

// TestF02PreparedPathPendingForwardingUnderHeldFence interleaves the
// pending-completion forwarding and acknowledgment entrypoints with a held
// prepared-holder fence append: pending work (a revocation interrupted
// after its Phase 1 commit) is forwarded while the control owner's append
// is held at the transport. The forwarding append lands (its CAS expected
// the pre-fence slot), so the held fence append loses its CAS and the
// admission FAILS without fencing — the Q-28 stale-append refusal — and
// the pending work is resolved and acknowledged normally.
func TestF02PreparedPathPendingForwardingUnderHeldFence(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	member := surfaces[0]
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	// Both workers' finish signals and their bounded joins are registered
	// before any park helper so the joins run LAST.
	admissionFinished := make(chan struct{})
	resolveFinished := make(chan struct{})
	t.Cleanup(func() {
		f02JoinWorker(t, "admission worker", admissionFinished)
		f02JoinWorker(t, "resolver worker", resolveFinished)
	})

	// Interrupt a revocation after its Phase 1 commit: pending row plus
	// unresolved intent, no authority record yet.
	records.TransitionFault = func(afterPhase int) bool { return afterPhase == 1 }
	t.Cleanup(func() { records.TransitionFault = nil })
	fx.http.call(t, "erin", http.MethodPost, membershipBase+"grants/"+member.Grant+"/revoke", "", http.StatusServiceUnavailable)
	pendingCount := func() int {
		t.Helper()
		var n int
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if pendingCount() != 1 {
		t.Fatalf("interrupted revocation left %d pending rows, want 1", pendingCount())
	}

	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatal(err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}

	resolveHolder := f02PreparedHolder(t, fx)
	base := authority.UnixTransport(fx.listener.Addr().String())
	pause := &f02AppendPause{base: base, kind: authority.KindRecoveryAdmission, arrived: make(chan struct{}, 1), release: make(chan struct{})}
	fx.operatorTransport.Use(pause)
	t.Cleanup(func() { fx.operatorTransport.Use(base) })

	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	admissionDone := make(chan error, 1)
	go func() {
		defer close(admissionFinished)
		_, _, aerr := svc.Admission(ctx, tenant)
		admissionDone <- aerr
	}()
	pauseReleased := false
	defer func() {
		if !pauseReleased {
			close(pause.release)
		}
	}()
	select {
	case <-pause.arrived:
	case <-time.After(20 * time.Second):
		t.Fatal("admission authority append never reached the transport")
	}
	resolveHolder()

	// Forward the pending work while the fence append is held.
	resolveDone := make(chan struct{})
	go func() {
		defer close(resolveFinished)
		defer close(resolveDone)
		inspection.ResolveOutstanding(ctx, tenant)
	}()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && pendingCount() != 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if pendingCount() != 0 {
		t.Fatal("pending forwarding never resolved the interrupted revocation")
	}
	select {
	case <-resolveDone:
	case <-time.After(15 * time.Second):
		t.Fatal("resolver never terminated")
	}
	if revoked := f02GrantRevoked(t, fx, member.Grant); !revoked {
		t.Error("forwarded revocation did not apply")
	}

	// The held fence append now loses its CAS to the forwarded record:
	// the admission fails closed without fencing.
	pauseReleased = true
	close(pause.release)
	select {
	case err := <-admissionDone:
		if err == nil {
			t.Fatal("admission fenced over pending work it did not capture")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("admission never terminated")
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "" || head.RecoveryActive {
		t.Fatalf("failed admission left control state behind: %+v", head.ControlSlot)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range chain {
		if r.Kind == authority.KindRecoveryFence {
			t.Error("failed admission appended a recovery fence")
		}
	}
	if len(head.UnresolvedIntents) != 0 {
		t.Errorf("forwarding left unresolved intents: %v", head.UnresolvedIntents)
	}
}

// TestF02PreparedPathOrdinaryWindowWins stages the ordinary-commit-first
// (ordinary-window-wins) serialization order at the shared tenant
// boundary, for BOTH ordinary window kinds (a protected release and a
// fresh governing transition) and BOTH control owners (recovery
// admission and the handoff lineage fence). While the ordinary
// transaction holds its row-plus-advisory window mid-flight, the
// control-owner fence is observed BLOCKED on the tenants row behind the
// ordinary window and has appended nothing (no fence record, no control
// slot). The ordinary window then commits within its bounded budget and
// the fence lands only after it, with the ordinary's committed effects
// surviving (the release's allow row binds its pre-fence governing
// state; the transition's revocation record precedes the fence on the
// chain). Note the prepared-holder bypass cannot co-exist with an open
// ordinary window by construction — an ordinary window holds the
// tenants row, so a fence arriving then queues behind a live holder
// rather than taking the bypass — and the ordinary window itself is
// bounded (5s), so a fence that cannot acquire the boundary within its
// bounded retries fails closed without appending.
func TestF02PreparedPathOrdinaryWindowWins(t *testing.T) {
	for _, controller := range f02Controllers {
		for _, window := range []string{"release", "transition"} {
			t.Run(controller.name+"-"+window, func(t *testing.T) {
				fx := newPP10ContinuityFixture(t)
				surfaces := pp10AllSurfaces(t, fx)
				member := surfaces[0]
				ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
				defer cancel()
				tenant := fx.http.e.tenant
				// Both workers' finish signals and their bounded joins are
				// registered before any park helper so the joins run LAST:
				// the parks' own cleanups release the workers' blockers
				// first.
				ordinaryFinished := make(chan struct{})
				fenceFinished := make(chan struct{})
				t.Cleanup(func() {
					f02JoinWorker(t, "ordinary worker", ordinaryFinished)
					f02JoinWorker(t, "fence worker", fenceFinished)
				})

				// Park the ordinary window mid-flight: the release at its
				// allow-audit insert, the transition at its Phase 1
				// boundary. Either park point is strictly inside the
				// row-plus-advisory recheck-to-commit window.
				var unblock func()
				ordinaryDone := make(chan *httptest.ResponseRecorder, 1)
				if window == "release" {
					unblock = f02ParkAllowInserts(t, fx)
					go func() {
						defer close(ordinaryFinished)
						ordinaryDone <- fx.http.send(ctx, "alice", http.MethodGet, member.Path, "")
					}()
					f02WaitParkedRelease(t, fx, ordinaryDone)
				} else {
					unblock = f02ParkPhaseOne(t, fx)
					go func() {
						defer close(ordinaryFinished)
						ordinaryDone <- fx.http.send(ctx, "erin", http.MethodPost, membershipBase+"grants/"+member.Grant+"/revoke", "")
					}()
					if got := f02WaitTransitionParked(t, fx, ordinaryDone); got != "phase1" {
						t.Fatalf("fresh transition parked at %q, want the Phase 1 park point (no control owner is active yet)", got)
					}
				}

				// fenceAttempt runs one control-owner fence call and
				// reports its error and the control slot kind after it. It
				// never calls t.Fatal: it also runs inside a worker
				// goroutine, where Fatal would terminate the goroutine
				// without delivering its result; setup failures are
				// returned as errors for the caller to report.
				fenceAttempt := func() (error, string) {
					if controller.name == "admission" {
						svc, err := recovery.NewService(fx.operator, fx.guarded)
						if err != nil {
							return fmt.Errorf("admission service construction: %w", err), ""
						}
						_, _, aerr := svc.Admission(ctx, tenant)
						head, herr := fx.operator.Head(ctx, tenant)
						if herr != nil {
							return fmt.Errorf("operator head after admission: %w", herr), ""
						}
						return aerr, head.ControlSlot.Kind
					}
					next, err := authority.GenerateLineageKey()
					if err != nil {
						return fmt.Errorf("lineage key generation: %w", err), ""
					}
					herr := fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
					head, herr2 := fx.operator.Head(ctx, tenant)
					if herr2 != nil {
						return fmt.Errorf("operator head after handoff: %w", herr2), ""
					}
					return herr, head.ControlSlot.Kind
				}

				// Pre-contender fence-record baseline (includes the
				// fixture bootstrap's lineage fence).
				chainBefore, err := fx.operator.Chain(ctx, tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				fenceCountBaseline := 0
				for _, r := range chainBefore {
					if r.Kind == authority.KindRecoveryFence || r.Kind == authority.KindLineageFence || r.Kind == authority.KindRecoveryAdmission {
						fenceCountBaseline++
					}
				}
				t.Logf("pre-contender fence records: %d (baseline incl. the bootstrap fence)", fenceCountBaseline)

				// Start the control-owner fence. It queues behind the
				// ordinary window's tenants row lock.
				type fenceResult struct {
					err  error
					slot string
				}
				fenceDone := make(chan fenceResult, 1)
				go func() {
					defer close(fenceFinished)
					err, slot := fenceAttempt()
					fenceDone <- fenceResult{err, slot}
				}()

				// Observe the fence contender BLOCKED on the tenants row
				// behind the ordinary window. The observation is bound to
				// the tested pair: the waiting session's FOR NO KEY UPDATE
				// query must be blocked BY the parked ordinary session
				// itself (which is parked on the test trigger's advisory
				// lock), so an unrelated waiter cannot satisfy the poll.
				// A contender that terminates before its wait was
				// observed is a test failure.
				blockedDeadline := time.Now().Add(5 * time.Second)
				blockedSeen := false
				for !blockedSeen && time.Now().Before(blockedDeadline) {
					select {
					case res := <-fenceDone:
						t.Fatalf("control-owner fence terminated before its row-lock wait was observed: err=%v slot=%q", res.err, res.slot)
					default:
					}
					var blocked int
					err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity a
						WHERE a.state='active' AND a.wait_event_type='Lock' AND a.wait_event='transactionid' AND a.pid<>pg_backend_pid()
						AND a.query LIKE '%FOR NO KEY UPDATE%'
						AND EXISTS (SELECT 1 FROM pg_stat_activity b
							WHERE b.pid = ANY(pg_blocking_pids(a.pid))
							AND b.wait_event_type='Lock' AND b.wait_event='advisory'
							AND (b.query LIKE 'INSERT INTO synthetic%' OR b.query LIKE 'UPDATE synthetic_authority_position%'))`).Scan(&blocked)
					if err == nil && blocked > 0 {
						blockedSeen = true
						break
					}
					time.Sleep(20 * time.Millisecond)
				}
				if !blockedSeen {
					t.Fatal("control-owner fence never queued behind the ordinary window's tenants row lock")
				}
				head, err := fx.operator.Head(ctx, tenant)
				if err != nil {
					t.Fatal(err)
				}
				if head.ControlSlot.Kind != "" {
					t.Fatalf("fence took the control slot while the ordinary window was in flight: %+v", head.ControlSlot)
				}
				chain, err := fx.operator.Chain(ctx, tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				fenceCountQueued := 0
				for _, r := range chain {
					if r.Kind == authority.KindRecoveryFence || r.Kind == authority.KindLineageFence || r.Kind == authority.KindRecoveryAdmission {
						fenceCountQueued++
					}
				}
				if fenceCountQueued != fenceCountBaseline {
					t.Fatalf("fence records while the contender is queued behind the ordinary window: %d, pre-contender baseline %d (no new fence record may appear)", fenceCountQueued, fenceCountBaseline)
				}
				t.Logf("fence records while the contender is queued: %d (equals the pre-contender baseline)", fenceCountQueued)

				// The ordinary window commits within its bounded budget;
				// only then can the fence land, and the ordinary's effects
				// survive it.
				unblock()
				var revokeIndex int = -1
				var transitionRefused bool
				select {
				case resp := <-ordinaryDone:
					if window == "release" {
						if resp.Code != http.StatusOK {
							t.Fatalf("release returned code=%d, want 200", resp.Code)
						}
						if n := pp10SurfaceAllows(t, fx, member); n != 1 {
							t.Fatalf("release allow rows=%d, want 1", n)
						}
					} else if resp.Code == http.StatusOK || resp.Code == http.StatusNoContent {
						// The whole transition won the race: its Phase 2
						// record precedes the fence on the chain.
						if !f02GrantRevoked(t, fx, member.Grant) {
							t.Fatal("revocation did not apply")
						}
						chain, cerr := fx.operator.Chain(ctx, tenant, 0)
						if cerr != nil {
							t.Fatal(cerr)
						}
						for i, r := range chain {
							if r.Kind == authority.KindRevoke {
								revokeIndex = i
							}
						}
						if revokeIndex < 0 {
							t.Fatal("revocation record not found on the chain")
						}
					} else if resp.Code == http.StatusServiceUnavailable {
						// The fence-wins order: Phase 1 (the governing
						// commit) landed BEFORE the fence — the grant is
						// already revoked — and the Phase 2 publication is
						// refused under the active fence with exactly one
						// pending row for the guarded auto-resolution
						// (Q-02/Q-03). Both orderings are legal; either
						// way the ordinary governing commit precedes the
						// fence.
						transitionRefused = true
					} else {
						t.Fatalf("revocation returned code=%d, want 200/204 (transition won) or 503 (fence won, pending work)", resp.Code)
					}
				case <-time.After(15 * time.Second):
					t.Fatal("ordinary window never completed")
				}
				if window == "transition" && !f02GrantRevoked(t, fx, member.Grant) {
					t.Fatal("the Phase 1 governing commit (grant revocation) did not land before the fence")
				}

				select {
				case res := <-fenceDone:
					// A fence append that loses its CAS to the ordinary
					// window's own record is the exact-retry contract:
					// nothing landed over the ordinary record. Retry with
					// a fresh CAS; the fence must then land.
					ferr, slot := res.err, res.slot
					for attempt := 0; ; attempt++ {
						if ferr != nil && strings.Contains(ferr.Error(), "cas_stale") {
							if slot != "" {
								t.Fatalf("CAS-failed fence left control state behind: %q", slot)
							}
							if attempt >= 2 {
								t.Fatalf("fence append kept losing the CAS after the ordinary commit: %v", ferr)
							}
							t.Logf("fence append lost the CAS to the ordinary record (exact-retry shape); retrying (attempt %d)", attempt+1)
							ferr, slot = fenceAttempt()
							continue
						}
						if controller.name == "admission" {
							if ferr != nil {
								t.Fatalf("admission after the ordinary commit: %v", ferr)
							}
						} else if ferr == nil {
							t.Fatal("handoff completed without positive drain evidence")
						}
						break
					}
				case <-time.After(15 * time.Second):
					t.Fatal("control-owner fence never terminated")
				}
				head, err = fx.operator.Head(ctx, tenant)
				if err != nil {
					t.Fatal(err)
				}
				want := "recovery"
				if controller.name == "handoff" {
					want = "handoff"
				}
				if head.ControlSlot.Kind != want {
					t.Fatalf("fence control slot=%q, want %q", head.ControlSlot.Kind, want)
				}
				chain, err = fx.operator.Chain(ctx, tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				fenceIndex := -1
				fenceCountAfter := 0
				for i, r := range chain {
					if r.Kind == authority.KindRecoveryFence || r.Kind == authority.KindLineageFence || r.Kind == authority.KindRecoveryAdmission {
						fenceIndex = i
						fenceCountAfter++
					}
				}
				if fenceIndex < 0 || fenceCountAfter != fenceCountBaseline+1 {
					t.Fatalf("fence did not land exactly once after the ordinary commit: before=%d after=%d", fenceCountBaseline, fenceCountAfter)
				}
				if window == "release" {
					if n := pp10SurfaceAllows(t, fx, member); n != 1 {
						t.Fatalf("release allow rows after the fence=%d, want 1 (the pre-fence committed allow row survives)", n)
					}
				} else if !transitionRefused {
					if fenceIndex < revokeIndex {
						t.Fatalf("fence record (chain index %d) precedes the committed revocation (index %d)", fenceIndex, revokeIndex)
					}
				}
				pendingAfter, _ := f02AuthorityState(t, fx)
				if window == "transition" && transitionRefused && pendingAfter != 1 {
					t.Errorf("fence-wins refusal left %d pending rows, want exactly 1 (the guarded auto-resolution shape)", pendingAfter)
				}
				if window == "release" && pendingAfter != 0 {
					t.Errorf("pending rows after the sequence=%d, want 0", pendingAfter)
				}
			})
		}
	}
}
