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
	return func() {
		if err := cleanup(); err != nil {
			t.Logf("ROLLBACK PREPARED %s failed: %v", gid, err)
		}
		if err := conn.Close(ctx); err != nil {
			t.Logf("prepared holder close failed: %v", err)
		}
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
	}
	t.Cleanup(func() {
		for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
			_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP TRIGGER IF EXISTS f02_park_allow ON "+table)
		}
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, "DROP FUNCTION IF EXISTS f02_park_allow()")
	})
	blocker, err := fx.http.records.Acquire(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(ctx, fmt.Sprintf("SELECT pg_advisory_xact_lock(%d, %d)", f02ParkKey1, f02ParkKey2)); err != nil {
		t.Fatal(err)
	}
	var releasedOnce bool
	release := func() {
		if releasedOnce {
			return
		}
		releasedOnce = true
		_, _ = blocker.Exec(ctx, "COMMIT")
		blocker.Release()
	}
	t.Cleanup(release)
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
		var parked, rowWait int
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT
			(SELECT count(*) FROM pg_stat_activity WHERE state='active' AND wait_event_type='Lock' AND wait_event='advisory' AND pid<>pg_backend_pid()
				AND (query LIKE 'INSERT INTO synthetic_%' OR query LIKE '%pg_advisory_xact_lock(hashtext%')),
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
	start func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool)
}

var f02Controllers = []f02FenceController{
	{
		name: "admission",
		start: func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool) {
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
			go func() {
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
			}
		},
	},
	{
		name: "handoff",
		start: func(ctx context.Context, t *testing.T, fx *pp10ContinuityFixture) (fenceApplied func() bool) {
			next, err := authority.GenerateLineageKey()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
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
			}
		},
	},
}

// TestF02PreparedPathReleaseRefusesUnderLandedFence stages the required
// interleaving: a PREPARED in-doubt transaction holds the tenants row; the
// control-owner fence classifies prepared state and its authority append
// is held at the transport; the prepared holder resolves; a late ordinary
// protected release acquires the row and runs its authority recheck; the
// fence append then LANDS; only then is the release allowed to proceed to
// its allow-audit commit. The release must refuse (no allow row, sanitized
// body): a release whose gate evaluation preceded the fence may never
// commit its allow audit after the fence landed (the Q-24 ordering
// invariant, "zero tenant allow commits after the ownership point even
// when gate evaluation was earlier").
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
			fenceApplied := controller.start(ctx, t, fx)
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
			surfaces := pp10AllSurfaces(t, fx)
			member := surfaces[0]
			revokedBefore := f02GrantRevoked(t, fx, member.Grant)
			pendingBefore, positionBefore := f02AuthorityState(t, fx)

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
			fenceApplied := controller.start(ctx, t, fx)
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
				revokeDone <- fx.http.send(ctx, "erin", http.MethodPost, membershipBase+"grants/"+member.Grant+"/revoke", "")
			}()
			// Post-fix the transition parks on the recheck advisory lock
			// before its gate evaluation; pre-fix it reaches and parks at
			// Phase 1 (intent already durable). Observe the frontier on
			// whichever park point is reached.
			f02WaitTransitionParked(t, fx, revokeDone)
			// Observe the frontier through the lineage-authenticated
			// serving client: its nonce stream is independent of the
			// operator client whose append is parked mid-flight (the AC
			// enforces one monotonic operator nonce stream — any
			// operator-keyed request during the hold would invalidate the
			// held append's proof).
			if head, err := fx.serving.Head(ctx, fx.http.e.tenant); err == nil {
				t.Logf("FRONTIER observation at the park point: unresolved intents=%v (pre-fix: the durable ordinary intent; post-fix: none — the transition has not passed the advisory lock)", head.UnresolvedIntents)
			} else {
				t.Logf("FRONTIER observation: serving head unavailable (%v)", err)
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
	if _, err := blocker.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.Exec(ctx, "SELECT pg_advisory_xact_lock(743402, 918274)"); err != nil {
		t.Fatal(err)
	}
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
	return release
}

// f02WaitTransitionParked waits until the fresh transition has either
// parked on the tenant recheck advisory lock (post-fix) or completed
// without parking (pre-fix fast path).
func f02WaitTransitionParked(t *testing.T, fx *pp10ContinuityFixture, done <-chan *httptest.ResponseRecorder) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return
		default:
		}
		var parked int
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE state='active' AND wait_event_type='Lock' AND wait_event='advisory' AND pid<>pg_backend_pid()
			AND (query LIKE '%pg_advisory_xact_lock(hashtext%' OR query LIKE 'UPDATE synthetic_authority_position%')`).Scan(&parked)
		if err == nil && parked > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("fresh transition neither parked (advisory or Phase 1) nor completed before the deadline")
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
