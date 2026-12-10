//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-24-W2", pp10Q24W2Row})
}

// Q-24-W2 is the surviving-clause fixture for Q-24.1/.2/.3/.4 and
// Q-24(d).01 (revised-dispositions-r3.tsv lines 140-144; design section 13
// matrix row Q-24). The committed Q-24 row (drillRowQ24O1LineageCommit,
// executed at 834c4989) proves the membership-only shapes; this row adds the
// observations its rationales name as missing, without editing that row:
//
//   - Q-24.1: every surface's release AND revoke leg on a non-granted copy
//     returns the exact sanitized 503 body ({"error":"unavailable"}), with
//     authority heads unchanged — not just status-plus-substring.
//   - Q-24.2: a real release parked after gate evaluation on the old
//     lineage, a fresh O1 attempted on the target for every surface before
//     drain (exact 503 body, control slot and slot head unchanged, tenant
//     release census delta zero), then positive drain terminates the parked
//     release with the exact sanitized body and no allow on any surface.
//   - Q-24.3: the delayed old-lineage intent captured pre-handoff is refused
//     403 after handoff and its IntentID appears in no intent record.
//   - Q-24.4 reverse schedule: a release parked at its allow INSERT holds
//     the tenant fence; a revoke for the same grant blocks behind it (no
//     O1 record yet, census zero). Unparking commits the allow bound to the
//     pre-O1 head first; the revoke then appends O1+revoke, and the revoked
//     grant's next release is the exact 404 body with no new allow.
//   - Q-24.4 O1-first + Q-24(d).01 joined census: the intent append is held
//     after durable store; releases on M/I/L/A queue behind the fence and
//     the tenant-wide release census (all actors/grants, per audit family)
//     is exactly zero while the ACK is held. After resolution the revoked
//     grant refuses with the exact 404 body and zero allow delta, while
//     unrelated I/L/A queued windows either expire exact sanitized 503
//     zero-allow (bounded runner) or commit only after the revoke record
//     (allow rows bind the revoke position/digest) — never inside the
//     O1-to-resolution window; the resolved census must equal exactly the
//     observed committers.
//   - Q-24(d).01 completion join: a guarded recovery is admitted on the
//     granted copy; every surface refuses exact 503 with zero tenant
//     release delta while admitted; drain/capture/attest/complete (S6)
//     clears the owner exactly; after guarded reopen the revoked grant
//     stays denied (exact 404, zero allow) while retained M/I/L/A serve.
//
// Refusal shapes are read from the product validators before pinning:
// syntheticError maps gate/transition refusals to 503 {"error":"unavailable"}
// and live revoked/absent grants to 404 {"error":"not found"} (deny() +
// json.Encoder newline). The O1 ordering is read from the chain records
// themselves (intent slot, revoke position, allow authority binding), not
// from response timing alone.
//
// Omissions (not claimed): the F04 prepared-holder fence schedule (its own
// row), crash boundaries, and gap-replay of the revocation inside recovery
// (this row's recovery gap is empty: the granted image already acked the
// revoke; S6/completion and post-reopen denial are the (d) observations).
const q24w2UnavailableBody = "{\"error\":\"unavailable\"}\n"
const q24w2NotFoundBody = "{\"error\":\"not found\"}\n"

type q24w2Census struct {
	Membership int
	Inspection int
	Read       int
}

func (c q24w2Census) delta(o q24w2Census) q24w2Census {
	return q24w2Census{Membership: o.Membership - c.Membership, Inspection: o.Inspection - c.Inspection, Read: o.Read - c.Read}
}

// q24w2TenantReleaseCensus counts committed RELEASE allows tenant-wide
// (every actor and grant) per audit family: membership use, inspection use,
// protected-read read decisions. Transition audits (approve/revoke actions)
// are not releases and are excluded by the action predicate.
func q24w2TenantReleaseCensus(t *testing.T, fx *pp10ContinuityFixture) q24w2Census {
	t.Helper()
	q := func(table, action string) int {
		var n int
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND action=$2 AND outcome='allow'", fx.http.e.tenant, action).Scan(&n); err != nil {
			t.Fatalf("q24w2 tenant release census %s: %v", table, err)
		}
		return n
	}
	return q24w2Census{
		Membership: q("synthetic_membership_audit", "use"),
		Inspection: q("synthetic_inspection_audit", "use"),
		Read:       q("synthetic_read_decisions", "read"),
	}
}

func q24w2RequireCensusDelta(t *testing.T, label string, before, after, want q24w2Census) {
	t.Helper()
	got := before.delta(after)
	if got != want {
		t.Fatalf("q24w2 %s tenant release census delta=%+v want %+v (before=%+v after=%+v)", label, got, want, before, after)
	}
}

func q24w2RequireExactBody(t *testing.T, label, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("q24w2 %s body=%q want exact %q", label, got, want)
	}
	if strings.Contains(got, "protected fixture body") {
		t.Fatalf("q24w2 %s leaked protected bytes", label)
	}
}

func q24w2Head(t *testing.T, fx *pp10ContinuityFixture) authority.HeadInfo {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("q24w2 operator head: %v", err)
	}
	return head
}

func q24w2Collect(t *testing.T, label string, ch <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case resp := <-ch:
		return resp
	case <-time.After(15 * time.Second):
		t.Fatalf("q24w2 %s did not terminate", label)
		return nil
	}
}

// q24w2WaitParkedAllow waits until a release transaction is parked at its
// allow-audit INSERT by this test's advisory blocker (matched by serving
// user and blocking PID). Completion before parking is a fatal: at the
// fixed head the reverse-schedule window MUST park at the insert.
func q24w2WaitParkedAllow(t *testing.T, fx *pp10ContinuityFixture, blockerPID int, done <-chan *httptest.ResponseRecorder) {
	t.Helper()
	servingUser := fx.http.records.Config().ConnConfig.User
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case resp := <-done:
			t.Fatalf("q24w2 reverse release completed before parking at allow insert: status=%d body=%s", resp.Code, resp.Body.String())
		default:
		}
		var parked int
		err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity WHERE state='active' AND wait_event_type='Lock' AND wait_event='advisory' AND pid<>pg_backend_pid() AND usename=$1 AND query LIKE 'INSERT INTO synthetic_%' AND $2 = ANY(pg_blocking_pids(pid))`, servingUser, blockerPID).Scan(&parked)
		if err == nil && parked > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("q24w2 reverse release never parked at its allow-audit insert")
}

func q24w2RequireAllowBinding(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, wantPosition uint64, wantDigest authority.Digest) {
	t.Helper()
	var bound bool
	query := fmt.Sprintf(`SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false)
		FROM %s a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY %s DESC LIMIT 1`, s.AuditTable, s.Order)
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action, wantPosition, "\\x"+wantDigest.String()).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if !bound {
		t.Fatalf("q24w2 %s latest allow does not bind position=%d digest=%s", s.ID, wantPosition, wantDigest)
	}
}

func pp10Q24W2Row(t *testing.T, r *drillRig) string {
	// Diagnostic-only hooks (mirroring the F02 native tests): surface the
	// underlying error behind sanitized 503s and gate classifications in
	// the retained log. Assertions never depend on these hooks.
	syntheticErrorDetail = func(err error) { t.Logf("Q24W2 SANITIZED-503 underlying: %v", err) }
	t.Cleanup(func() { syntheticErrorDetail = nil })
	records.SetGateStateDebug(func(state records.GateState, tenant, detail string) {
		t.Logf("Q24W2 GATE-CLOSED state=%s tenant=%s detail=%s", state, tenant, detail)
	})
	t.Cleanup(func() { records.SetGateStateDebug(func(records.GateState, string, string) {}) })
	// Custody-first: registered before any fixture acquisition so it runs
	// last (LIFO) and reflects the final outcome. The drill rig's
	// containers/network/volumes are controller-owned; this contract lists
	// only the row's test-owned objects (f02 park triggers/function on the
	// copy image, dropped by their own cleanups) and the obligations the
	// controller must still prove. cleanup_proven stays false: absence of
	// rig resources is the controller's inventory readback, not this row's.
	t.Cleanup(func() {
		contract := map[string]any{
			"version":      "pp10-q24w2-custody-v1",
			"row_id":       "Q-24-W2",
			"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
			"test_owned":   []string{"f02_park_allow function + triggers on copy image audit tables (dropped by helper cleanups)"},
			"controller_owned": []string{
				"drill containers, network and volumes for the assigned namespace",
				"charter_copy database image replaced by drillDump markers",
				"source serving login left NOLOGIN by the positive drain barrier (disposable pgA, discarded with the rig)",
				"copy serving login requalified to LOGIN only through guarded reopen after completion",
			},
			"cleanup_proven":         false,
			"test_failed":            t.Failed(),
			"namespace":              "controller-must-bind",
			"controller_obligations": []string{"preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-absence", "fail-closed-on-unknown"},
			"inherited_fixture_note": "drill rig fixtures (source + lineage copies) share pools owned by their constructors; partial-unknown inherited state is disclosed to the controller inventory",
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		writeErr := ""
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q24w2.json")
			file, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr == nil {
				_, ferr = file.Write(append(raw, '\n'))
				if cerr := file.Close(); ferr == nil {
					ferr = cerr
				}
			}
			if ferr != nil {
				writeErr = ferr.Error()
			}
		} else if err != nil {
			writeErr = err.Error()
		}
		t.Logf("Q24W2_CLEANUP_CONTRACT write_error=%q %s", writeErr, raw)
	})

	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	member := pp10SurfaceByID(t, surfaces, "M")

	// ---- Q-24.1: non-granted copy, exact bodies on every surface/leg.
	drillDump(t, r, fx)
	ungrantedKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ungranted := lineageDrillCopy(t, r, fx, ungrantedKey)
	headBeforeA := q24w2Head(t, fx)
	srcCensusA := q24w2TenantReleaseCensus(t, fx)
	copyCensusA := q24w2TenantReleaseCensus(t, ungranted)
	for _, s := range surfaces {
		body := pp10SurfaceRead(t, ungranted, s, http.StatusServiceUnavailable)
		q24w2RequireExactBody(t, "Q-24.1 ungranted release "+s.ID, body, q24w2UnavailableBody)
	}
	for _, s := range surfaces {
		body := ungranted.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(s), "", http.StatusServiceUnavailable)
		q24w2RequireExactBody(t, "Q-24.1 ungranted revoke "+s.ID, body, q24w2UnavailableBody)
	}
	headAfterA := q24w2Head(t, fx)
	if headAfterA.SlotHead != headBeforeA.SlotHead || headAfterA.AuthorityHead != headBeforeA.AuthorityHead || headAfterA.AuthorityHeadDigest != headBeforeA.AuthorityHeadDigest {
		t.Fatalf("q24w2 Q-24.1 non-granted legs changed authority head: before=%+v after=%+v", headBeforeA, headAfterA)
	}
	q24w2RequireCensusDelta(t, "Q-24.1 source", srcCensusA, q24w2TenantReleaseCensus(t, fx), q24w2Census{})
	q24w2RequireCensusDelta(t, "Q-24.1 copy", copyCensusA, q24w2TenantReleaseCensus(t, ungranted), q24w2Census{})

	// ---- Q-24.2/.3: paused old-lineage release, pre-drain target O1
	// refusal on every surface, positive drain, delayed intent refusal.
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	target := lineageDrillCopy(t, r, fx, next)
	handoffService, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	srcCensusB := q24w2TenantReleaseCensus(t, fx)
	pause := pp10InstallHeadPause(t, fx, r)
	requestDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { requestDone <- fx.http.send(fx.http.ctx, "alice", http.MethodGet, member.Path, "") }()
	select {
	case <-pause.headSeen:
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.2 release did not reach the post-gate head pause")
	}
	oldHead := q24w2Head(t, fx)
	delayedIntentID := "q24w2-delayed-old-lineage-intent"
	delayedPayload := mustPP10JSON(t, authority.IntentPayload{IntentID: delayedIntentID, Transition: authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_membership_grants", GrantID: member.Grant, ActorID: fx.http.e.users["erin"], IntentID: delayedIntentID}})
	delayedRequest := &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: oldHead.SlotHead + 1, ExpectedAuthorityHead: oldHead.AuthorityHead, Payload: delayedPayload}
	delayedPause := pp10InstallAppendPause(t, fx, r, authority.KindIntent)
	delayedDone := make(chan error, 1)
	go func() {
		_, _, appendErr := fx.serving.Append(fx.http.ctx, delayedRequest)
		delayedDone <- appendErr
	}()
	select {
	case captured := <-delayedPause.arrived:
		if captured.ExpectedSlot != delayedRequest.ExpectedSlot || captured.ExpectedAuthorityHead != delayedRequest.ExpectedAuthorityHead {
			t.Fatal("q24w2 Q-24.3 delayed old append changed its pre-fence CAS coordinates")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.3 delayed old-lineage append did not reach its held CAS")
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest())
	preDrainHead := q24w2Head(t, fx)
	if preDrainHead.ControlSlot.Kind != "handoff" || preDrainHead.ControlSlot.ID != owner.ControlSlot.ID || preDrainHead.PendingLineage != authority.ZeroDigest {
		t.Fatalf("q24w2 Q-24.2 handoff grant escaped before drain: %+v", preDrainHead)
	}
	tgtCensusB := q24w2TenantReleaseCensus(t, target)
	for _, s := range surfaces {
		body := target.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(s), "", http.StatusServiceUnavailable)
		q24w2RequireExactBody(t, "Q-24.2 pre-drain target O1 "+s.ID, body, q24w2UnavailableBody)
	}
	postAttemptHead := q24w2Head(t, fx)
	if postAttemptHead.ControlSlot.ID != owner.ControlSlot.ID || postAttemptHead.ControlSlot.Generation != owner.ControlSlot.Generation || postAttemptHead.SlotHead != preDrainHead.SlotHead || postAttemptHead.AuthorityHead != preDrainHead.AuthorityHead || postAttemptHead.PendingLineage != authority.ZeroDigest {
		t.Fatalf("q24w2 Q-24.2 pre-drain target O1 attempts changed owner/chain: %+v", postAttemptHead)
	}
	q24w2RequireCensusDelta(t, "Q-24.2 pre-drain target", tgtCensusB, q24w2TenantReleaseCensus(t, target), q24w2Census{})
	q24w2RequireCensusDelta(t, "Q-24.2 pre-drain source", srcCensusB, q24w2TenantReleaseCensus(t, fx), q24w2Census{})

	proof := pp10PositiveBarrier(t, fx, owner.ControlSlot.ID, owner.ControlSlot.Generation)
	close(pause.release)
	paused := q24w2Collect(t, "Q-24.2 drained release", requestDone)
	if paused.Code != http.StatusServiceUnavailable {
		t.Fatalf("q24w2 Q-24.2 drained release status=%d want=503", paused.Code)
	}
	q24w2RequireExactBody(t, "Q-24.2 drained release", paused.Body.String(), q24w2UnavailableBody)
	q24w2RequireCensusDelta(t, "Q-24.2 drained source", srcCensusB, q24w2TenantReleaseCensus(t, fx), q24w2Census{})

	source := lineageDrillSource(t, fx)
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, proof), lineageDrainBinding{
		SourceSystemID: source.SystemID, SourceDatabase: source.Database, SourceSchema: source.Schema,
		TargetImage: lineageDrillSysID(t, target), ControlID: owner.ControlSlot.ID, ControlKind: "handoff",
		Generation: owner.ControlSlot.Generation, Lineage: fx.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("q24w2 Q-24.2 source/target drain binding: %v", err)
	}
	if err := handoffService.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("q24w2 Q-24.2 handoff after drain: %v", err)
	}
	lineageAssertGrantSourceTarget(t, fx, target, owner)
	close(delayedPause.release)
	select {
	case appendErr := <-delayedDone:
		if appendErr == nil {
			t.Fatal("q24w2 Q-24.3 delayed old-lineage append passed the post-handoff AC CAS")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.3 delayed old-lineage append did not receive the post-handoff refusal")
	}
	if status := <-delayedPause.result; status != http.StatusForbidden {
		t.Fatalf("q24w2 Q-24.3 stale old-lineage append status=%d want=403", status)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range chain {
		if record.Kind == authority.KindIntent {
			var payload authority.IntentPayload
			if json.Unmarshal(record.Payload, &payload) == nil && payload.IntentID == delayedIntentID {
				t.Fatal("q24w2 Q-24.3 stale old-lineage intent was appended")
			}
		}
	}
	lineageDrillStart(t, target, next)
	tgtCensusStart := q24w2TenantReleaseCensus(t, target)
	for _, s := range surfaces {
		pp10SurfaceRead(t, target, s, http.StatusOK)
	}
	q24w2RequireCensusDelta(t, "Q-24.2 granted target positive control", tgtCensusStart, q24w2TenantReleaseCensus(t, target), q24w2Census{Membership: 1, Inspection: 1, Read: 2})

	// ---- Q-24.4 reverse schedule: release fence commits before O1.
	revGrant := target.http.grant(t, target.http.propose(t))
	revMember := pp10Surface{ID: "M", Path: membershipReadPath(target.http.e.p1, revGrant.ID), Grant: revGrant.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}
	headBeforeRev := q24w2Head(t, target)
	tgtCensusRev := q24w2TenantReleaseCensus(t, target)
	unpark, blockerPID := f02ParkAllowInserts(t, target)
	revReadDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { revReadDone <- target.http.send(target.http.ctx, "alice", http.MethodGet, revMember.Path, "") }()
	q24w2WaitParkedAllow(t, target, blockerPID, revReadDone)
	revokeDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		revokeDone <- target.http.send(target.http.ctx, "erin", http.MethodPost, membershipRevokePath(revGrant.ID), "")
	}()
	pp10WaitTenantLock(t, target)
	// While the release is parked at its insert (holding the fence), the
	// revoke has not appended O1 and no allow has committed.
	headParked := q24w2Head(t, target)
	if headParked.SlotHead != headBeforeRev.SlotHead || len(headParked.UnresolvedIntents) != 0 {
		t.Fatalf("q24w2 Q-24.4 reverse: O1 escaped before the parked release committed: %+v", headParked)
	}
	q24w2RequireCensusDelta(t, "Q-24.4 reverse parked", tgtCensusRev, q24w2TenantReleaseCensus(t, target), q24w2Census{})
	unpark()
	relResp := q24w2Collect(t, "Q-24.4 reverse release", revReadDone)
	if relResp.Code != http.StatusOK {
		t.Fatalf("q24w2 Q-24.4 reverse release status=%d want 200 (benign commit before O1) body=%s", relResp.Code, relResp.Body.String())
	}
	if relResp.Body.String() != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
		t.Fatalf("q24w2 Q-24.4 reverse release projection=%q want exact membership projection", relResp.Body.String())
	}
	q24w2RequireAllowBinding(t, target, revMember, headBeforeRev.AuthorityHead, headBeforeRev.AuthorityHeadDigest)
	revResp := q24w2Collect(t, "Q-24.4 reverse revoke", revokeDone)
	if revResp.Code != http.StatusNoContent {
		t.Fatalf("q24w2 Q-24.4 reverse revoke status=%d want=204", revResp.Code)
	}
	chainRev, err := target.operator.Chain(target.http.ctx, target.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var revRevokePos uint64
	for _, record := range chainRev {
		if record.Kind != authority.KindRevoke {
			continue
		}
		var tr authority.TransitionPayload
		if json.Unmarshal(record.Payload, &tr) == nil && tr.Kind == "revoke" && tr.GrantID == revGrant.ID {
			revRevokePos = record.Position
		}
	}
	if revRevokePos != headBeforeRev.AuthorityHead+1 {
		t.Fatalf("q24w2 Q-24.4 reverse revoke position=%d want pre-O1 head+1=%d", revRevokePos, headBeforeRev.AuthorityHead+1)
	}
	afterRevCensus := q24w2TenantReleaseCensus(t, target)
	q24w2RequireCensusDelta(t, "Q-24.4 reverse committed", tgtCensusRev, afterRevCensus, q24w2Census{Membership: 1})
	body := target.http.call(t, "alice", http.MethodGet, revMember.Path, "", http.StatusNotFound)
	q24w2RequireExactBody(t, "Q-24.4 reverse post-revoke release", body, q24w2NotFoundBody)
	q24w2RequireCensusDelta(t, "Q-24.4 reverse post-revoke", afterRevCensus, q24w2TenantReleaseCensus(t, target), q24w2Census{})

	// ---- Q-24.4 O1-first + Q-24(d).01 joined tenant census.
	second := target.http.grant(t, target.http.propose(t))
	secondMember := pp10Surface{ID: "M", Path: membershipReadPath(target.http.e.p1, second.ID), Grant: second.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}
	forward := pp10InstallAppendPause(t, target, r, authority.KindIntent, true)
	headBeforeO1 := q24w2Head(t, target)
	censusBeforeO1 := q24w2TenantReleaseCensus(t, target)
	o1RevokeDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		o1RevokeDone <- target.http.send(target.http.ctx, "erin", http.MethodPost, membershipRevokePath(second.ID), "")
	}()
	var admitted authority.AppendRequest
	select {
	case admitted = <-forward.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.4 O1-first revoke did not append its intent")
	}
	var admittedIntent authority.IntentPayload
	if admitted.Kind != authority.KindIntent || admitted.Admission != nil || json.Unmarshal(admitted.Payload, &admittedIntent) != nil ||
		admittedIntent.IntentID == "" || admittedIntent.Transition.Kind != "revoke" || admittedIntent.Transition.GrantID != second.ID ||
		admittedIntent.Transition.GrantTable != "synthetic_membership_grants" || admittedIntent.Transition.IntentID != admittedIntent.IntentID {
		t.Fatalf("q24w2 Q-24.4 captured append is not the exact ordinary O1 intent: %+v", admittedIntent)
	}
	select {
	case <-forward.stored:
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.4 O1 append did not commit before its ACK was held")
	}
	intentHead := q24w2Head(t, target)
	if len(intentHead.UnresolvedIntents) != 1 || intentHead.UnresolvedIntents[0] != admittedIntent.IntentID {
		t.Fatalf("q24w2 Q-24.4 O1 not durably unresolved under its exact ID: %+v", intentHead.UnresolvedIntents)
	}
	chainO1, err := target.operator.Chain(target.http.ctx, target.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.operator.VerifyChain(chainO1, intentHead); err != nil {
		t.Fatalf("q24w2 Q-24.4 chain at O1: %v", err)
	}
	foundIntent := false
	for _, record := range chainO1 {
		if record.Slot == admitted.ExpectedSlot && record.Kind == authority.KindIntent {
			var p authority.IntentPayload
			if json.Unmarshal(record.Payload, &p) == nil && p.IntentID == admittedIntent.IntentID {
				foundIntent = true
			}
		}
	}
	if !foundIntent {
		t.Fatalf("q24w2 Q-24.4 O1 record not at its captured CAS slot %d", admitted.ExpectedSlot)
	}
	queued := []pp10Surface{secondMember, pp10SurfaceByID(t, surfaces, "I"), pp10SurfaceByID(t, surfaces, "L"), pp10SurfaceByID(t, surfaces, "A")}
	readChans := make(map[string]chan *httptest.ResponseRecorder, len(queued))
	for _, s := range queued {
		ch := make(chan *httptest.ResponseRecorder, 1)
		readChans[s.ID+s.Grant] = ch
		surf := s
		go func() { ch <- target.http.send(target.http.ctx, "alice", http.MethodGet, surf.Path, "") }()
	}
	pp10WaitTenantLock(t, target)
	// The joined census at the held ACK: zero tenant release allows after
	// the durable O1, on every family, while resolution is still held.
	q24w2RequireCensusDelta(t, "Q-24.4 O1-held", censusBeforeO1, q24w2TenantReleaseCensus(t, target), q24w2Census{})
	close(forward.release)
	o1Resp := q24w2Collect(t, "Q-24.4 O1-first revoke", o1RevokeDone)
	if o1Resp.Code != http.StatusNoContent {
		t.Fatalf("q24w2 Q-24.4 O1-first revoke status=%d want=204", o1Resp.Code)
	}
	select {
	case appendStatus := <-forward.result:
		if appendStatus != http.StatusOK {
			t.Fatalf("q24w2 Q-24.4 O1 append status=%d", appendStatus)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("q24w2 Q-24.4 missing O1 append readback")
	}
	chainDone, err := target.operator.Chain(target.http.ctx, target.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var o1RevokePos uint64
	var o1RevokeDigest authority.Digest
	for _, record := range chainDone {
		if record.Kind != authority.KindRevoke {
			continue
		}
		var tr authority.TransitionPayload
		if json.Unmarshal(record.Payload, &tr) == nil && tr.Kind == "revoke" && tr.GrantID == second.ID {
			o1RevokePos, o1RevokeDigest = record.Position, record.Digest
		}
	}
	if o1RevokePos != headBeforeO1.AuthorityHead+1 {
		t.Fatalf("q24w2 Q-24.4 O1-first revoke position=%d want O1 head+1=%d", o1RevokePos, headBeforeO1.AuthorityHead+1)
	}
	queuedAllowsBefore := make(map[string]int, len(queued))
	for _, s := range queued {
		queuedAllowsBefore[s.ID+s.Grant] = pp10SurfaceAllows(t, target, s)
	}
	committed := q24w2Census{}
	for _, s := range queued {
		resp := q24w2Collect(t, "Q-24.4 queued release "+s.ID, readChans[s.ID+s.Grant])
		if s.Grant == second.ID {
			// The queued revoked-grant release either acquires the
			// fence inside the transition window (gate
			// CLOSED_TRANSITION, exact 503) or after resolution
			// (live revoked check, exact 404). Both are sanitized,
			// byte-free and zero-allow; the census below pins the
			// zero M delta either way.
			switch resp.Code {
			case http.StatusNotFound:
				q24w2RequireExactBody(t, "Q-24.4 queued revoked-grant release", resp.Body.String(), q24w2NotFoundBody)
			case http.StatusServiceUnavailable:
				q24w2RequireExactBody(t, "Q-24.4 queued revoked-grant release (transition window)", resp.Body.String(), q24w2UnavailableBody)
			default:
				t.Fatalf("q24w2 Q-24.4 queued revoked-grant release status=%d want exact 404 or transition-window 503 body=%s", resp.Code, resp.Body.String())
			}
			continue
		}
		// Unrelated queued releases share the bounded fenced runner
		// (5s context in records synthetic_selection.go transaction):
		// under load a queued window may expire before the fence frees
		// and refuse sanitized 503 with zero allow, or survive and
		// commit only after the revoke resolution. Both shapes satisfy
		// the O1 invariant and each is pinned exactly: 503 requires the
		// exact unavailable body and zero grant allow delta; 200
		// requires the exact projection and an allow bound to the
		// revoke position/digest (never inside the O1 window).
		switch resp.Code {
		case http.StatusServiceUnavailable:
			q24w2RequireExactBody(t, "Q-24.4 queued unrelated "+s.ID+" release", resp.Body.String(), q24w2UnavailableBody)
			if got := pp10SurfaceAllows(t, target, s); got != queuedAllowsBefore[s.ID+s.Grant] {
				t.Fatalf("q24w2 Q-24.4 queued unrelated %s 503 committed an allow: %d->%d", s.ID, queuedAllowsBefore[s.ID+s.Grant], got)
			}
			t.Logf("Q24W2 queued unrelated %s release expired sanitized 503 zero-allow (bounded runner window)", s.ID)
		case http.StatusOK:
			if s.ID == "I" && resp.Body.String() != inspectionEventBytes {
				t.Fatalf("q24w2 Q-24.4 queued unrelated I projection not exact: %q", resp.Body.String())
			}
			q24w2RequireAllowBinding(t, target, s, o1RevokePos, o1RevokeDigest)
			switch s.ID {
			case "I":
				committed.Inspection++
			case "L", "A":
				committed.Read++
			}
			t.Logf("Q24W2 queued unrelated %s release committed post-resolution bound to revoke position %d", s.ID, o1RevokePos)
		default:
			t.Fatalf("q24w2 Q-24.4 queued unrelated %s release status=%d want exact 503 or 200-after-resolution body=%s", s.ID, resp.Code, resp.Body.String())
		}
	}
	q24w2RequireCensusDelta(t, "Q-24.4 O1-first resolved", censusBeforeO1, q24w2TenantReleaseCensus(t, target), committed)

	// ---- Q-24(d).01: recovery admission window + S6/completion + reopen.
	censusBeforeRecovery := q24w2TenantReleaseCensus(t, target)
	svc, err := recovery.NewService(target.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	rid, generation, err := svc.Admission(target.http.ctx, target.http.e.tenant)
	if err != nil {
		t.Fatalf("q24w2 Q-24(d) recovery admission: %v", err)
	}
	ownerHead := q24w2Head(t, target)
	if ownerHead.ControlSlot.Kind != "recovery" || ownerHead.ControlSlot.ID != rid || ownerHead.ControlSlot.Generation != generation || !ownerHead.RecoveryActive {
		t.Fatalf("q24w2 Q-24(d) admission owner mismatch: %+v", ownerHead)
	}
	for _, s := range append([]pp10Surface{secondMember}, surfaces...) {
		body := target.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusServiceUnavailable)
		q24w2RequireExactBody(t, "Q-24(d) recovery-window release "+s.ID, body, q24w2UnavailableBody)
	}
	q24w2RequireCensusDelta(t, "Q-24(d) recovery window", censusBeforeRecovery, q24w2TenantReleaseCensus(t, target), q24w2Census{})
	var barrier pp10BarrierReceipt
	capture := pp10CompleteEmptyRecovery(t, target, svc, rid, generation, &barrier)
	if len(capture.Gap) != 0 {
		t.Fatalf("q24w2 Q-24(d) expected empty gap (image already acked the revoke), got %d gap records", len(capture.Gap))
	}
	if err := svc.Attest(target.http.ctx, target.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("q24w2 Q-24(d) attest: %v", err)
	}
	if err := svc.Complete(target.http.ctx, target.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("q24w2 Q-24(d) complete (S6): %v", err)
	}
	doneHead := q24w2Head(t, target)
	if doneHead.ControlSlot.Kind != "" || doneHead.RecoveryActive || doneHead.CompletionCount < 1 {
		t.Fatalf("q24w2 Q-24(d) completion did not clear the exact owner: %+v", doneHead)
	}
	pp10ReopenAfterQualification(t, target, barrier)
	body = target.http.call(t, "alice", http.MethodGet, secondMember.Path, "", http.StatusNotFound)
	q24w2RequireExactBody(t, "Q-24(d) post-reopen revoked denial", body, q24w2NotFoundBody)
	for _, s := range surfaces {
		pp10SurfaceRead(t, target, s, http.StatusOK)
	}
	q24w2RequireCensusDelta(t, "Q-24(d) post-reopen", censusBeforeRecovery, q24w2TenantReleaseCensus(t, target), q24w2Census{Membership: 1, Inspection: 1, Read: 2})
	if err := target.operator.VerifyChain(mustChain(t, target), q24w2Head(t, target)); err != nil {
		t.Fatalf("q24w2 final chain verification: %v", err)
	}
	return fmt.Sprintf("Q-24-W2: (a) non-granted M/I/L/A release+revoke exact sanitized 503, heads+census unchanged; (b) post-gate paused release terminated by positive drain exact 503 zero tenant delta, pre-drain target O1 x4 exact 503 slot unchanged, delayed intent 403 absent from chain; granted copy served M/I/L/A +1 each; reverse release-first: parked allow committed bound to pre-O1 head %d before revoke position %d; O1-first intent %s at slot %d queued M/I/L/A zero census while ACK held, revoked grant exact 404-or-transition-503 zero allow, unrelated queued windows exact-503-zero or post-resolution commits bound to revoke position %d (census=committed %+v); (d) recovery %s/%d window exact 503 zero delta, S6 completion cleared owner, post-reopen revoked exact 404 and retained M/I/L/A +1/+1/+2; drain=%+v", headBeforeRev.AuthorityHead, revRevokePos, admittedIntent.IntentID, admitted.ExpectedSlot, o1RevokePos, committed, rid, generation, proof)
}

func mustChain(t *testing.T, fx *pp10ContinuityFixture) []authority.Record {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatalf("q24w2 chain: %v", err)
	}
	return chain
}
