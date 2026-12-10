//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-33.5.01 + Q-33.6.01 composed repeated-recovery dispositions
// (charter-74-postmerge-r3 ledger, PARTIAL rows):
//
//	.5  repeated recovery with the prior attestation in the gap, composed
//	    in ONE recovery with BOTH grant dispositions on the restored
//	    pre-completion image: a RETAINED membership grant (no invalidation
//	    row, revoked_at unset, serves again after the repeated recovery)
//	    and an INVALIDATED membership grant (conservatively invalidated
//	    inside a completing recovery's active window, the invalidation
//	    row carried in the restored later image). The bridge tests prove
//	    the parts separately (prior narrowing / local-receipt selection);
//	    this fixture composes them in a single repeated recovery.
//	.6  stale-grant denial tied to that repeated recovery: after the
//	    repeated recovery completes, the invalidated grant is refused with
//	    the exact sanitized not-found and exactly one attributable 'stale'
//	    denial (actor-window attribution; refusal rows carry no grant id
//	    by product design), while the retained grant and all four original
//	    surfaces serve again. The successor's closed-surface calls are
//	    executed during the repeated recovery (exact 503, zero allows).
//
// Validators read first (product truth this fixture mirrors):
//   - CaptureAndFence R3 requires the ACKED record's GoverningDigest to
//     equal the live governing rows (internal/recovery/recovery.go:474-475).
//     A mid-recovery invalidation restored to a pre-invalidation acked
//     record therefore refuses at capture — so the invalidated
//     disposition is bound into a COMPLETED acked attestation first
//     (recovery 0 below), and the bridged pair (recoveries 1-2, the
//     row-33 shape) runs entirely over that acked image. This is the
//     only composition the validators admit, and it is stronger: the
//     disposition survives two completions and a restore.
//   - ReplayHistorical/verifyHistoricalBridgeStep require the absent
//     receipt, the exact completion tuple and att.PostRecoveryDigest ==
//     the CURRENT governing digest (internal/recovery/historical_replay.go:71-112,
//     historical_bridge.go:103-105, recovery.go:622-670); Attest re-checks
//     the same equality at attest time (recovery.go:1014). Both grant
//     dispositions live INSIDE the first attestation's post-state
//     (invalidations are governing rows, synthetic_gate.go
//     governingQueries 'grant_invalidation:'), and the preliminary
//     completion carries a local receipt, so buildHistoricalCompletionBridge
//     skips it and bridges only the receipt-absent pair attestation.
//   - verifyProjectedNoOp refuses a historical attestation as an ordinary
//     no-op ("no-op is not an approved absent-approval projection",
//     internal/recovery/recovery.go:546-610) while accepting the exact
//     omitted-approval disposition (index 0, predecessor "").
//   - Service.Invalidate downgrades any non-"gap_touched" claim to the
//     durable reason 'uncertain' (recovery.go:886-891) and requires exact
//     active-recovery ownership (internal/recovery/invalidation.go:43-45).
//   - A conservatively invalidated membership grant is refused 'stale'
//     even though revoked_at is unset (synthetic_membership.go:449-457);
//     membershipRefuse records no target identifiers (grant_id IS NULL,
//     synthetic_membership.go:205-210), hence actor-window attribution.
//
// Topology: native dual-tag (pp10continuity,pp10drill) PG + in-process AC
// surrogate, per the ledger Next for both rows. The restore is the same
// SQL surrogate the Q-33 row and bridges tests use (cursor rollback +
// receipt/step/audit removal over the pre-attestation markers,
// pp10Q33Restore); the clause's assertion is the composed disposition +
// bridge equality on that later image, which the surrogate exercises
// identically. A physical drill would change only the restore mechanism,
// not any assertion here. Machinery reused read-only:
// pp10continuity_q33_bridges_test.go (pp10Q33FirstRecovery shape,
// pp10Q33Restore, pp10Q33GapAttestation) and the E1 D-03 uncertain-grant
// pattern (pp10continuity_e1_recovery_rows_test.go:681-699, 769-813) in
// its native form; the repeated-recovery composition pattern is the E1
// D-03-REPEATED-RECOVERY shape (prior attestation in the second gap,
// per-cycle exact readbacks) over the native fixture.

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// pp10Q33W2InvalidationReadback returns the durable invalidation identity
// for one grant, or ("", "") when no invalidation row exists.
func pp10Q33W2InvalidationReadback(t *testing.T, fx *pp10ContinuityFixture, table, grantID string) (string, string) {
	t.Helper()
	var reason, recoveryID string
	err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT reason,recovery_id FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table=$2 AND grant_id=$3`, fx.http.e.tenant, table, grantID).Scan(&reason, &recoveryID)
	if err != nil {
		if pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table=$2 AND grant_id=$3`, fx.http.e.tenant, table, grantID) == 0 {
			return "", ""
		}
		t.Fatalf("Q33W2 invalidation readback %s/%s: %v", table, grantID, err)
	}
	return reason, recoveryID
}

func pp10Q33W2Revoked(t *testing.T, fx *pp10ContinuityFixture, grantID string) bool {
	t.Helper()
	var revoked bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, grantID).Scan(&revoked); err != nil {
		t.Fatalf("Q33W2 membership revoked readback %s: %v", grantID, err)
	}
	return revoked
}

func pp10Q33W2StaleDenials(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	return pp10Count(t, fx, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND actor_id=$2 AND action='use' AND outcome='deny' AND reason='stale' AND grant_id IS NULL`, fx.http.e.tenant, fx.http.e.users["alice"])
}

// pp10Q33W2AssertStaleDenial proves the .6 stale-grant denial for one
// membership grant in a single serialized request window: exact sanitized
// not-found, no protected bytes, exactly one attributable stale denial,
// zero new allows for the grant.
func pp10Q33W2AssertStaleDenial(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) {
	t.Helper()
	denialsBefore := pp10Q33W2StaleDenials(t, fx)
	allowsBefore := pp10SurfaceAllows(t, fx, s)
	body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusNotFound)
	if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
		t.Fatalf("Q33W2 invalidated membership release was not the exact sanitized refusal: %q", body)
	}
	if delta := pp10Q33W2StaleDenials(t, fx) - denialsBefore; delta != 1 {
		t.Fatalf("Q33W2 stale denial not attributable in its request window: stale_deny_delta=%d want=1", delta)
	}
	if got := pp10SurfaceAllows(t, fx, s); got != allowsBefore {
		t.Fatalf("Q33W2 invalidated grant committed allows on refusal: before=%d after=%d", allowsBefore, got)
	}
}

func TestPP10Q33W2RepeatedRecoveryRetainedInvalidatedNative(t *testing.T) {
	// Custody contract registered FIRST, before any acquisition (LIFO:
	// runs last, reflects the final failure state).
	t.Cleanup(func() {
		contract := map[string]any{
			"version":      "pp10-q33w2-custody-v1",
			"row_id":       "Q-33.5.01+Q-33.6.01",
			"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
			"owned_resources": []string{
				"throwaway PostgreSQL database and in-process AC created by newPP10ContinuityFixture (disposed by the harness; the lane runner owns the disposable container lifecycle)",
			},
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
			},
			"cleanup_proven": false,
			"test_failed":    t.Failed(),
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("Q33W2 custody contract encoding: %v", err)
			return
		}
		t.Logf("Q33W2_CUSTODY %s", data)
	})

	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	// Two extra membership grants carrying the two dispositions: the
	// RETAINED grant is never touched; the INVALIDATED grant is
	// conservatively invalidated inside recovery 0 below (E1 D-03
	// uncertain-grant pattern, minted through the accepted membership
	// selector under its own grant ids).
	retained := e1MintMembershipSurface(t, fx, "M")
	invalidated := e1MintMembershipSurface(t, fx, "M")
	pp10SurfaceRead(t, fx, retained, http.StatusOK)
	pp10SurfaceRead(t, fx, invalidated, http.StatusOK)
	for _, g := range []pp10Surface{retained, invalidated} {
		if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", g.Grant); reason != "" || rid != "" {
			t.Fatalf("Q33W2 grant %s already invalidated before recoveries: reason=%q recovery=%q", g.Grant, reason, rid)
		}
	}

	// RECOVERY 0 (preliminary, empty gap): bind the invalidated
	// disposition into a completed acked attestation inside its active
	// window. The retained grant is the untouched control.
	svc0, rid0, gen0, cap0, _ := pp10RecoverySetup(t, fx, surfaces)
	if len(cap0.Gap) != 0 {
		t.Fatalf("Q33W2 recovery-0 gap=%d want empty (acked image)", len(cap0.Gap))
	}
	invBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant)
	if err := svc0.Invalidate(fx.http.ctx, fx.http.e.tenant, rid0, cap0.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: invalidated.Grant, Reason: "suspected_stale"}}); err != nil {
		t.Fatalf("Q33W2 recovery-0 in-window invalidation: %v", err)
	}
	if delta := pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant) - invBefore; delta != 1 {
		t.Fatalf("Q33W2 recovery-0 invalidation delta=%d want=1", delta)
	}
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", invalidated.Grant); reason != "uncertain" || rid != rid0 {
		t.Fatalf("Q33W2 non-gap_touched claim not conservatively downgraded in-window: reason=%q recovery=%q want uncertain/%s", reason, rid, rid0)
	}
	if pp10Q33W2Revoked(t, fx, invalidated.Grant) {
		t.Fatal("Q33W2 invalidated grant gained revoked_at; conservative invalidation must leave it unset")
	}
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", retained.Grant); reason != "" || rid != "" {
		t.Fatalf("Q33W2 retained grant was invalidated by recovery 0: reason=%q recovery=%q", reason, rid)
	}
	if pp10Q33W2Revoked(t, fx, retained.Grant) {
		t.Fatal("Q33W2 retained grant revoked during recovery 0")
	}
	if err := svc0.Attest(fx.http.ctx, fx.http.e.tenant, rid0, gen0); err != nil {
		t.Fatalf("Q33W2 recovery-0 attestation: %v", err)
	}
	if err := svc0.Complete(fx.http.ctx, fx.http.e.tenant, rid0, gen0); err != nil {
		t.Fatalf("Q33W2 recovery-0 completion: %v", err)
	}
	complete0 := pp10AssertCompletedRecovery(t, fx, rid0, gen0, cap0.Gap)
	// The disposition is effective immediately: stale denial for the
	// invalidated grant, retained grant still serves.
	pp10Q33W2AssertStaleDenial(t, fx, invalidated)
	pp10SurfaceRead(t, fx, retained, http.StatusOK)

	// RECOVERY 1 (row-33 first recovery): single omitted approval over
	// the acked image that already binds both dispositions.
	source := replayAppendTransition(t, fx, "q33w2-prior-omitted", "approve", pp10Q33AbsentGrant)
	markersArr := func() [4]any {
		position, acked, digest, root := pp10ImageMarkers(t, fx)
		return [4]any{position, acked, digest, root}
	}()
	if pos, _ := markersArr[0].(uint64); pos != complete0.AttestationPosition {
		t.Fatalf("Q33W2 pre-recovery-1 cursor position=%d want recovery-0 attestation %d", pos, complete0.AttestationPosition)
	}
	firstSvc, firstID, firstGen, firstCap, _ := pp10RecoverySetup(t, fx, surfaces)
	if len(firstCap.Gap) != 1 || firstCap.Gap[0].Digest != source.Digest {
		t.Fatalf("Q33W2 first recovery gap differs from omitted approval: len=%d", len(firstCap.Gap))
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	firstStep := recovery.StepPlan{ID: "q33w2-first-omitted-step", Index: 0, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := firstSvc.Step(fx.http.ctx, fx.http.e.tenant, firstID, firstCap.FenceID, firstStep); err != nil {
		t.Fatalf("Q33W2 first recovery omitted-source disposition: %v", err)
	}
	firstPost, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if tag, aerr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, source.Position-1); aerr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Q33W2 first cursor advance to the gap end: err=%v rows=%d", aerr, tag.RowsAffected())
	}
	if err := firstSvc.Attest(fx.http.ctx, fx.http.e.tenant, firstID, firstGen); err != nil {
		t.Fatalf("Q33W2 first attestation: %v", err)
	}
	if err := firstSvc.Complete(fx.http.ctx, fx.http.e.tenant, firstID, firstGen); err != nil {
		t.Fatalf("Q33W2 first completion: %v", err)
	}
	firstComplete := pp10AssertCompletedRecovery(t, fx, firstID, firstGen, firstCap.Gap)
	pp10Q33W2AssertStaleDenial(t, fx, invalidated)
	pp10SurfaceRead(t, fx, retained, http.StatusOK)

	// Restore the pre-completion (pre-attestation) later image: recovery
	// 1's local receipt/step/audit are gone, the cursor rolls back to
	// recovery 0's attestation, and BOTH dispositions remain in the
	// governing rows bound by that acked record.
	pp10Q33Restore(t, fx, markersArr, firstComplete, firstID)
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, firstComplete.AttestationPosition); n != 0 {
		t.Fatalf("Q33W2 first local S6 receipt survived the restore: rows=%d", n)
	}
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, complete0.AttestationPosition); n != 1 {
		t.Fatalf("Q33W2 recovery-0 local S6 receipt must remain present (skip-at-bridge basis): rows=%d", n)
	}
	if restored, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant); err != nil || restored != firstPost {
		t.Fatalf("Q33W2 restored later image differs from the first attestation post-state: err=%v equal=%t", err, restored == firstPost)
	}
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", invalidated.Grant); reason != "uncertain" || rid != rid0 {
		t.Fatalf("Q33W2 invalidated disposition did not carry into the restored image: reason=%q recovery=%q", reason, rid)
	}
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", retained.Grant); reason != "" || rid != "" {
		t.Fatalf("Q33W2 retained grant is not retained in the restored image: reason=%q recovery=%q", reason, rid)
	}

	// REPEATED recovery: prior attestation in the gap, composed with the
	// ordinary no-op refusal control, the exact prior-source disposition
	// and the historical bridge — one recovery, both dispositions live.
	decisionsBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant)
	allSurfaces := append(append([]pp10Surface(nil), surfaces...), retained, invalidated)
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, allSurfaces)
	pp10AssertClosedSurfaces(t, fx, allSurfaces)
	historical := pp10Q33GapAttestation(t, secondCap, firstComplete.AttestationPosition)
	if historical == nil {
		t.Fatal("Q33W2 prior recovery attestation absent from repeated-recovery gap")
	}
	secondBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if secondBefore != firstPost {
		t.Fatal("Q33W2 repeated-recovery baseline differs from the first post-state")
	}
	firstNoOp := recovery.StepPlan{ID: "q33w2-replay-prior-omission", Index: 0, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstNoOp); err != nil {
		t.Fatalf("Q33W2 exact prior source disposition: %v", err)
	}
	// Validator control: the historical attestation is NOT an ordinary
	// no-op (verifyProjectedNoOp approved-shape switch).
	attNoOp := recovery.StepPlan{ID: "q33w2-historical-attestation-not-noop", Index: 1, Predecessor: firstNoOp.ID, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: historical.Position, SourceDigest: historical.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}), Rationale: "historical recovery bridge"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, attNoOp); err == nil || !strings.Contains(err.Error(), "recovery: projected no-op") {
		t.Fatalf("Q33W2 historical attestation accepted as an ordinary no-op: %v", err)
	}
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical.Position); err != nil {
		t.Fatalf("Q33W2 authenticated historical completion bridge: %v", err)
	}
	// Exactly one committed historical_bridge prepare for this recovery,
	// at the exact index/predecessor the composed plan derives.
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	bridges := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) != nil || p.RecoveryID != secondID || p.Operation != "historical_bridge" {
			continue
		}
		bridges++
		if p.StepIndex != 1 || p.Predecessor != firstNoOp.ID {
			t.Fatalf("Q33W2 bridge plan index=%d predecessor=%q want 1/%q", p.StepIndex, p.Predecessor, firstNoOp.ID)
		}
	}
	if bridges != 1 {
		t.Fatalf("Q33W2 repeated recovery appended %d historical bridges, want exactly 1", bridges)
	}
	// Successor closed-surface calls, executed during the repeated
	// recovery after the bridge and before completion (.6).
	pp10AssertClosedSurfaces(t, fx, allSurfaces)
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q33W2 attestation with historical bridge and both dispositions: %v", err)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q33W2 completion with historical bridge and both dispositions: %v", err)
	}
	secondComplete := pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	if secondComplete.AttestationPosition == firstComplete.AttestationPosition {
		t.Fatal("Q33W2 new S6 receipt reused the historical attestation position")
	}
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant) != decisionsBefore {
		t.Fatal("Q33W2 historical bridge imported or fabricated source read-decision audits")
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)

	// Composed dispositions after the repeated recovery (.5/.6): the
	// retained grant and every original surface serve again with exactly
	// one new allow each; the invalidated grant denies stale.
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	pp10SurfaceRead(t, fx, retained, http.StatusOK)
	pp10Q33W2AssertStaleDenial(t, fx, invalidated)
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", invalidated.Grant); reason != "uncertain" || rid != rid0 {
		t.Fatalf("Q33W2 invalidated disposition drifted across the repeated recovery: reason=%q recovery=%q", reason, rid)
	}
	if reason, rid := pp10Q33W2InvalidationReadback(t, fx, "synthetic_membership_grants", retained.Grant); reason != "" || rid != "" {
		t.Fatalf("Q33W2 retained grant invalidated across the repeated recovery: reason=%q recovery=%q", reason, rid)
	}
	if pp10Q33W2Revoked(t, fx, invalidated.Grant) || pp10Q33W2Revoked(t, fx, retained.Grant) {
		t.Fatal("Q33W2 a disposition grant gained revoked_at across the repeated recovery")
	}
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant); n != 1 {
		t.Fatalf("Q33W2 tenant invalidation census=%d want exactly 1 (the invalidated grant)", n)
	}
	t.Logf("Q33W2 PASS clause=Q-33.5.01,Q-33.6.01 repeated_recovery=true prior_attestation_gap_position=%d retained_grant=%s retained_read=200 invalidated_grant=%s invalidated_reason=uncertain invalidated_revoked=false stale_denial_window_delta=1 closed_surfaces_during_repeated=true decisions_unchanged=true", historical.Position, retained.Grant, invalidated.Grant)
}
