//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-34 surviving-clause composition (charter-74 wave 2): the fresh-fixture
// arms of pp10RecoveryRow34 (later-epoch refusal, widening Phase-1 retry
// restored vs same-image) and the physical E-34 ambiguous-image row each
// prove only their own seam. Clauses Q-34.1-.4 remain PARTIAL because none
// of those arms runs COMPOSED with a prior recovery attestation under
// repeated recovery, with a per-refusal audit ledger and prepared-state
// resumes. This file composes them:
//
//   - Q-34.1 later epoch not provably narrowing, on a prior-attestation
//     image: pp10Q33FirstRecovery + pp10Q33Restore seed the repeated-
//     recovery base (prior attestation survives only on the AC), then the
//     canonical pp10LaterEpochRefusal body runs on that image with the
//     pre-minted surfaces (its surface re-mint would issue ordinary
//     writes the gate-closed restored image correctly refuses).
//   - Q-34.2 widening Phase-1 retry, restored vs same granted image, both
//     composed: the restored arm seeds Phase 1 on the open gate, then
//     rolls grant image and first-recovery receipts back (no approve
//     forwarded, approve count unchanged); the same-image arm completes
//     the repeated recovery first, then mirrors the canonical
//     pp10WideningPhase1Retry(false) body (exactly one approve for the
//     widening intent forwarded, every surface reopens).
//   - Q-34.3 unexpected projected state under repeated recovery (the
//     native analogue of E-34-PRIOR-ATTESTATION-AMBIGUOUS-IMAGE): after
//     the exact omission disposition, a projected-state change makes
//     ReplayHistorical refuse at the product validator
//     ("historical post-state differs from the current projected image",
//     internal/recovery/historical_bridge.go), appends no bridge prepare,
//     and leaves AC head, recovery steps and grant state unchanged.
//   - Q-34.4 per-refusal audit + prepared-state resumes under repeated
//     recovery: every closed sweep uses drillRequireClosedRelease (exact
//     sanitized 503, zero allow delta and exactly one durable unknown
//     refusal per surface per read); the prepared-resume arm crashes the
//     ordinary omission step and the historical bridge each at
//     StepBoundaryPrepareAck and resumes the exact prepared plan, then
//     attests/completes and reopens all four surfaces.
//
// Validators read first: the bridge equality above (historical_bridge.go
// buildHistoricalCompletionBridge) and the refusal-audit shape
// (pp10RefusalUnknowns / drillRequireClosedRelease: one
// synthetic_recovery_audit row with action=refusal, outcome=unknown per
// closed read).
//
// Topology / fidelity: disposable-PostgreSQL native fixture with the
// in-process AC, dual-tag invocation (the Q-33 bridge machinery is
// pp10continuity+pp10drill gated). The repeated-recovery image is the
// established pp10Q33Restore surrogate (local S6 receipt/step/audit rows
// removed, cursor rolled back), NOT a physical data-directory rollback;
// the physical instance of the ambiguous-image arm remains the existing
// E-34-PRIOR-ATTESTATION-AMBIGUOUS-IMAGE drill row, whose scoped-physical
// credit is not claimed by this native fixture. Interruptions are the
// in-process recovery.StepFault seam, not process kills. No physical
// rollback, engine-termination or process-crash claim is made here.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// q34w2FirstRecoveryOnly completes one recovery (single omitted approval)
// and returns its markers without restoring: arms whose ordinary-write
// seeding needs the open post-recovery gate seed BEFORE the restore.
func q34w2FirstRecoveryOnly(t *testing.T, surfaces []pp10Surface, fx *pp10ContinuityFixture, intent string) (authority.Record, [4]any, authority.RecoveryCompletePayload, string) {
	t.Helper()
	source, markers, firstComplete, _, firstID := pp10Q33FirstRecovery(t, fx, surfaces, intent)
	return source, markers, firstComplete, firstID
}

// q34w2PriorAttestation builds one completed recovery (single omitted
// approval, the pp10Q33FirstRecovery shape) and rolls the projected image
// back to its pre-attestation markers, leaving the prior attestation and
// completion only on the AC: the repeated-recovery base every arm below
// composes with.
func q34w2PriorAttestation(t *testing.T, surfaces []pp10Surface, fx *pp10ContinuityFixture, intent string) (authority.Record, authority.RecoveryCompletePayload) {
	t.Helper()
	source, markers, firstComplete, firstID := q34w2FirstRecoveryOnly(t, surfaces, fx, intent)
	pp10Q33Restore(t, fx, markers, firstComplete, firstID)
	q34w2RequirePriorAttestation(t, fx, firstComplete.AttestationPosition)
	return source, firstComplete
}

// q34w2RequirePriorAttestation pins exactly one prior recovery attestation
// (and its completion) on the AC chain: the composition premise.
func q34w2RequirePriorAttestation(t *testing.T, fx *pp10ContinuityFixture, position uint64) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	attestations, completions := 0, 0
	for i := range chain {
		if chain[i].Kind == authority.KindRecoveryAttestation && chain[i].Position == position {
			attestations++
		}
		if chain[i].Kind == authority.KindRecoveryComplete {
			var completion authority.RecoveryCompletePayload
			if json.Unmarshal(chain[i].Payload, &completion) == nil && completion.AttestationPosition == position {
				completions++
			}
		}
	}
	if attestations != 1 || completions != 1 {
		t.Fatalf("prior attestation composition: attestations=%d completions=%d at position %d, want 1/1", attestations, completions, position)
	}
}

// q34w2ClosedAuditSweep asserts the per-refusal audit contract on all four
// surfaces: each closed read is the exact sanitized 503 with zero allow
// delta and exactly one new durable unknown refusal (drillRequireClosedRelease).
func q34w2ClosedAuditSweep(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) {
	t.Helper()
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
}

// q34w2CountKindIntent counts chain records of one kind carrying an intent id.
func q34w2CountKindIntent(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind, intentID string) int {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := range chain {
		if chain[i].Kind != kind {
			continue
		}
		var p authority.TransitionPayload
		if json.Unmarshal(chain[i].Payload, &p) == nil && p.IntentID == intentID {
			n++
		}
	}
	return n
}

// q34w2CountKind counts chain records of one kind regardless of payload.
func q34w2CountKind(t *testing.T, fx *pp10ContinuityFixture, kind authority.Kind) int {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := range chain {
		if chain[i].Kind == kind {
			n++
		}
	}
	return n
}

// q34w2OmissionStep is the exact prior-omission disposition both the
// unexpected-projected and prepared-resume arms replay first.
func q34w2OmissionStep(t *testing.T, fx *pp10ContinuityFixture, source authority.Record, id string, index uint64, predecessor string) recovery.StepPlan {
	t.Helper()
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	return recovery.StepPlan{ID: id, Index: index, Predecessor: predecessor, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
}

// q34w2ArmStepFault arms a one-shot StepFault at boundary and returns the disarm.
func q34w2ArmStepFault(t *testing.T, boundary string) func() {
	t.Helper()
	fired := false
	recovery.StepFault = func(at string) bool {
		if at == boundary && !fired {
			fired = true
			return true
		}
		return false
	}
	t.Cleanup(func() { recovery.StepFault = nil })
	return func() { recovery.StepFault = nil }
}

// TestPP10Q34W2LaterEpochPriorAttestationNative (Q-34.1/.3/.4): the
// later-epoch remap that is not provably narrowing refuses on a
// prior-attestation image, never auto-resolves or forwards, and every
// closed surface ledgers exactly one unknown refusal with zero allows.
// The canonical body is pp10LaterEpochRefusal, minus its pp10AllSurfaces
// re-mint: that mint issues ordinary writes, which a gate-closed restored
// image correctly refuses, so the pre-minted surfaces are used as-is.
func TestPP10Q34W2LaterEpochPriorAttestationNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	_, firstComplete := q34w2PriorAttestation(t, surfaces, fx, "q34w2-later-prior-omitted")
	allowBase := fx.counts().Allow
	m := pp10SurfaceByID(t, surfaces, "M")
	mAllowBase := pp10SurfaceAllows(t, fx, m)
	var matter string
	var epoch float64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text,coalesce(protected_membership_epoch::float8,-1) FROM projects WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1).Scan(&matter, &epoch); err != nil {
		t.Fatal(err)
	}
	intentID := "q34w2-later-epoch-remap"
	tr := authority.TransitionPayload{Kind: "epoch_advance", SubKind: "remap", GrantTable: "projects", GrantID: fx.http.e.p1, ProjectID: fx.http.e.p1, MatterID: fx.http.otherMatter, ActorID: fx.http.e.users["erin"], Applied: replayJSON(t, struct {
		MatterID string  `json:"matter_id"`
		Epoch    float64 `json:"protected_membership_epoch"`
	}{matter, epoch})}
	pp10AppendIntentOnly(t, fx, intentID, tr)
	// Disposable fixture only: advance the epoch directly, bypassing the
	// trigger that neutralizes plain counter writes, so the recorded
	// before-image no longer matches (later epoch transition, §13 Q-26(d)).
	dtx, derr := fx.http.e.st.DB.Begin(fx.http.ctx)
	if derr != nil {
		t.Fatal(derr)
	}
	if _, derr = dtx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); derr != nil {
		_ = dtx.Rollback(context.Background())
		t.Fatal(derr)
	}
	if _, derr = dtx.Exec(fx.http.ctx, `UPDATE projects SET protected_membership_epoch=protected_membership_epoch+1 WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1); derr != nil {
		_ = dtx.Rollback(context.Background())
		t.Fatal(derr)
	}
	if derr = dtx.Commit(fx.http.ctx); derr != nil {
		t.Fatal(derr)
	}
	q34w2ClosedAuditSweep(t, fx, surfaces)
	if fx.counts().Allow != allowBase || pp10SurfaceAllows(t, fx, m) != mAllowBase {
		t.Fatal("Q-34 later-epoch arm committed an allow on the prior-attestation image")
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range head.UnresolvedIntents {
		if id == intentID {
			found = true
		}
	}
	if !found {
		t.Fatal("Q-34 later-epoch intent was auto-resolved on the prior-attestation image")
	}
	if n := q34w2CountKindIntent(t, fx, authority.KindEpochAdvance, intentID); n != 0 {
		t.Fatalf("Q-34 later-epoch remap forwarded %d epoch records, want 0", n)
	}
	q34w2RequirePriorAttestation(t, fx, firstComplete.AttestationPosition)
}

// TestPP10Q34W2WideningRestoredPriorAttestationNative (Q-34.2/.3/.4):
// a widening Phase-1 retry whose committed grant provenance is absent from
// the restored image is never forwarded, even when that image carries a
// prior recovery attestation; all surfaces stay closed with per-refusal
// audit. The widening approval is seeded on the open post-first-recovery
// gate (its ordinary writes cannot run on a gate-closed restored image),
// then both the widening grant image and the first recovery's local
// receipts are rolled back, leaving intent + prior attestation on the AC
// only. The seed/restore body mirrors pp10WideningPhase1Retry(restored)
// with the pre-minted surfaces.
func TestPP10Q34W2WideningRestoredPriorAttestationNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	m := pp10SurfaceByID(t, surfaces, "M")
	_, markers, firstComplete, firstID := q34w2FirstRecoveryOnly(t, surfaces, fx, "q34w2-widen-restored-prior-omitted")
	req := fx.http.propose(t)
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	mAllowBase := pp10SurfaceAllows(t, fx, m)
	approveBase := q34w2CountKind(t, fx, authority.KindApprove)
	path, body := approveMembershipRequest(req)
	oldFault := records.TransitionFault
	records.TransitionFault = func(phase int) bool { return phase == 1 }
	resp := fx.http.send(fx.http.ctx, "erin", http.MethodPost, path, body)
	records.TransitionFault = oldFault
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("Phase-1 widening interruption status=%d", resp.Code)
	}
	var intentID, grantID string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT intent_id FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2`, fx.http.e.tenant, req.ID).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	// Restore the widening grant image, then the prior-attestation image.
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM synthetic_authority_pending WHERE tenant_id=$1 AND intent_id=$2`, []any{fx.http.e.tenant, intentID}},
		{`DELETE FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id=$2`, []any{fx.http.e.tenant, grantID}},
		{`DELETE FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, []any{fx.http.e.tenant, grantID}},
		{`UPDATE synthetic_authority_position SET position=$2,acked_position=$3,acked_digest=$4,completion_root=$5 WHERE tenant_id=$1`, []any{fx.http.e.tenant, position, acked, digest, root}},
	} {
		if _, err = tx.Exec(fx.http.ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	pp10Q33Restore(t, fx, markers, firstComplete, firstID)
	q34w2RequirePriorAttestation(t, fx, firstComplete.AttestationPosition)
	// Baseline after both rollbacks: the restore deletes the widening
	// grant's own audit rows, so the pre-seed total cannot be compared.
	allowBase := fx.counts().Allow
	first := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusServiceUnavailable)
	if first != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, m) != mAllowBase {
		t.Fatal("restored widening retry refusal leaked bytes or allow")
	}
	q34w2ClosedAuditSweep(t, fx, surfaces)
	if fx.counts().Allow != allowBase {
		t.Fatal("Q-34 restored widening arm committed an allow")
	}
	if n := q34w2CountKind(t, fx, authority.KindApprove); n != approveBase {
		t.Fatalf("Q-34 restored widening forwarded an approve: count %d, want unchanged %d", n, approveBase)
	}
	if n := q34w2CountKindIntent(t, fx, authority.KindApprove, intentID); n != 0 {
		t.Fatalf("Q-34 restored widening forwarded %d approves for its intent, want 0", n)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range head.UnresolvedIntents {
		if id == intentID {
			found = true
		}
	}
	if !found {
		t.Fatal("Q-34 restored widening intent was resolved under repeated recovery")
	}
}

// TestPP10Q34W2WideningSameImagePriorAttestationNative (Q-34.2): the
// same-image arm of the widening retry forwards exactly the original
// committed provenance (one approve) after a repeated recovery has
// completed over the prior attestation, and every surface then serves
// its exact protected output. The second recovery must complete first:
// inside the repeated-recovery gap a widening intent has no committed
// provenance to forward (the restored arm above), while on the reopened
// same granted image the exact Phase-1 provenance resolves. The body
// mirrors pp10WideningPhase1Retry(false) with the pre-minted surfaces, so
// the forwarded count is exactly the widening intent's one approve (the
// helper re-mints four surface grants, whose approves would pollute it).
func TestPP10Q34W2WideningSameImagePriorAttestationNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, firstComplete := q34w2PriorAttestation(t, surfaces, fx, "q34w2-widen-same-prior-omitted")
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical := pp10Q33GapAttestation(t, cap, firstComplete.AttestationPosition)
	if historical == nil {
		t.Fatal("prior attestation missing from repeated-recovery gap")
	}
	step := q34w2OmissionStep(t, fx, source, "q34w2-widen-same-replay-omission", 0, "")
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("exact prior omission disposition: %v", err)
	}
	if err := svc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, historical.Position); err != nil {
		t.Fatalf("historical bridge over prior attestation: %v", err)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	m := pp10SurfaceByID(t, surfaces, "M")
	req := fx.http.propose(t)
	mAllowBase := pp10SurfaceAllows(t, fx, m)
	approveBase := q34w2CountKind(t, fx, authority.KindApprove)
	path, body := approveMembershipRequest(req)
	oldFault := records.TransitionFault
	records.TransitionFault = func(phase int) bool { return phase == 1 }
	resp := fx.http.send(fx.http.ctx, "erin", http.MethodPost, path, body)
	records.TransitionFault = oldFault
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("Phase-1 widening interruption status=%d", resp.Code)
	}
	var intentID string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT intent_id FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	// Same granted image: Phase 1 committed, so the first read refuses
	// sanitized while the gate forwards the exact original provenance.
	first := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusServiceUnavailable)
	if first != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, m) != mAllowBase {
		t.Fatal("same-image widening first refusal leaked bytes or allow")
	}
	if n := q34w2CountKindIntent(t, fx, authority.KindApprove, intentID); n != 1 {
		t.Fatalf("same granted image forwarded %d approves for the widening intent, want exactly 1", n)
	}
	if n := q34w2CountKind(t, fx, authority.KindApprove); n != approveBase+1 {
		t.Fatalf("Q-34 same-image widening approve count %d, want exactly one new (%d)", n, approveBase+1)
	}
	body = fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusOK)
	if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" || pp10SurfaceAllows(t, fx, m) != mAllowBase+1 {
		t.Fatal("same-image original grant did not yield one exact allow")
	}
	q34w2RequirePriorAttestation(t, fx, firstComplete.AttestationPosition)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

// TestPP10Q34W2UnexpectedProjectedPriorAttestationNative (Q-34.3/.4; the
// native analogue of the E-34 physical row): under repeated recovery, an
// unexpected projected-state change after the exact omission disposition
// refuses the historical bridge at the product validator, appends no
// bridge prepare, changes no observed state, and closes every surface
// with exactly one audited refusal and zero allows.
func TestPP10Q34W2UnexpectedProjectedPriorAttestationNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, firstComplete := q34w2PriorAttestation(t, surfaces, fx, "q34w2-unexpected-prior-omitted")
	svc, rid, _, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical := pp10Q33GapAttestation(t, cap, firstComplete.AttestationPosition)
	if historical == nil {
		t.Fatal("prior attestation missing from repeated-recovery gap")
	}
	step := q34w2OmissionStep(t, fx, source, "q34w2-unexpected-replay-omission", 0, "")
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("exact prior omission disposition: %v", err)
	}
	govBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.exec(t, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["bob"])
	govAfter, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil || govAfter == govBefore {
		t.Fatalf("projected-state change missing: %v", err)
	}
	allowBase := fx.counts().Allow
	m := pp10SurfaceByID(t, surfaces, "M")
	before := pp10DelayedState(t, fx, m.Grant)
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	stepsBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1`, fx.http.e.tenant)
	err = svc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, historical.Position)
	if err == nil || !strings.Contains(err.Error(), "historical post-state differs from the current projected image") {
		t.Fatalf("ambiguous historical image refused at wrong boundary: %v", err)
	}
	after := pp10DelayedState(t, fx, m.Grant)
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if before != after || !reflect.DeepEqual(headBefore, headAfter) || stepsBefore != pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1`, fx.http.e.tenant) {
		t.Fatal("refused historical replay changed observed state")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	refusedStepID := fmt.Sprintf("historical-bridge-%020d", historical.Position)
	for i := range chain {
		if chain[i].Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(chain[i].Payload, &p) == nil && p.RecoveryID == rid && p.StepID == refusedStepID {
			t.Fatal("refused bridge nevertheless appended its prepare")
		}
	}
	q34w2ClosedAuditSweep(t, fx, surfaces)
	if fx.counts().Allow != allowBase {
		t.Fatal("unexpected projected state committed an allow")
	}
	q34w2RequirePriorAttestation(t, fx, firstComplete.AttestationPosition)
}

// TestPP10Q34W2PreparedResumesPriorAttestationNative (Q-34.4): under
// repeated recovery, a crash after the prepare ACK of the ordinary
// omission step and, separately, of the historical bridge each resume
// the exact prepared plan on retry (one bridge prepare, prepared index
// and predecessor); the recovery then attests, completes and reopens.
func TestPP10Q34W2PreparedResumesPriorAttestationNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, firstComplete := q34w2PriorAttestation(t, surfaces, fx, "q34w2-prepared-prior-omitted")
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical := pp10Q33GapAttestation(t, cap, firstComplete.AttestationPosition)
	if historical == nil {
		t.Fatal("prior attestation missing from repeated-recovery gap")
	}
	step := q34w2OmissionStep(t, fx, source, "q34w2-prepared-replay-omission", 0, "")
	disarm := q34w2ArmStepFault(t, recovery.StepBoundaryPrepareAck)
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil {
		t.Fatal("omission step unexpectedly survived the injected prepare-ACK crash")
	}
	disarm()
	q34w2ClosedAuditSweep(t, fx, surfaces)
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("prepared omission step did not resume its exact plan: %v", err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)

	disarm = q34w2ArmStepFault(t, recovery.StepBoundaryPrepareAck)
	if err := svc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, historical.Position); err == nil {
		t.Fatal("historical bridge unexpectedly survived the injected prepare-ACK crash")
	}
	disarm()
	q34w2ClosedAuditSweep(t, fx, surfaces)
	if err := svc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, historical.Position); err != nil {
		t.Fatalf("prepared bridge did not resume its exact plan: %v", err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	stepID := fmt.Sprintf("historical-bridge-%020d", historical.Position)
	bridges := 0
	for i := range chain {
		if chain[i].Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(chain[i].Payload, &p) != nil || p.RecoveryID != rid || p.StepID != stepID {
			continue
		}
		bridges++
		if p.StepIndex != 1 {
			t.Fatalf("resumed bridge plan has index %d, want the prepared 1", p.StepIndex)
		}
		if p.Predecessor != step.ID {
			t.Fatalf("resumed bridge plan predecessor %q, want %q", p.Predecessor, step.ID)
		}
	}
	if bridges != 1 {
		t.Fatalf("prepared bridge retry appended %d bridge prepares, want exactly 1", bridges)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}
