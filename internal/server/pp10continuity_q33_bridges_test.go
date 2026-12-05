//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-33 historical-bridge breadth regressions: same-owner prepared-retry
// reuse, local-receipt-versus-bridge selection, multi-anchor supersession
// with orphan-bridge and receipt-tamper controls. These complete the
// checkpointed Q-33 slice (q33-controller-checkpoint.json) beyond its
// PARTIAL first positive vertical.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/records"
)

const pp10Q33AbsentGrant = "11111111-1111-4111-8111-111111111111"

// pp10Q33FirstRecovery completes one recovery whose gap is a single omitted
// approval, mirroring the Q-33 row's first-recovery shape, and returns the
// source record, the pre-attestation image markers and the completion tuple.
func pp10Q33FirstRecovery(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, intent string) (authority.Record, [4]any, authority.RecoveryCompletePayload, *recovery.Capture, string) {
	t.Helper()
	source := replayAppendTransition(t, fx, intent, "approve", pp10Q33AbsentGrant)
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	step := recovery.StepPlan{ID: intent + "-step", Index: 0, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("first recovery omitted-source disposition: %v", err)
	}
	if tag, aerr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, source.Position-1); aerr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("first cursor advance to the gap end: err=%v rows=%d", aerr, tag.RowsAffected())
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	complete := pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	return source, [4]any{position, acked, digest, root}, complete, cap, rid
}

// pp10Q33Restore removes one completed recovery's local S6 receipt, step and
// audit rows and rolls the projected image back to the given markers, the
// same in-process restore surrogate the Q-33 row uses.
func pp10Q33Restore(t *testing.T, fx *pp10ContinuityFixture, markers [4]any, complete authority.RecoveryCompletePayload, recoveryID string) {
	t.Helper()
	position, _ := markers[0].(uint64)
	acked, _ := markers[1].(uint64)
	digest, _ := markers[2].([]byte)
	root, _ := markers[3].([]byte)
	pp10RestoreGrantAndCursor(t, fx, "", "", position, acked, digest, root)
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, []any{fx.http.e.tenant, recoveryID}},
		{`DELETE FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, []any{fx.http.e.tenant, complete.AttestationPosition}},
		{`DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2`, []any{fx.http.e.tenant, complete.AuditID}},
		{`DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='attestation' AND detail_digest=$2`, []any{fx.http.e.tenant, complete.AttestationDigest[:]}},
	} {
		if _, err := tx.Exec(fx.http.ctx, q.sql, q.args...); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("restore prior recovery local receipt/audit: %v", err)
		}
	}
	if err := tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
}

func pp10Q33GapAttestation(t *testing.T, cap *recovery.Capture, position uint64) *authority.Record {
	t.Helper()
	for i := range cap.Gap {
		if cap.Gap[i].Kind == authority.KindRecoveryAttestation && cap.Gap[i].Position == position {
			rec := cap.Gap[i]
			return &rec
		}
	}
	return nil
}

// TestPP10Q33SameOwnerPreparedRetryNative: a crash between the historical
// bridge prepare and its progress must not wedge the retry. The retry has to
// reuse the exact already-prepared plan (index, predecessor and cursor are
// AC facts); deriving a fresh index can never match the prepared payload.
func TestPP10Q33SameOwnerPreparedRetryNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, markers, firstComplete, _, _ := pp10Q33FirstRecovery(t, fx, surfaces, "q33-retry-prior-omitted")
	pp10Q33Restore(t, fx, markers, firstComplete, "q33-retry-prior-omitted-recovery")
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical := pp10Q33GapAttestation(t, secondCap, firstComplete.AttestationPosition)
	if historical == nil {
		t.Fatal("Q-33 prior recovery attestation absent from repeated-recovery gap")
	}
	secondBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	firstNoOp := recovery.StepPlan{ID: "q33-retry-replay-prior-omission", Index: 0, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstNoOp); err != nil {
		t.Fatalf("Q-33 exact prior source disposition: %v", err)
	}
	// Crash after the prepare append, before the durable receipt/progress.
	fired := false
	recovery.StepFault = func(boundary string) bool {
		if boundary == recovery.StepBoundaryPrepareAck && !fired {
			fired = true
			return true
		}
		return false
	}
	t.Cleanup(func() { recovery.StepFault = nil })
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical.Position); err == nil {
		t.Fatal("Q-33 first ReplayHistorical unexpectedly survived the injected prepare-ACK crash")
	}
	// The retry must reuse the exact prepared plan, not derive a new index.
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical.Position); err != nil {
		t.Fatalf("Q-33 same-owner prepared retry did not reuse the exact plan: %v", err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	stepID := fmt.Sprintf("historical-bridge-%020d", historical.Position)
	bridges := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) != nil || p.RecoveryID != secondID || p.StepID != stepID {
			continue
		}
		bridges++
		if p.StepIndex != 1 {
			t.Fatalf("Q-33 reused bridge plan has index %d, want the prepared 1", p.StepIndex)
		}
		if p.Predecessor != firstNoOp.ID {
			t.Fatalf("Q-33 reused bridge plan predecessor %q, want %q", p.Predecessor, firstNoOp.ID)
		}
	}
	if bridges != 1 {
		t.Fatalf("Q-33 prepared retry appended %d bridge prepares, want exactly 1", bridges)
	}
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

// TestPP10Q33LocalReceiptSelectionNative: a prior completion whose local S6
// receipt is present must NOT be bridged, so unrelated later governing
// changes that legitimately move the projected digest cannot wedge every
// later recovery. The bridge equality requirement belongs only to
// receipt-absent completions.
func TestPP10Q33LocalReceiptSelectionNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	_, _, firstComplete, _, _ := pp10Q33FirstRecovery(t, fx, surfaces, "q33-local-prior-omitted")
	// Unrelated later governing change: a recorded disable narrowing on bob
	// (a project member who reads no protected surface) moves the projected
	// digest away from recovery 1's historical post-state.
	fx.http.exec(t, `GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery`)
	narrowing := pp10AppendNarrowingSource(t, fx, "disable", fx.http.e.users["bob"], "")
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, surfaces)
	// Refusal control: bridging a completion that already has a local S6
	// receipt must be refused with the exact reason.
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstComplete.AttestationPosition); err == nil || !strings.Contains(err.Error(), "already has a local S6 receipt") {
		t.Fatalf("Q-33 ReplayHistorical over a locally present receipt must refuse exactly: %v", err)
	}
	step := pp10NarrowingReplayStep(t, fx, "disable", fx.http.e.users["bob"], "", "q33-local-disable-replay", "", 0, narrowing.Position)
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, step); err != nil {
		t.Fatalf("Q-33 unrelated-change narrowing replay: %v", err)
	}
	var disabled bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["bob"]).Scan(&disabled); err != nil || !disabled {
		t.Fatalf("Q-33 unrelated disable did not apply its exact after-state: %v", err)
	}
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q-33 attestation with a locally-receipted prior completion and a moved digest: %v", err)
	}
	// The new attestation must carry no bridge entries: recovery 1's
	// completion is bound by its own local S6 receipt.
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	attestations := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindRecoveryAttestation {
			continue
		}
		var p authority.RecoveryAttestationPayload
		if json.Unmarshal(rec.Payload, &p) != nil || p.RecoveryID != secondID {
			continue
		}
		attestations++
		if len(p.CompletionProvenance) != 0 {
			t.Fatal("Q-33 attestation bridged a completion whose local receipt is present")
		}
	}
	if attestations != 1 {
		t.Fatalf("Q-33 expected exactly one attestation for the second recovery, found %d", attestations)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q-33 completion over a locally-receipted prior recovery: %v", err)
	}
	pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

// TestPP10Q33MultiAnchorSupersessionNative: when multiple historical
// completions have absent local receipts, one later committed bridge must
// supersede all of them; an orphan bridge (its anchoring receipt removed)
// must not open C8, and a tampered receipt must be refused.
func TestPP10Q33MultiAnchorSupersessionNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, markers, firstComplete, _, _ := pp10Q33FirstRecovery(t, fx, surfaces, "q33-multi-prior-omitted")
	// Second recovery over the restored image bridges the first completion.
	pp10Q33Restore(t, fx, markers, firstComplete, "q33-multi-prior-omitted-recovery")
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical1 := pp10Q33GapAttestation(t, secondCap, firstComplete.AttestationPosition)
	if historical1 == nil {
		t.Fatal("Q-33 first prior attestation absent from second-recovery gap")
	}
	secondBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	firstNoOp := recovery.StepPlan{ID: "q33-multi-replay-prior-omission", Index: 0, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstNoOp); err != nil {
		t.Fatalf("Q-33 second recovery prior disposition: %v", err)
	}
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical1.Position); err != nil {
		t.Fatalf("Q-33 second recovery historical bridge: %v", err)
	}
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	secondComplete := pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	// Remove BOTH anchors' local receipts with a second restore; the third
	// recovery's single bridge must supersede both absent anchors.
	pp10Q33Restore(t, fx, markers, secondComplete, secondID)
	thirdSvc, thirdID, _, thirdCap, _ := pp10RecoverySetup(t, fx, surfaces)
	h1 := pp10Q33GapAttestation(t, thirdCap, firstComplete.AttestationPosition)
	h2 := pp10Q33GapAttestation(t, thirdCap, secondComplete.AttestationPosition)
	if h1 == nil || h2 == nil {
		t.Fatal("Q-33 both prior attestations must appear in the third-recovery gap")
	}
	thirdBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	thirdNoOp := recovery.StepPlan{ID: "q33-multi-third-replay-omission", Index: 0, Operation: "no_op", BeforeDigest: thirdBefore, AfterDigest: thirdBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := thirdSvc.Step(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, thirdNoOp); err != nil {
		t.Fatalf("Q-33 third recovery prior disposition: %v", err)
	}
	if err := thirdSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, h1.Position); err != nil {
		t.Fatalf("Q-33 third recovery bridge over the first anchor: %v", err)
	}
	if err := thirdSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, h2.Position); err != nil {
		t.Fatalf("Q-33 third recovery bridge over the second anchor: %v", err)
	}
	if err := thirdSvc.Attest(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.Generation); err != nil {
		t.Fatal(err)
	}
	if err := thirdSvc.Complete(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.Generation); err != nil {
		t.Fatal(err)
	}
	thirdComplete := pp10AssertCompletedRecovery(t, fx, thirdID, thirdCap.Generation, thirdCap.Gap)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	// ORPHAN control: removing the current anchoring receipt turns the
	// superseding bridge into an orphan; C8 must close until a committed
	// receipt (or a further superseding bridge) covers the completions again.
	var recordDigest, receiptDigest, completionRoot, completionPayload []byte
	var auditID int64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT record_digest,receipt_digest,audit_id,completion_root,completion_payload FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, thirdComplete.AttestationPosition).Scan(&recordDigest, &receiptDigest, &auditID, &completionRoot, &completionPayload); err != nil {
		t.Fatal(err)
	}
	if err := pp10Q33FixtureExec(t, fx, `DELETE FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, thirdComplete.AttestationPosition); err != nil {
		t.Fatal(err)
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := pp10Q33FixtureExec(t, fx, `INSERT INTO synthetic_control_acknowledgments(tenant_id,kind,position,record_digest,receipt_digest,audit_id,completion_root,completion_payload) VALUES($1,'recovery_attestation',$2,$3,$4,$5,$6,$7)`, fx.http.e.tenant, thirdComplete.AttestationPosition, recordDigest, receiptDigest, auditID, completionRoot, completionPayload); err != nil {
		t.Fatal(err)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	// TAMPER control: a receipt whose digest no longer binds the chain's
	// completion tuple must be refused, never silently credited.
	if err := pp10Q33FixtureExec(t, fx, `UPDATE synthetic_control_acknowledgments SET receipt_digest=$3 WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, thirdComplete.AttestationPosition, []byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}); err != nil {
		t.Fatal(err)
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := pp10Q33FixtureExec(t, fx, `UPDATE synthetic_control_acknowledgments SET receipt_digest=$3 WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, thirdComplete.AttestationPosition, receiptDigest); err != nil {
		t.Fatal(err)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

// pp10Q33FixtureExec applies fixture-local control SQL through the same
// restore-surrogate trigger bypass the Q-33 row uses; the product's
// immutability triggers remain in force for every real writer.
func pp10Q33FixtureExec(t *testing.T, fx *pp10ContinuityFixture, sql string, args ...any) error {
	t.Helper()
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = tx.Rollback(context.Background())
		return err
	}
	if _, err := tx.Exec(fx.http.ctx, sql, args...); err != nil {
		_ = tx.Rollback(context.Background())
		return err
	}
	return tx.Commit(fx.http.ctx)
}

// TestPP10Q33BridgeCurrentStateRefusalNative: a bridged completion whose
// receipt is absent must still prove the EXACT current projected post-state.
// After an acknowledged narrowing replay moves the governing digest, the
// remaining absent anchor's bridge must refuse rather than credit a stale
// post-state, and no bridge prepare may be appended for it.
func TestPP10Q33BridgeCurrentStateRefusalNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	source, markers, firstComplete, _, _ := pp10Q33FirstRecovery(t, fx, surfaces, "q33-state-prior-omitted")
	pp10Q33Restore(t, fx, markers, firstComplete, "q33-state-prior-omitted-recovery")
	// Second recovery bridges the first anchor and completes (the row flow).
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical1 := pp10Q33GapAttestation(t, secondCap, firstComplete.AttestationPosition)
	if historical1 == nil {
		t.Fatal("Q-33 first prior attestation absent from second-recovery gap")
	}
	secondBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	firstNoOp := recovery.StepPlan{ID: "q33-state-replay-prior-omission", Index: 0, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstNoOp); err != nil {
		t.Fatalf("Q-33 second recovery prior disposition: %v", err)
	}
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical1.Position); err != nil {
		t.Fatalf("Q-33 second recovery historical bridge: %v", err)
	}
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatal(err)
	}
	secondComplete := pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	// Both anchors' local receipts are absent again; a recorded disable
	// narrowing enters the third recovery's gap.
	pp10Q33Restore(t, fx, markers, secondComplete, secondID)
	fx.http.exec(t, `GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery`)
	narrowing := pp10AppendNarrowingSource(t, fx, "disable", fx.http.e.users["bob"], "")
	thirdSvc, thirdID, _, thirdCap, _ := pp10RecoverySetup(t, fx, surfaces)
	h1 := pp10Q33GapAttestation(t, thirdCap, firstComplete.AttestationPosition)
	h2 := pp10Q33GapAttestation(t, thirdCap, secondComplete.AttestationPosition)
	if h1 == nil || h2 == nil {
		t.Fatal("Q-33 both prior attestations must appear in the third-recovery gap")
	}
	thirdBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	thirdNoOp := recovery.StepPlan{ID: "q33-state-third-replay-omission", Index: 0, Operation: "no_op", BeforeDigest: thirdBefore, AfterDigest: thirdBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := thirdSvc.Step(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, thirdNoOp); err != nil {
		t.Fatalf("Q-33 third recovery prior disposition: %v", err)
	}
	if err := thirdSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, h1.Position); err != nil {
		t.Fatalf("Q-33 third recovery bridge over the first anchor: %v", err)
	}
	// Consume the second anchor's position exactly as its bridge would (the
	// fixture-side cursor surrogate the Q-33 row itself uses) so the recorded
	// narrowing's replay can apply its acknowledged after-state.
	if tag, aerr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, h2.Position, h2.Position-1); aerr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Q-33 second-anchor cursor consumption: err=%v rows=%d", aerr, tag.RowsAffected())
	}
	firstBridgeStepID := fmt.Sprintf("historical-bridge-%020d", h1.Position)
	narrowingStep := pp10NarrowingReplayStep(t, fx, "disable", fx.http.e.users["bob"], "", "q33-state-disable-replay", firstBridgeStepID, 2, narrowing.Position)
	if err := thirdSvc.Step(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, narrowingStep); err != nil {
		t.Fatalf("Q-33 acknowledged narrowing replay: %v", err)
	}
	var disabled bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["bob"]).Scan(&disabled); err != nil || !disabled {
		t.Fatalf("Q-33 narrowing did not apply its exact after-state: %v", err)
	}
	// The remaining absent anchor's bridge must refuse: its historical
	// post-state no longer equals the current projected image.
	if err := thirdSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, thirdID, thirdCap.FenceID, h2.Position); err == nil || !strings.Contains(err.Error(), "historical post-state differs from the current projected image") {
		t.Fatalf("Q-33 bridge over a diverged current image must refuse exactly: %v", err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	refusedStepID := fmt.Sprintf("historical-bridge-%020d", h2.Position)
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == thirdID && p.StepID == refusedStepID {
			t.Fatal("Q-33 refused bridge nevertheless appended its prepare")
		}
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
}
