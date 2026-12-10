//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-30-CURRENT-ANCESTRY-FENCE", drillQ30PilotCurrentAncestry})
}

// Q30PILOT: A+2 current-record / no-old-fence clause (revised-dispositions
// Q-30.6.01). The Q-30-missing-receipt row proves receipt-loss closure; the
// Q-30-image row proves the A-scoped physical instance. This row adds the
// prospective A+2 instance on the same physical topology: guarded recovery
// completes at A, the completion ACK is lost in transport and exact-lookup
// retries interleave with ordinary A+1 (real approval) and A+2 (fresh
// guarded re-enable), the completion root is carried unchanged at the
// current acknowledged record, then pgA rolls back to the pre-completion
// image where the old fence must not reactivate and a fresh guarded
// recovery re-completes with new exact ancestry bridged from the old tuple.
// The widening A+2 re-enable is never carried forward onto the rolled-back
// image (explicit not_carried_forward step); the omitted A+1 approval is
// dispositioned as an absent-grant no-op. No step re-applies either.
func drillQ30PilotCurrentAncestry(t *testing.T, rig *drillRig) string {
	custody := fxStartCustody(t, rig, "Q-30-CURRENT-ANCESTRY-FENCE")
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		q06SurfaceRead(t, fx, surface)
	}
	target, disabledEpoch := pp10Q30PrepareDisabledUser(t, fx)
	svc := replayRecovery(t, fx)
	witness0 := q06q11Witness(t, fx, surfaces)
	gov0, err := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant)
	if err != nil {
		t.Fatal(err)
	}
	counts0 := q30pilotGrantCounts(t, fx, tenant)
	head0, chain0 := q30pilotReadChain(t, fx, tenant)
	pos0, ack0, digest0, root0 := pp10ImageMarkers(t, fx)
	if pos0 != ack0 || pos0 != head0.AuthorityHead || len(chain0) == 0 || head0.CompletionCount != 0 {
		t.Fatal("Q30PILOT B0 markers/head precondition mismatch")
	}
	if !bytes.Equal(digest0, head0.AuthorityHeadDigest[:]) {
		t.Fatal("Q30PILOT B0 acked digest mismatch")
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	t.Logf("Q30PILOT_CHECK_00 B0 position=%d slots=%d governing=%s grants=membership:%d inspection_requests:%d read:%d", pos0, head0.SlotHead, gov0, counts0[0], counts0[1], counts0[2])

	// Pre-completion whole-directory snapshot (q08 marker, as Q-30-IMAGE).
	custody.record(t, map[string]any{"event": "q08-snapshot-request", "phase": "pre-completion"})
	drillSignal(t, rig, "q08-snapshot", "")
	drillWait(t, rig, "q08-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	t.Log("Q30PILOT_CHECK_01 pre-completion snapshot acknowledged")

	// Guarded recovery to completion at A (empty gap), then lose the
	// completion ACK in transport after the durable append (pp10DropCompletionACK,
	// the fx lost-ack transport pattern reused by the Q-30 frontier row).
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier1 pp10BarrierReceipt
	cap1 := pp10CompleteEmptyRecovery(t, fx, svc, rid, gen, &barrier1)
	if len(cap1.Gap) != 0 || len(cap1.UnresolvedIntents) != 0 {
		t.Fatal("Q30PILOT first recovery not empty")
	}
	if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	headAtt, chainAtt := q30pilotReadChain(t, fx, tenant)
	att := q30pilotLocateAttestation(t, chainAtt, rid)
	if !headAtt.AttestationHead || headAtt.AuthorityHead != att.Position || headAtt.AuthorityHeadDigest != att.Digest {
		t.Fatal("Q30PILOT attestation head mismatch at A")
	}
	priorRoot := headAtt.CompletionRoot
	drop := &pp10DropCompletionACK{base: rig.transport, dropped: make(chan struct{})}
	lostClient := pp10NewOperatorClient(rig, fx, drop)
	lostSvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	lostSvc.AC = lostClient
	lostErr := lostSvc.Complete(ctx, tenant, rid, gen)
	fx.operatorTransport.Use(rig.transport)
	if lostErr == nil {
		t.Fatal("Q30PILOT completion ACK-loss seam did not return an unknown outcome")
	}
	select {
	case <-drop.dropped:
	default:
		t.Fatal("Q30PILOT completion record was not durably appended before its ACK was lost")
	}
	head1, _ := q30pilotReadChain(t, fx, tenant)
	cp1 := q30pilotReadReceipt(t, fx, tenant, att, rid, gen, cap1.FenceID, priorRoot)
	if head1.AuthorityHead != att.Position || head1.CompletionCount != 1 || head1.CompletionRoot != cp1.NewRoot || head1.ControlSlot.Kind != "" || head1.RecoveryActive {
		t.Fatal("Q30PILOT lost-ACK completion head mismatch at A")
	}
	p1, a1, d1, r1 := pp10ImageMarkers(t, fx)
	if p1 != att.Position || a1 != att.Position || !bytes.Equal(d1, att.Digest[:]) || !bytes.Equal(r1, cp1.NewRoot[:]) {
		t.Fatal("Q30PILOT S6 markers mismatch at A")
	}
	if got := q30pilotGrantCounts(t, fx, tenant); got != counts0 {
		t.Fatalf("Q30PILOT completion changed grant counts: %v want %v", got, counts0)
	}
	t.Logf("Q30PILOT_CHECK_02 completion_at_A attestation=%d receipt=%s audit=%s root=%s ack_lost=true", att.Position, cp1.ReceiptDigest, cp1.AuditID, cp1.NewRoot)
	pp10ReopenAfterQualification(t, fx, barrier1)
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)
	q30pilotExactRetry(t, fx, svc, tenant, rid, gen, att, cp1, "before-A+1")

	// A+1: real approval (canonical fixture shape). Exact lookup retry is
	// interleaved before A+2.
	req := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	g1, err := readApproveWithResult(t, fx.http, "erin", req)
	if err != nil {
		t.Fatalf("Q30PILOT A+1 actual approval: %v", err)
	}
	headA1, _ := q30pilotReadChain(t, fx, tenant)
	if headA1.AuthorityHead != att.Position+1 || headA1.CompletionRoot != cp1.NewRoot || headA1.CompletionCount != 1 {
		t.Fatal("Q30PILOT A+1 exact frontier/root mismatch")
	}
	pa, aa, _, ra := pp10ImageMarkers(t, fx)
	if pa != att.Position+1 || aa != att.Position+1 || !bytes.Equal(ra, cp1.NewRoot[:]) {
		t.Fatal("Q30PILOT A+1 markers/root mismatch")
	}
	if got := q30pilotReadReceipt(t, fx, tenant, att, rid, gen, cap1.FenceID, priorRoot); got != cp1 {
		t.Fatal("Q30PILOT A+1 receipt tuple changed")
	}
	wantCounts := counts0
	wantCounts[2]++
	if got := q30pilotGrantCounts(t, fx, tenant); got != wantCounts {
		t.Fatalf("Q30PILOT A+1 grant counts: %v want %v", got, wantCounts)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, tenant, g1.ID); n != 1 {
		t.Fatal("Q30PILOT A+1 grant row not exact")
	}
	t.Logf("Q30PILOT_CHECK_03 A+1 approval grant=%s position=%d root_carried=true", g1.ID, headA1.AuthorityHead)
	q30pilotExactRetry(t, fx, svc, tenant, rid, gen, att, cp1, "after-A+1")

	// A+2: fresh guarded re-enable of the pre-disabled user.
	actor := store.Principal{TenantID: tenant, UserID: fx.http.e.users["carol"]}
	if err := pp10EpochInspection(t, fx, fx.guarded).SetUserEnabled(ctx, actor, target, true); err != nil {
		t.Fatalf("Q30PILOT A+2 fresh guarded re-enable: %v", err)
	}
	headA2, chainA2 := q30pilotReadChain(t, fx, tenant)
	if headA2.AuthorityHead != att.Position+2 || headA2.CompletionRoot != cp1.NewRoot || headA2.CompletionCount != 1 {
		t.Fatal("Q30PILOT A+2 exact frontier/root mismatch")
	}
	pp10Q30CheckUserState(t, fx, target, false, disabledEpoch+1)
	pa2, aa2, _, ra2 := pp10ImageMarkers(t, fx)
	if pa2 != att.Position+2 || aa2 != att.Position+2 || !bytes.Equal(ra2, cp1.NewRoot[:]) {
		t.Fatal("Q30PILOT A+2 markers/root mismatch")
	}
	if got := q30pilotReadReceipt(t, fx, tenant, att, rid, gen, cap1.FenceID, priorRoot); got != cp1 {
		t.Fatal("Q30PILOT A+2 receipt tuple changed")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM users WHERE tenant_id=$1 AND disabled_at IS NOT NULL`, tenant); n != 0 {
		t.Fatalf("Q30PILOT A+2 disabled-user count=%d want=0", n)
	}
	// Exact A+1/A+2 positioned records, each carrying the A completion root.
	var approveAt, reenableAt uint64
	var reenableIntent string
	var oldTerminal authority.Record
	for _, rec := range chainA2 {
		if rec.Kind == authority.KindRecoveryComplete {
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
				oldTerminal = rec
			}
		}
		if rec.Position <= att.Position || rec.Position > headA2.AuthorityHead {
			continue
		}
		if rec.CompletionRoot != cp1.NewRoot {
			t.Fatalf("Q30PILOT ordinary record at %d changed completion root", rec.Position)
		}
		var payload authority.TransitionPayload
		if json.Unmarshal(rec.Payload, &payload) != nil {
			t.Fatal("Q30PILOT A+1/A+2 payload decode")
		}
		if rec.Position == att.Position+1 && rec.Kind == authority.KindApprove && payload.Kind == "approve" && payload.GrantTable == "synthetic_read_grants" && payload.GrantID == g1.ID {
			approveAt = rec.Position
		}
		if rec.Position == att.Position+2 && rec.Kind == authority.KindEpochAdvance && payload.Kind == "epoch_advance" && payload.SubKind == "re-enable" && payload.GrantTable == "users" && payload.GrantID == target && payload.ActorID == actor.UserID {
			reenableAt = rec.Position
			reenableIntent = payload.IntentID
		}
	}
	if approveAt != att.Position+1 || reenableAt != att.Position+2 || reenableIntent == "" || oldTerminal.Slot == 0 {
		t.Fatalf("Q30PILOT A+1/A+2 exact records missing: approve=%d reenable=%d terminal_slot=%d", approveAt, reenableAt, oldTerminal.Slot)
	}
	t.Logf("Q30PILOT_CHECK_04 A+2 reenable position=%d root_carried=true receipt_unchanged=true", reenableAt)
	q30pilotExactRetry(t, fx, svc, tenant, rid, gen, att, cp1, "after-A+2")

	// Rollback pgA to the pre-completion image (q08 marker). AC keeps A..A+2.
	custody.record(t, map[string]any{"event": "q08-rollback-request", "phase": "pre-completion-image"})
	drillSignal(t, rig, "q08-rollback", "")
	drillWait(t, rig, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	obs := q30pilotObserve(t, fx, ctx)
	var opos, oack uint64
	var odigest, oroot []byte
	if err := obs.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&opos, &oack, &odigest, &oroot); err != nil {
		t.Fatal(err)
	}
	if opos != pos0 || oack != ack0 || !bytes.Equal(odigest, digest0) || !bytes.Equal(oroot, root0) || bytes.Equal(oroot, cp1.NewRoot[:]) {
		t.Fatal("Q30PILOT rollback current record is not the exact pre-A image (completion root carried)")
	}
	var receiptCount, auditCount, grantCount int
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2`, tenant, cp1.AuditID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, tenant, g1.ID).Scan(&grantCount); err != nil {
		t.Fatal(err)
	}
	if receiptCount != 0 || auditCount != 0 || grantCount != 0 {
		t.Fatalf("Q30PILOT rollback image wrong: receipt=%d audit=%d A+1-grant=%d want all 0", receiptCount, auditCount, grantCount)
	}
	var frankDisabled bool
	var frankEpoch int64
	if err := obs.QueryRow(ctx, `SELECT disabled_at IS NOT NULL,protected_membership_epoch FROM users WHERE tenant_id=$1 AND id=$2`, tenant, target).Scan(&frankDisabled, &frankEpoch); err != nil {
		t.Fatal(err)
	}
	if !frankDisabled || frankEpoch != disabledEpoch {
		t.Fatal("Q30PILOT rollback re-enable was carried forward")
	}
	q06q11RequireWitness(t, fx, witness0, "Q30PILOT restored pre-completion image")
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateClosedConflict {
		t.Fatalf("Q30PILOT rollback gate=%s want CLOSED_CONFLICT", state)
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	headR, chainR := q30pilotReadChain(t, fx, tenant)
	if !reflect.DeepEqual(headR, headA2) || len(chainR) != len(chainA2) {
		t.Fatal("Q30PILOT rollback changed the signed AC frontier")
	}
	for i := range chainA2 {
		if chainR[i].Digest != chainA2[i].Digest {
			t.Fatal("Q30PILOT rollback changed the signed chain")
		}
	}
	// Old fence does not reactivate: the stale completion tuple, presented
	// again on the rolled-back image, is refused without any mutation.
	if err := svc.Complete(ctx, tenant, rid, gen); err == nil {
		t.Fatal("Q30PILOT stale completion tuple accepted on the rolled-back image")
	}
	if _, chainAfter := q30pilotReadChain(t, fx, tenant); len(chainAfter) != len(chainA2) {
		t.Fatal("Q30PILOT stale-refusal changed chain length")
	}
	if err := obs.Close(ctx); err != nil {
		t.Fatal(err)
	}
	custody.record(t, map[string]any{"event": "fresh-observer-closed", "phase": "post-rollback"})
	t.Logf("Q30PILOT_CHECK_05 rollback_to_preA gate=CLOSED_CONFLICT receipt=absent root_not_carried=true stale_fence_refused=true")

	// Guarded recovery re-completes with NEW exact ancestry. Gap is exactly
	// [A attestation, A+1 approval, A+2 re-enable]; dispositions keep the
	// governing image identical to the historical post-state so the bridge
	// authenticates, then the cursor consumes the gap end (Q-32 pattern).
	rid2, gen2, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if rid2 == "" || rid2 == rid || gen2 <= gen {
		t.Fatalf("Q30PILOT new recovery ownership mismatch: rid2=%q gen=%d/%d", rid2, gen, gen2)
	}
	headAdm, _ := q30pilotReadChain(t, fx, tenant)
	if !headAdm.RecoveryActive || headAdm.ControlSlot.ID != rid2 || headAdm.ControlSlot.Generation != gen2 || headAdm.ControlSlot.Stage != "admitted" {
		t.Fatal("Q30PILOT second admission owner mismatch")
	}
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateRecoveryPending {
		t.Fatalf("Q30PILOT second admission gate=%s want RECOVERY_PENDING", state)
	}
	var barrier2 pp10BarrierReceipt
	cap2 := pp10CompleteEmptyRecovery(t, fx, svc, rid2, gen2, &barrier2)
	if cap2.ImagePosition != pos0 || len(cap2.Gap) != 3 || len(cap2.UnresolvedIntents) != 0 ||
		cap2.Gap[0].Position != att.Position || cap2.Gap[0].Kind != authority.KindRecoveryAttestation || cap2.Gap[0].Digest != att.Digest ||
		cap2.Gap[1].Position != att.Position+1 || cap2.Gap[1].Kind != authority.KindApprove ||
		cap2.Gap[2].Position != att.Position+2 || cap2.Gap[2].Kind != authority.KindEpochAdvance {
		t.Fatalf("Q30PILOT second-recovery gap mismatch: image=%d gap=%v", cap2.ImagePosition, cap2.Gap)
	}
	govNow, err := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant)
	if err != nil || govNow != gov0 {
		t.Fatalf("Q30PILOT rolled-back governing mismatch: %v equal=%t", err, govNow == gov0)
	}
	var oldAP authority.RecoveryAttestationPayload
	if json.Unmarshal(att.Payload, &oldAP) != nil || oldAP.PostRecoveryDigest != gov0 {
		t.Fatal("Q30PILOT historical post-state mismatch")
	}
	if err := svc.ReplayHistorical(ctx, tenant, rid2, cap2.FenceID, att.Position); err != nil {
		t.Fatalf("Q30PILOT historical bridge replay: %v", err)
	}
	bridgeStepID := fmt.Sprintf("historical-bridge-%020d", att.Position)
	if p, _, _, _ := pp10ImageMarkers(t, fx); p != att.Position {
		t.Fatalf("Q30PILOT bridge cursor position=%d want=%d", p, att.Position)
	}
	noOp := recovery.StepPlan{ID: "q30pilot-omitted-approval", Index: 1, Operation: "no_op", BeforeDigest: govNow, AfterDigest: govNow, Affected: mustPP10JSON(t, recovery.NoOpSource{SourcePosition: cap2.Gap[1].Position, SourceDigest: cap2.Gap[1].Digest, GrantTable: "synthetic_read_grants", GrantID: g1.ID}), Rationale: "omitted_approval"}
	if err := svc.Step(ctx, tenant, rid2, cap2.FenceID, noOp); err != nil {
		t.Fatalf("Q30PILOT omitted-approval disposition: %v", err)
	}
	// The A+2 re-enable intent is already resolved by its terminal record,
	// so the AC progress validator forbids resolving it again (observed
	// "progress resolves no unresolved intent"): the disposition is a
	// generic step with no IntentID, binding the intent identity in
	// Affected. Applying nothing is the point — widening transitions are
	// never carried forward onto a rolled-back image.
	notCarried := recovery.StepPlan{ID: "q30pilot-reenable-not-carried-forward", Index: 2, Predecessor: noOp.ID, Operation: "not_carried_forward", BeforeDigest: govNow, AfterDigest: govNow, Affected: mustPP10JSON(t, map[string]any{"intent_id": reenableIntent, "source_position": cap2.Gap[2].Position, "source_digest": cap2.Gap[2].Digest, "grant_table": "users", "grant_id": target, "sub_kind": "re-enable"}), Rationale: "widening re-enable is not carried forward on the rolled-back current record"}
	if err := svc.Step(ctx, tenant, rid2, cap2.FenceID, notCarried); err != nil {
		t.Fatalf("Q30PILOT re-enable not-carried-forward disposition: %v", err)
	}
	if gov, _ := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant); gov != gov0 {
		t.Fatal("Q30PILOT gap dispositions changed the governing image")
	}
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, tenant, g1.ID); n != 0 {
		t.Fatal("Q30PILOT omitted approval was carried forward")
	}
	// No-op/widening dispositions consume their source positions without
	// applying rows; advance the authenticated cursor to the gap end so
	// completion binds pos == attestation-1 at the exact image (Q-32).
	tag, err := fx.audit.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, tenant, att.Position+2, att.Position)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Q30PILOT cursor consumption to gap end: err=%v rows=%d", err, tag.RowsAffected())
	}
	t.Logf("Q30PILOT_CHECK_06 second_recovery bridge=%s omitted_approval=noop reenable=not_carried_forward governing_unchanged=true", bridgeStepID)
	if err := svc.Attest(ctx, tenant, rid2, gen2); err != nil {
		t.Fatal(err)
	}
	headAtt2, chainAtt2 := q30pilotReadChain(t, fx, tenant)
	att2 := q30pilotLocateAttestation(t, chainAtt2, rid2)
	if att2.Position != att.Position+3 || headAtt2.AuthorityHead != att.Position+3 {
		t.Fatalf("Q30PILOT new attestation position=%d want=%d", att2.Position, att.Position+3)
	}
	if err := svc.Complete(ctx, tenant, rid2, gen2); err != nil {
		t.Fatal(err)
	}
	cp2 := q30pilotReadReceipt(t, fx, tenant, att2, rid2, gen2, cap2.FenceID, cp1.NewRoot)
	if cp2.NewRoot == cp1.NewRoot || cp2.ReceiptDigest == cp1.ReceiptDigest || cp2.AuditID == cp1.AuditID {
		t.Fatal("Q30PILOT second completion is not a new exact ancestry")
	}
	head2, chain2 := q30pilotReadChain(t, fx, tenant)
	if head2.CompletionCount != 2 || head2.CompletionRoot != cp2.NewRoot || head2.AuthorityHead != att.Position+3 || uint64(len(chain2)) != head2.SlotHead {
		t.Fatal("Q30PILOT second completion head mismatch")
	}
	var ap2 authority.RecoveryAttestationPayload
	var bridge authority.HistoricalCompletionBridge
	if json.Unmarshal(att2.Payload, &ap2) != nil || json.Unmarshal(ap2.CompletionProvenance, &bridge) != nil || bridge.Version != "pp10-historical-completion-bridge-v1" || bridge.CurrentProjectedDigest != gov0 || len(bridge.Completions) != 1 {
		t.Fatal("Q30PILOT missing exact historical bridge at A+3")
	}
	entry := bridge.Completions[0]
	histories, err := authority.HistoricalReplayDigestsFor(chainA2, map[string]bool{rid: true})
	if err != nil {
		t.Fatal(err)
	}
	if entry.RecoveryID != rid || entry.FenceID != cap1.FenceID || entry.AttestationPosition != att.Position || entry.AttestationDigest != att.Digest || entry.CompletionSlot != oldTerminal.Slot || entry.CompletionDigest != oldTerminal.Digest || entry.CompletionReceipt != cp1.ReceiptDigest || entry.CompletionRoot != cp1.NewRoot || entry.ReplayHistoryDigest != histories[att.Position] || entry.PostRecoveryDigest != gov0 {
		t.Fatal("Q30PILOT historical bridge ancestry mismatch")
	}
	p2, a2, d2, r2 := pp10ImageMarkers(t, fx)
	if p2 != att.Position+3 || a2 != att.Position+3 || !bytes.Equal(d2, att2.Digest[:]) || !bytes.Equal(r2, cp2.NewRoot[:]) {
		t.Fatal("Q30PILOT second S6 markers mismatch")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position); n != 0 {
		t.Fatal("Q30PILOT old receipt was recreated")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2 AND action='completion' AND outcome='allow' AND detail_digest=$3`, tenant, cp1.AuditID, cp1.ReceiptDigest[:]); n != 0 {
		t.Fatal("Q30PILOT old completion audit binding reappeared")
	}
	slotsBefore := head2.SlotHead
	if err := svc.Complete(ctx, tenant, rid2, gen2); err != nil {
		t.Fatalf("Q30PILOT exact second completion retry: %v", err)
	}
	headRetry, _ := q30pilotReadChain(t, fx, tenant)
	if headRetry.SlotHead != slotsBefore || headRetry.CompletionCount != 2 || headRetry.CompletionRoot != cp2.NewRoot {
		t.Fatal("Q30PILOT exact retry changed the second completion")
	}
	if got := q30pilotReadReceipt(t, fx, tenant, att2, rid2, gen2, cap2.FenceID, cp1.NewRoot); got != cp2 {
		t.Fatal("Q30PILOT exact retry changed the second tuple")
	}
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateOpenCurrent {
		t.Fatalf("Q30PILOT guarded pre-readmission gate=%s", state)
	}
	pp10ReopenAfterQualification(t, fx, barrier2)
	for _, surface := range surfaces {
		q06SurfaceRead(t, fx, surface)
	}
	// Readmission positives did not auto-approve or auto-re-enable anything.
	pp10Q30CheckUserState(t, fx, target, true, disabledEpoch)
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM users WHERE tenant_id=$1 AND disabled_at IS NOT NULL`, tenant); n != 1 {
		t.Fatalf("Q30PILOT final disabled-user count=%d want=1 (frank only)", n)
	}
	if got := q30pilotGrantCounts(t, fx, tenant); got != counts0 {
		t.Fatalf("Q30PILOT final grant counts: %v want %v", got, counts0)
	}
	t.Logf("Q30PILOT_CHECK_07 recompleted_at_A3 new_root=%s bridge_exact=true readmission=M/I/L/A no_auto_approval=true no_auto_reenable=true", cp2.NewRoot)
	return "A+2 current-record/no-old-fence: lost-ACK completion at A with interleaved exact retries through real A+1 approval and A+2 guarded re-enable (root carried unchanged); pre-completion rollback closed the gate with receipt absent, root not carried and the stale fence refused; guarded recovery re-completed at A+3 with bridged new ancestry (omitted approval no-op, widening re-enable not carried forward) and M/I/L/A readmission"
}

func q30pilotReadChain(t *testing.T, fx *pp10ContinuityFixture, tenant string) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx := fx.http.ctx
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	if len(chain) == 0 || uint64(len(chain)) != head.SlotHead || chain[0].PrevDigest != head.GenesisDigest {
		t.Fatal("Q30PILOT incomplete signed chain")
	}
	var digest authority.Digest
	for i, r := range chain {
		if r.Slot != uint64(i+1) || r.TenantID != tenant {
			t.Fatal("Q30PILOT noncontiguous tenant chain")
		}
		if r.Kind.IsAuthority() {
			digest = r.Digest
		}
	}
	if digest != head.AuthorityHeadDigest {
		t.Fatal("Q30PILOT positioned head digest mismatch")
	}
	return head, chain
}

func q30pilotLocateAttestation(t *testing.T, chain []authority.Record, rid string) authority.Record {
	t.Helper()
	var found authority.Record
	n := 0
	for _, r := range chain {
		if r.Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
				found = r
				n++
			}
		}
	}
	if n != 1 {
		t.Fatal("Q30PILOT expected exact unique attestation")
	}
	return found
}

// q30pilotReadReceipt binds the durable S6 receipt/audit tuple at an exact
// attestation position. Marker/root-currentness is stage-specific and is
// asserted by the caller, never as an unchecked >=.
func q30pilotReadReceipt(t *testing.T, fx *pp10ContinuityFixture, tenant string, att authority.Record, rid string, gen uint64, fence string, prior authority.Digest) authority.RecoveryCompletePayload {
	t.Helper()
	ctx := fx.http.ctx
	var cp authority.RecoveryCompletePayload
	var raw, recorded, receipt, root, detail []byte
	var pos uint64
	var auditID int64
	var action, outcome string
	err := fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).Scan(&pos, &recorded, &receipt, &root, &auditID, &raw, &action, &outcome, &detail)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &cp) != nil || cp.RecoveryID != rid || cp.Generation != gen || cp.FenceID != fence || cp.ImageGeneration == "" || cp.CompletionID == "" || cp.AttestationPosition != att.Position || cp.AttestationDigest != att.Digest || cp.AuditID != fmt.Sprint(auditID) || cp.PriorRoot != prior || pos != att.Position || action != "completion" || outcome != "allow" {
		t.Fatal("Q30PILOT S6 tuple identity mismatch")
	}
	tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: fence, ImageGeneration: cp.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID}
	if !bytes.Equal(recorded, att.Digest[:]) || !bytes.Equal(receipt, cp.ReceiptDigest[:]) || !bytes.Equal(root, cp.NewRoot[:]) || !bytes.Equal(detail, receipt) || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest || authority.FoldRoot(prior, tuple) != cp.NewRoot {
		t.Fatal("Q30PILOT S6 receipt/audit mismatch")
	}
	return cp
}

func q30pilotExactRetry(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, tenant, rid string, gen uint64, att authority.Record, want authority.RecoveryCompletePayload, phase string) {
	t.Helper()
	ctx := fx.http.ctx
	before, _ := q30pilotReadChain(t, fx, tenant)
	if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
		t.Fatalf("Q30PILOT exact retry (%s): %v", phase, err)
	}
	after, _ := q30pilotReadChain(t, fx, tenant)
	if after.SlotHead != before.SlotHead || after.AuthorityHead != before.AuthorityHead || after.CompletionCount != before.CompletionCount || after.CompletionRoot != before.CompletionRoot {
		t.Fatalf("Q30PILOT exact retry (%s) changed the head", phase)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position); n != 1 {
		t.Fatalf("Q30PILOT exact retry (%s) receipt count=%d want=1", phase, n)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion' AND outcome='allow' AND detail_digest=$2`, tenant, want.ReceiptDigest[:]); n != 1 {
		t.Fatalf("Q30PILOT exact retry (%s) completion audit count=%d want=1", phase, n)
	}
	t.Logf("Q30PILOT_RETRY phase=%s exact_tuple=true no_duplicate=true slots=%d", phase, after.SlotHead)
}

func q30pilotGrantCounts(t *testing.T, fx *pp10ContinuityFixture, tenant string) [3]int {
	t.Helper()
	return [3]int{
		pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1`, tenant),
		pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_inspection_requests WHERE tenant_id=$1`, tenant),
		pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1`, tenant),
	}
}

func q30pilotObserve(t *testing.T, fx *pp10ContinuityFixture, ctx context.Context) *pgx.Conn {
	t.Helper()
	cfg := fx.audit.Config().ConnConfig.Copy()
	cfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	cfg.RuntimeParams["application_name"] = "q30pilot-independent-observer"
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("Q30PILOT fresh observer: %v", err)
	}
	return c
}
