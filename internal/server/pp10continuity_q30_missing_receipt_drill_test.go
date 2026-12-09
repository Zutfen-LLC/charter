//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-30-MISSING-RECEIPT-RECOVERY", drillQ30MissingReceipt})
}

func drillQ30MissingReceipt(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	readChain := func() (authority.HeadInfo, []authority.Record) {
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
			t.Fatal("incomplete signed chain")
		}
		var digest authority.Digest
		for i, r := range chain {
			if r.Slot != uint64(i+1) || r.TenantID != tenant {
				t.Fatal("noncontiguous tenant chain")
			}
			if r.Kind.IsAuthority() {
				digest = r.Digest
			}
		}
		if digest != head.AuthorityHeadDigest {
			t.Fatal("positioned head digest mismatch")
		}
		return head, chain
	}
	readPG := func(att authority.Record, rid string, gen uint64, fence string, prior authority.Digest) authority.RecoveryCompletePayload {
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
			t.Fatal("S6 tuple identity mismatch")
		}
		tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: fence, ImageGeneration: cp.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID}
		p, a, d, r := pp10ImageMarkers(t, fx)
		if !bytes.Equal(recorded, att.Digest[:]) || !bytes.Equal(receipt, cp.ReceiptDigest[:]) || !bytes.Equal(root, cp.NewRoot[:]) || !bytes.Equal(detail, receipt) || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest || authority.FoldRoot(prior, tuple) != cp.NewRoot || p != att.Position || a != att.Position || !bytes.Equal(d, recorded) || !bytes.Equal(r, root) {
			t.Fatal("S6 receipt/audit/markers mismatch")
		}
		return cp
	}
	locate := func(chain []authority.Record, rid string) authority.Record {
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
			t.Fatal("expected exact unique attestation")
		}
		return found
	}
	complete := func(rid string, gen uint64, fence string) (authority.HeadInfo, []authority.Record, authority.Record, authority.RecoveryCompletePayload) {
		if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
			t.Fatalf("attest: %v", err)
		}
		before, prefix := readChain()
		att := locate(prefix, rid)
		if !before.RecoveryActive || before.ControlSlot.ID != rid || before.ControlSlot.Generation != gen || before.ControlSlot.Stage != "attested" {
			t.Fatal("attestation owner mismatch")
		}
		if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
			t.Fatalf("complete: %v", err)
		}
		cp := readPG(att, rid, gen, fence, before.CompletionRoot)
		after, chain := readChain()
		if after.RecoveryActive || after.ControlSlot.Kind != "" || after.SlotHead != before.SlotHead+1 || len(chain) != len(prefix)+1 || after.CompletionCount != before.CompletionCount+1 || after.CompletionRoot != cp.NewRoot {
			t.Fatal("completion head mismatch")
		}
		for i := range prefix {
			if chain[i].Digest != prefix[i].Digest {
				t.Fatal("signed prefix changed")
			}
		}
		last := chain[len(chain)-1]
		var payload authority.RecoveryCompletePayload
		if last.Slot != before.SlotHead+1 || last.PrevDigest != prefix[len(prefix)-1].Digest || last.Kind != authority.KindRecoveryComplete || json.Unmarshal(last.Payload, &payload) != nil || payload != cp {
			t.Fatal("terminal does not match durable tuple")
		}
		return after, chain, att, cp
	}
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var firstBarrier pp10BarrierReceipt
	cap := pp10CompleteEmptyRecovery(t, fx, svc, rid, gen, &firstBarrier)
	_, oldChain, oldAtt, oldCP := complete(rid, gen, cap.FenceID)
	pp10ReopenAfterQualification(t, fx, firstBarrier)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
	// Fault only the durable receipt, after S6 and its AC terminal were verified.
	pos, ack, digest, root := pp10ImageMarkers(t, fx)
	tag, err := fx.audit.Exec(ctx, `DELETE FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("delete exact receipt: rows=%d err=%v", tag.RowsAffected(), err)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position); n != 0 {
		t.Fatal("receipt still present")
	}
	p, a, d, r := pp10ImageMarkers(t, fx)
	if p != pos || a != ack || !bytes.Equal(d, digest) || !bytes.Equal(r, root) {
		t.Fatal("receipt loss changed image markers")
	}
	// With no active owner C8 classifies a missing receipt as CLOSED_CONFLICT;
	// RECOVERY_PENDING is reserved for an active recovery admission.
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateClosedConflict {
		t.Fatalf("missing-receipt gate=%s, want CLOSED_CONFLICT", state)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2 AND action='completion' AND outcome='allow' AND detail_digest=$3`, tenant, oldCP.AuditID, oldCP.ReceiptDigest[:]); n != 1 {
		t.Fatal("original completion audit was not retained")
	}
	replayClosedSurfaces(t, fx, surfaces)
	if err := svc.Complete(ctx, tenant, rid, gen); err == nil {
		t.Fatal("completed operation unexpectedly accepted missing receipt")
	}
	_, retained := readChain()
	if len(retained) != len(oldChain) {
		t.Fatal("refusal changed chain length")
	}
	for i := range oldChain {
		if oldChain[i].Digest != retained[i].Digest {
			t.Fatal("refusal changed signed chain")
		}
	}
	rid2, gen2, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatalf("fresh guarded admission: %v", err)
	}
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateRecoveryPending {
		t.Fatalf("admitted recovery gate=%s, want RECOVERY_PENDING", state)
	}
	var barrier pp10BarrierReceipt
	cap2 := pp10CompleteEmptyRecovery(t, fx, svc, rid2, gen2, &barrier)
	if len(cap2.Gap) != 0 || len(cap2.UnresolvedIntents) != 0 {
		t.Fatal("fresh recovery is not the expected empty gap")
	}
	_, chain2, att2, cp2 := complete(rid2, gen2, cap2.FenceID)
	for i := range oldChain {
		if chain2[i].Digest != oldChain[i].Digest {
			t.Fatal("new recovery altered historical prefix")
		}
	}
	var ap authority.RecoveryAttestationPayload
	var bridge authority.HistoricalCompletionBridge
	if json.Unmarshal(att2.Payload, &ap) != nil || json.Unmarshal(ap.CompletionProvenance, &bridge) != nil || bridge.Version != "pp10-historical-completion-bridge-v1" || bridge.CurrentProjectedDigest != ap.PostRecoveryDigest || len(bridge.Completions) != 1 {
		t.Fatal("missing exact historical bridge")
	}
	entry := bridge.Completions[0]
	oldTerminal := oldChain[len(oldChain)-1]
	histories, err := authority.HistoricalReplayDigestsFor(oldChain, map[string]bool{rid: true})
	if err != nil {
		t.Fatal(err)
	}
	var oldAP authority.RecoveryAttestationPayload
	if json.Unmarshal(oldAtt.Payload, &oldAP) != nil || entry.RecoveryID != rid || entry.FenceID != cap.FenceID || entry.AttestationPosition != oldAtt.Position || entry.AttestationDigest != oldAtt.Digest || entry.CompletionSlot != oldTerminal.Slot || entry.CompletionDigest != oldTerminal.Digest || entry.CompletionReceipt != oldCP.ReceiptDigest || entry.CompletionRoot != oldCP.NewRoot || entry.ReplayHistoryDigest != histories[oldAtt.Position] || entry.PostRecoveryDigest != oldAP.PostRecoveryDigest || entry.PostRecoveryDigest != bridge.CurrentProjectedDigest || cp2.PriorRoot != oldCP.NewRoot {
		t.Fatal("historical bridge ancestry mismatch")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position); n != 0 {
		t.Fatal("old receipt was recreated")
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, 200)
	}
	return "post-terminal receipt loss closed gate; guarded fresh recovery committed exact historical bridge and readmitted projections"
}
