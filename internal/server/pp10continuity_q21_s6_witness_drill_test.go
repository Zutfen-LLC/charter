//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-21-S6-WITNESS", drillQ21S6Witness})
}

// Observe the committed S6 state across an omitted terminal append. This is
// not a lost-ACK, crash, independent-host failure, or rollback simulation.
func drillQ21S6Witness(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier pp10BarrierReceipt
	cap := pp10CompleteEmptyRecovery(t, fx, svc, rid, gen, &barrier)
	if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	// Fixture bootstrap can already have a handoff completion audit. Freeze
	// the pre-S6 total, and still require the unique receipt's exact audit.
	auditTotal := func() int {
		return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, tenant)
	}
	auditBeforeS6 := auditTotal()
	seamCalls := 0
	recovery.CompleteFault = func() bool { seamCalls++; return true }
	defer func() { recovery.CompleteFault = nil }()
	err = svc.Complete(ctx, tenant, rid, gen)
	recovery.CompleteFault = nil
	if err == nil || seamCalls != 1 {
		t.Fatalf("did not observe postcommit/preappend seam: calls=%d err=%v", seamCalls, err)
	}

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
		// HeadInfo exposes the slot count and the positioned authority digest
		// (not a separate digest for the last control slot). Bind both to a
		// complete signed tenant chain, then test the exact prefix below.
		if len(chain) == 0 || uint64(len(chain)) != head.SlotHead || chain[0].PrevDigest != head.GenesisDigest {
			t.Fatal("AC chain does not span genesis to the reported slot head")
		}
		var authorityDigest authority.Digest
		for i, rec := range chain {
			if rec.Slot != uint64(i)+1 || rec.TenantID != tenant {
				t.Fatal("AC chain slots are not contiguous for the fixture tenant")
			}
			if rec.Kind.IsAuthority() {
				authorityDigest = rec.Digest
			}
		}
		if authorityDigest != head.AuthorityHeadDigest {
			t.Fatal("AC chain authority digest disagrees with the reported head")
		}
		return head, chain
	}
	priorHead, priorChain := readChain()
	if !priorHead.RecoveryActive || priorHead.ControlSlot.Kind != "recovery" || priorHead.ControlSlot.ID != rid || priorHead.ControlSlot.Generation != gen || priorHead.ControlSlot.Stage != "attested" || priorHead.CompletionCount != 0 {
		t.Fatal("exact recovery owner was not retained at S6")
	}
	var att authority.Record
	attestations := 0
	for _, rec := range priorChain {
		switch rec.Kind {
		case authority.KindRecoveryComplete:
			t.Fatal("terminal append exists before retry")
		case authority.KindRecoveryAttestation:
			att = rec
			attestations++
		}
	}
	var ap authority.RecoveryAttestationPayload
	if attestations != 1 || json.Unmarshal(att.Payload, &ap) != nil || ap.RecoveryID != rid || ap.FenceID != cap.FenceID || ap.Generation != gen || priorHead.AuthorityHead != att.Position || priorHead.AuthorityHeadDigest != att.Digest {
		t.Fatal("authenticated attestation tuple not exact")
	}

	readPG := func() authority.RecoveryCompletePayload {
		var cp authority.RecoveryCompletePayload
		var raw, recorded, receipt, root, detail []byte
		var rowPos uint64
		var auditID int64
		var action, outcome string
		if err := fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).Scan(&rowPos, &recorded, &receipt, &root, &auditID, &raw, &action, &outcome, &detail); err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(raw, &cp) != nil || cp.RecoveryID != rid || cp.Generation != gen || cp.FenceID != cap.FenceID || cp.ImageGeneration == "" || cp.CompletionID == "" || cp.AttestationPosition != att.Position || cp.AttestationDigest != att.Digest || rowPos != att.Position || cp.AuditID != fmt.Sprint(auditID) || action != "completion" || outcome != "allow" || cp.PriorRoot != priorHead.CompletionRoot {
			t.Fatal("committed S6 identity/audit mismatch")
		}
		tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: cp.FenceID, ImageGeneration: cp.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID}
		pos, ack, ackDigest, ackRoot := pp10ImageMarkers(t, fx)
		if string(recorded) != string(att.Digest[:]) || string(receipt) != string(cp.ReceiptDigest[:]) || string(root) != string(cp.NewRoot[:]) || string(detail) != string(receipt) || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest || authority.FoldRoot(cp.PriorRoot, tuple) != cp.NewRoot || pos != att.Position || ack != att.Position || string(ackDigest) != string(recorded) || string(ackRoot) != string(root) {
			t.Fatal("S6 committed receipt/root/position/audit bytes mismatch")
		}
		if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation'`, tenant); n != 1 {
			t.Fatalf("expected one recovery attestation receipt, got %d", n)
		}
		if n := auditTotal(); n != auditBeforeS6+1 {
			t.Fatalf("expected exactly one new completion audit: before=%d after=%d", auditBeforeS6, n)
		}
		return cp
	}
	expected := readPG()
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateRecoveryPending {
		t.Fatalf("guarded readiness at the S6 boundary: got %s, want %s", state, records.GateRecoveryPending)
	}
	replayClosedSurfaces(t, fx, surfaces)
	t.Logf("Q21_S6_PREAPPEND attestation_position=%d slot=%d generation=%d exact_pg_tuple=true exact_audit=true active_owner=true completion_absent=true", att.Position, priorHead.SlotHead, gen)

	var firstTerminal authority.Digest
	for i := 1; i <= 2; i++ {
		if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
			t.Fatal(err)
		}
		head, chain := readChain()
		if head.RecoveryActive || head.ControlSlot.Kind != "" || head.CompletionCount != 1 || head.CompletionRoot != expected.NewRoot || head.SlotHead != priorHead.SlotHead+1 || len(chain) != len(priorChain)+1 {
			t.Fatal("retry did not leave one exact terminal and cleared owner")
		}
		terminal := chain[len(chain)-1]
		for j := range priorChain {
			if chain[j].Digest != priorChain[j].Digest {
				t.Fatal("completion changed the authenticated pre-append chain prefix")
			}
		}
		if terminal.Slot != priorHead.SlotHead+1 || terminal.PrevDigest != priorChain[len(priorChain)-1].Digest {
			t.Fatal("terminal did not extend the exact signed pre-append chain")
		}
		var got authority.RecoveryCompletePayload
		if terminal.Kind != authority.KindRecoveryComplete || json.Unmarshal(terminal.Payload, &got) != nil || got != expected || readPG() != expected {
			t.Fatal("terminal and durable PG tuple disagree")
		}
		if i == 1 {
			firstTerminal = terminal.Digest
		} else if terminal.Digest != firstTerminal {
			t.Fatal("repeat completion changed the signed terminal record")
		}
		t.Logf("Q21_S6_RETRY retry=%d slot=%d exact_terminal=true exact_pg_tuple=true owner_cleared=true no_duplicates=true", i, head.SlotHead)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, 200)
	}
	return "exact committed S6 acknowledgment/receipt/root/audit; verified AC owner until terminal; idempotent exact terminal; granted current profile reopened"
}
