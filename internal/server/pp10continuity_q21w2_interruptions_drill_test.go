//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-21-INTERRUPTIONS-W2", drillQ21W2Interruptions})
}

// Q-21 INTERRUPTIONS-W2 (wave-2 successor fixture for the surviving Q-21
// clauses: the 20 PARTIAL clauses of revised-dispositions-r3.tsv —
// interruptions (a)/(b)/(c)/(d) x scenario/disclosure/audit/ac/readiness —
// plus Q-21-c-lost-terminal-ack (PARTIAL, not in the sealed ledger), with
// Q-21-d-scenario.01 treated as SURVIVING per the closure-exec demotion
// (r3 REUSABLE was scoped to the omitted-append seam, "not lost-ACK/crash";
// it is NOT credited reusable here — this row executes the (d) durable
// readback fresh, at both seams below).
//
// Design section 13 (docs/pp10-protected-read-continuity.md Q-21):
// (a) admission/drain/capture OR mid-replay; (b) attestation appended,
// before S6; (c) S6 committed but recovery_complete absent/ACK lost;
// (d) completion durably read back. Columns: readiness (a-c closed, only
// (d) opens after exact C8 proof), disclosure (sanitized 503, no bytes),
// audit (prepared replay receipts/progress; S6 receipt+audit; exact
// idempotent completion; never synthetic audit), AC (active admission
// persists; S6 alone does not clear it; completion root/receipt ancestry).
//
// ONE counted drill invocation, by owner constraint: a second Q-21 attempt
// is NOT pre-approved. All interruptions below are sequential sub-cases
// inside this single drill-row invocation (the pilot/replayDrillQ31
// pattern of many sub-cases in one row):
//
//	Sub-case 1 (main fixture, one recovery, sequential interruptions):
//	a-admission -> a-drain -> a-capture -> a-mid-replay at every
//	StepFault boundary of one exact prepared step (prepare_ack,
//	pg_precommit, pg_commit_ack, progress_append, progress_ack),
//	each faulted exactly once, each followed by the exact prepared
//	progress readback (replayIdentity) and the full five-column closed
//	observation -> b-attestation-pre-S6 -> c-S6-omitted-append
//	(CompleteFault seam, the accepted Q-21-S6-WITNESS shape) ->
//	d-retry terminal readback, repeated twice with no duplicates ->
//	reopen. The mid-replay sub-case is the missing observation: the
//	historical/native Q-21 row interrupts only at admission/drain/
//	capture, and the Q-31 row's boundaries never assert the Q-21
//	a/b/c/d columns at each interruption.
//
//	Sub-case 2 (fresh supplement fixture, same invocation): the
//	lost-terminal-ACK shape of (c), DISTINCT from omitted-append: the
//	recovery_complete append is delivered and 2xx-accepted by the AC,
//	and only the response is dropped on the operator transport
//	(the q35DropHandoffTerminal pattern, Q-35-HANDOFF-TERMINAL-ACK,
//	reused by analogy for KindRecoveryComplete). The caller observes
//	an error while the signed terminal is durably present, the owner
//	is already cleared, and the completion count/root have advanced —
//	the exact opposite AC state from sub-case 1's omitted-append seam
//	(owner attested/active, count unchanged, terminal absent). The
//	same-owner retry must then succeed through the product's
//	read-only completedRecoveryReadback validator
//	(internal/recovery/completion_binding.go:48: verifies the signed
//	terminal against the committed PG tuple, the exact S6 audit row,
//	the current acknowledged image and the committed completion
//	history, and appends/inserts NOTHING), leaving the PG snapshot
//	byte-identical and the completion-audit census at exactly one —
//	never a synthetic audit. Because sub-case 2 rides this same
//	invocation on its own fresh fixture, no second counted attempt
//	is planned or required for the lost-ACK clause.
//
// What this row deliberately does not claim: real process crash (the
// StepFault/CompleteFault/transport seams are injected faults at exact
// durable boundaries, as in Q-21-S6-WITNESS/Q-31), physical drain beyond
// the D-15 positive barrier, or any transfer of the r3 REUSABLE scoping
// of Q-21-d-scenario.01. Replay-audit note (product truth, asserted
// exact below): Step() inserts its "replay" audit only after the
// progress_ack fault point (recovery.go Step tail), so a step whose
// progress landed but whose ACK was faulted carries ZERO replay audits
// for its step digest, including after the progress-resume retry (which
// returns through the progress-present path before the audit insert).
// The durable progress record is the evidence; the audit absence is
// asserted as an exact census, never assumed.

type q21w2Obs struct {
	fx        *pp10ContinuityFixture
	surfaces  []pp10Surface
	rid       string
	gen       uint64
	compBase  uint64
	rootBase  authority.Digest
	auditBase int
}

func (o *q21w2Obs) completionAudits(t *testing.T) int {
	t.Helper()
	return pp10RowCount(t, o.fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, o.fx.http.e.tenant)
}

func (o *q21w2Obs) head(t *testing.T) authority.HeadInfo {
	t.Helper()
	h, err := o.fx.operator.Head(o.fx.http.ctx, o.fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// assertClosed is the five-column closed observation at one interruption:
// readiness (guarded GateRecoveryPending), disclosure (sanitized 503
// exact body via pp10SurfaceRead, zero allow delta, refusal-unknown
// delta exact per phase: +1 pre-barrier at admission; post-barrier the
// serving login is NOLOGIN/terminated so the refusal path cannot ledger
// an unknown row and the exact delta is 0 — the witness row asserts the
// same post-barrier shape), audit (completion-audit census exact), AC
// (exact active owner/stage, completion frontier unchanged,
// attestation/terminal record counts for this recovery exact in the
// verified signed chain).
func (o *q21w2Obs) assertClosed(t *testing.T, label, stage string, wantAtt, wantTerm, wantCompletionAudits, wantUnknown int) {
	t.Helper()
	ctx, tenant := o.fx.http.ctx, o.fx.http.e.tenant
	for _, s := range o.surfaces {
		// Census via the owner pool, never fx.http.records: after the
		// positive barrier the serving login is NOLOGIN with terminated
		// backends (pp10RefusalUnknowns rides that pool and fatals 57P01
		// post-barrier, observed dev2). The surface reads themselves are
		// the witness-proven post-barrier gate refusals.
		unknowns := func() int {
			var n int
			if err := o.fx.http.e.st.DB.QueryRow(o.fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, o.fx.http.e.tenant).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		unknownBefore := unknowns()
		allowBefore := pp10SurfaceAllows(t, o.fx, s)
		pp10SurfaceRead(t, o.fx, s, http.StatusServiceUnavailable)
		if unknowns() != unknownBefore+wantUnknown || pp10SurfaceAllows(t, o.fx, s) != allowBefore {
			t.Fatalf("Q21W2 %s surface %s: closed refusal must add exactly %d unknown(s) and zero allow", label, s.ID, wantUnknown)
		}
	}
	if state := records.NewAuthorityGate(o.fx.serving).GateStateFor(ctx, o.fx.guarded, tenant); state != records.GateRecoveryPending {
		t.Fatalf("Q21W2 %s guarded readiness=%s want %s", label, state, records.GateRecoveryPending)
	}
	h := o.head(t)
	if !h.RecoveryActive || h.ControlSlot.Kind != "recovery" || h.ControlSlot.ID != o.rid || h.ControlSlot.Generation != o.gen || h.ControlSlot.Stage != stage {
		t.Fatalf("Q21W2 %s exact owner/stage mismatch: %+v", label, h.ControlSlot)
	}
	if h.CompletionCount != o.compBase || h.CompletionRoot != o.rootBase {
		t.Fatalf("Q21W2 %s completion frontier moved before terminal: count=%d root=%s", label, h.CompletionCount, h.CompletionRoot)
	}
	chain, err := o.fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.fx.operator.VerifyChain(chain, h); err != nil {
		t.Fatalf("Q21W2 %s chain verify: %v", label, err)
	}
	atts, terms := 0, 0
	for _, rec := range chain {
		switch rec.Kind {
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == o.rid {
				atts++
			}
		case authority.KindRecoveryComplete:
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == o.rid {
				terms++
			}
		}
	}
	if atts != wantAtt || terms != wantTerm {
		t.Fatalf("Q21W2 %s attestation/terminal counts for rid: %d/%d want %d/%d", label, atts, terms, wantAtt, wantTerm)
	}
	if got := o.completionAudits(t); got != wantCompletionAudits {
		t.Fatalf("Q21W2 %s completion audits=%d want %d", label, got, wantCompletionAudits)
	}
	t.Logf("Q21W2_CLOSED label=%s stage=%s att=%d term=%d completion_audits=%d unknown_delta=%d owner_exact=true", label, stage, atts, terms, wantCompletionAudits, wantUnknown)
}

func q21w2Attestation(t *testing.T, fx *pp10ContinuityFixture, rid string) (authority.Record, authority.RecoveryAttestationPayload, authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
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
	var att authority.Record
	n := 0
	for _, rec := range chain {
		if rec.Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
				att, n = rec, n+1
			}
		}
	}
	var ap authority.RecoveryAttestationPayload
	if n != 1 || json.Unmarshal(att.Payload, &ap) != nil || ap.RecoveryID != rid {
		t.Fatalf("Q21W2 attestation readback count=%d", n)
	}
	return att, ap, head, chain
}

// q21w2ReadS6 is the Q-21-S6-WITNESS readPG discipline re-derived under
// q21w2 names: the committed S6 tuple (receipt payload, recorded digests,
// audit row, image markers, root fold) must be exact and singular.
func q21w2ReadS6(t *testing.T, fx *pp10ContinuityFixture, rid string, gen uint64, att authority.Record, priorRoot authority.Digest) authority.RecoveryCompletePayload {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	var cp authority.RecoveryCompletePayload
	var raw, recorded, receipt, root, detail []byte
	var rowPos uint64
	var auditID int64
	var action, outcome string
	if err := fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).Scan(&rowPos, &recorded, &receipt, &root, &auditID, &raw, &action, &outcome, &detail); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &cp) != nil || cp.RecoveryID != rid || cp.Generation != gen || cp.ImageGeneration == "" || cp.CompletionID == "" || cp.AttestationPosition != att.Position || cp.AttestationDigest != att.Digest || rowPos != att.Position || cp.AuditID != fmt.Sprint(auditID) || action != "completion" || outcome != "allow" || cp.PriorRoot != priorRoot {
		t.Fatal("Q21W2 S6 identity/audit mismatch")
	}
	tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: cp.FenceID, ImageGeneration: cp.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID}
	pos, ack, ackDigest, ackRoot := pp10ImageMarkers(t, fx)
	if string(recorded) != string(att.Digest[:]) || string(receipt) != string(cp.ReceiptDigest[:]) || string(root) != string(cp.NewRoot[:]) || string(detail) != string(receipt) || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest || authority.FoldRoot(cp.PriorRoot, tuple) != cp.NewRoot || pos != att.Position || ack != att.Position || string(ackDigest) != string(recorded) || string(ackRoot) != string(root) {
		t.Fatal("Q21W2 S6 committed receipt/root/markers mismatch")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att.Position); n != 1 {
		t.Fatalf("Q21W2 expected one S6 receipt at attestation position, got %d", n)
	}
	return cp
}

func q21w2PGSnapshot(t *testing.T, fx *pp10ContinuityFixture, rid string, att authority.Record) string {
	t.Helper()
	var ack, audit, marker string
	var n int
	err := fx.audit.QueryRow(fx.http.ctx, `SELECT row_to_json(c)::text,row_to_json(a)::text,row_to_json(p)::text,(SELECT count(*) FROM synthetic_control_acknowledgments x WHERE x.tenant_id=c.tenant_id AND x.position=c.position) FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id JOIN synthetic_authority_position p ON p.tenant_id=c.tenant_id WHERE c.tenant_id=$1 AND c.position=$2 AND c.kind='recovery_attestation'`, fx.http.e.tenant, att.Position).Scan(&ack, &audit, &marker, &n)
	if err != nil || n != 1 {
		t.Fatalf("Q21W2 PG snapshot: n=%d err=%v", n, err)
	}
	return ack + "\n" + audit + "\n" + marker
}

func q21w2NewObs(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, rid string, gen uint64) *q21w2Obs {
	t.Helper()
	h, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	o := &q21w2Obs{fx: fx, surfaces: surfaces, rid: rid, gen: gen, compBase: h.CompletionCount, rootBase: h.CompletionRoot}
	o.auditBase = o.completionAudits(t)
	return o
}

func drillQ21W2Interruptions(t *testing.T, rig *drillRig) string {
	fxStartCustody(t, rig, "Q-21-INTERRUPTIONS-W2")
	q21w2MainRecovery(t, rig)
	q21w2LostTerminalACK(t, rig)
	return "one invocation, sequential sub-cases: main recovery observed closed at admission/drain/capture, every mid-replay StepFault boundary (prepare_ack,pg_precommit,pg_commit_ack,progress_append,progress_ack) with exact prepared receipt/progress per interruption, attestation-pre-S6, and S6-committed omitted-append, then exact idempotent terminal readback and reopen; lost-ACK sub-case on a fresh fixture delivered the recovery_complete append, dropped only its 2xx response, proved the signed terminal durably present with owner cleared (distinct from omitted-append), and proved the same-owner retry is the read-only completedRecoveryReadback with the PG tuple byte-identical, exactly one completion audit and no synthetic audit; Q-21-d-scenario.01 executed fresh at both seams, not credited from its demoted r3 REUSABLE scoping"
}

// Sub-case 1: one recovery interrupted sequentially at (a) admission,
// drain, capture and every mid-replay boundary, (b) attestation pre-S6,
// (c) S6 committed with the append omitted, (d) durable readback.
func q21w2MainRecovery(t *testing.T, rig *drillRig) {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	t.Log("Q21W2_MAIN positive M/I/L/A served before admission (sensitivity control)")
	// Dedicated disjoint membership grant as the mid-replay step target:
	// invalidating a surface grant would correctly 404 that surface after
	// reopen (observed dev5), which is not the Q-21 (d) readmission shape.
	stepGrant := fx.http.grant(t, fx.http.propose(t))
	svc := replayRecovery(t, fx)
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	o := q21w2NewObs(t, fx, surfaces, rid, gen)
	if o.compBase != 0 {
		t.Fatalf("Q21W2 main completion frontier baseline=%d want 0 (first-completion shape)", o.compBase)
	}
	// (a) admission.
	o.assertClosed(t, "a-admission", "admitted", 0, 0, o.auditBase, 1)
	// (a) drain (physical positive barrier), then (a) capture/fence.
	barrier := replayBarrier(t, fx, svc, rid, gen)
	o.assertClosed(t, "a-drain", "admitted", 0, 0, o.auditBase, 0)
	cap, err := svc.CaptureAndFence(ctx, tenant, rid, gen)
	if err != nil {
		t.Fatal(err)
	}
	o.assertClosed(t, "a-capture", "fenced", 0, 0, o.auditBase, 0)
	// (a) mid-replay: one exact prepared step, faulted once at each
	// durable Step boundary in order, prepared progress read back exact
	// after every interruption, gate closed throughout.
	step := replayStepPlan(t, fx, rid, "q21w2-step-00", stepGrant.ID, 0)
	replayAudits := func() int {
		d := sha256.Sum256([]byte(step.ID))
		return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='replay' AND detail_digest=$2`, tenant, d[:])
	}
	if n := replayAudits(); n != 0 {
		t.Fatalf("Q21W2 replay audits before step=%d want 0", n)
	}
	boundaries := []struct {
		name     string
		wantRec  bool
		wantProg bool
	}{
		{recovery.StepBoundaryPrepareAck, false, false},
		{recovery.StepBoundaryPGPrecommit, false, false},
		{recovery.StepBoundaryPGCommitAck, true, false},
		{recovery.StepBoundaryProgressAppend, true, false},
		{recovery.StepBoundaryProgressAck, true, true},
	}
	previousFault := recovery.StepFault
	defer func() { recovery.StepFault = previousFault }()
	for _, b := range boundaries {
		injected := 0
		recovery.StepFault = func(at string) bool {
			if at == b.name {
				injected++
				return true
			}
			return false
		}
		if err := svc.Step(ctx, tenant, rid, cap.FenceID, step); err == nil || injected != 1 {
			t.Fatalf("Q21W2 mid-replay boundary %s: injected=%d err=%v", b.name, injected, err)
		}
		recovery.StepFault = nil
		replayIdentity(t, fx, svc, rid, gen, cap.FenceID, step, b.wantRec, b.wantProg)
		o.assertClosed(t, "a-mid-replay-"+b.name, "replaying", 0, 0, o.auditBase, 0)
		if n := replayAudits(); n != 0 {
			t.Fatalf("Q21W2 mid-replay %s replay audits=%d want exact 0 (audit insert sits after the progress_ack fault point)", b.name, n)
		}
		t.Logf("Q21W2_MIDREPLAY boundary=%s receipt=%t progress=%t exact=true", b.name, b.wantRec, b.wantProg)
	}
	if err := svc.Step(ctx, tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("Q21W2 exact clean retry after mid-replay interruptions: %v", err)
	}
	replayIdentity(t, fx, svc, rid, gen, cap.FenceID, step, true, true)
	o.assertClosed(t, "a-mid-replay-complete", "replaying", 0, 0, o.auditBase, 0)
	if n := replayAudits(); n != 0 {
		t.Fatalf("Q21W2 progress-resume retry replay audits=%d want exact 0", n)
	}
	// (b) attestation appended, S6 not committed.
	if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	o.assertClosed(t, "b-attestation-pre-s6", "attested", 1, 0, o.auditBase, 0)
	// (c) S6 committed, recovery_complete append omitted (CompleteFault).
	att, ap, priorHead, priorChain := q21w2Attestation(t, fx, rid)
	if ap.Generation != gen || ap.FenceID != cap.FenceID || priorHead.AuthorityHead != att.Position || priorHead.AuthorityHeadDigest != att.Digest {
		t.Fatal("Q21W2 attestation tuple not exact at (c)")
	}
	auditBeforeS6 := o.completionAudits(t)
	seamCalls := 0
	recovery.CompleteFault = func() bool { seamCalls++; return true }
	err = svc.Complete(ctx, tenant, rid, gen)
	recovery.CompleteFault = nil
	if err == nil || seamCalls != 1 {
		t.Fatalf("Q21W2 (c) omitted-append seam not observed once: calls=%d err=%v", seamCalls, err)
	}
	expected := q21w2ReadS6(t, fx, rid, gen, att, o.rootBase)
	if got := o.completionAudits(t); got != auditBeforeS6+1 {
		t.Fatalf("Q21W2 (c) completion audits before=%d after=%d want exactly +1", auditBeforeS6, got)
	}
	o.assertClosed(t, "c-s6-omitted-append", "attested", 1, 0, auditBeforeS6+1, 0)
	t.Logf("Q21W2_C_S6 attestation_position=%d slot=%d exact_pg_tuple=true exact_audit=true active_owner=true completion_absent=true", att.Position, priorHead.SlotHead)
	// (d) same-owner retry appends exactly one terminal from the durable
	// receipt; the repeat is the read-only exact readback. No surface
	// reads between the retries (governing image must stay exact).
	var firstTerminal authority.Digest
	for i := 1; i <= 2; i++ {
		if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
			t.Fatal(err)
		}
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
		if head.RecoveryActive || head.ControlSlot.Kind != "" || head.CompletionCount != o.compBase+1 || head.CompletionRoot != expected.NewRoot || head.SlotHead != priorHead.SlotHead+1 || len(chain) != len(priorChain)+1 {
			t.Fatalf("Q21W2 (d) retry %d did not leave exactly one terminal with owner cleared", i)
		}
		terminal := chain[len(chain)-1]
		for j := range priorChain {
			if chain[j].Digest != priorChain[j].Digest {
				t.Fatal("Q21W2 (d) completion changed the authenticated pre-append chain prefix")
			}
		}
		if terminal.Slot != priorHead.SlotHead+1 || terminal.PrevDigest != priorChain[len(priorChain)-1].Digest {
			t.Fatal("Q21W2 (d) terminal did not extend the exact signed pre-append chain")
		}
		var got authority.RecoveryCompletePayload
		if terminal.Kind != authority.KindRecoveryComplete || json.Unmarshal(terminal.Payload, &got) != nil || got != expected || q21w2ReadS6(t, fx, rid, gen, att, o.rootBase) != expected {
			t.Fatal("Q21W2 (d) terminal and durable PG tuple disagree")
		}
		if got := o.completionAudits(t); got != auditBeforeS6+1 {
			t.Fatalf("Q21W2 (d) retry %d completion audits=%d want exactly one new", i, got)
		}
		if i == 1 {
			firstTerminal = terminal.Digest
		} else if terminal.Digest != firstTerminal {
			t.Fatal("Q21W2 (d) repeat completion changed the signed terminal record")
		}
		t.Logf("Q21W2_D retry=%d slot=%d exact_terminal=true exact_pg_tuple=true owner_cleared=true no_duplicates=true", i, head.SlotHead)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	t.Log("Q21W2_MAIN reopened: all surfaces 200 after durable completion readback")
}

// q21w2DropTerminalACK forwards the authentic append, accepts the 2xx,
// then loses the response to the caller (Q35 pattern for
// KindRecoveryComplete).
type q21w2DropTerminalACK struct {
	base  http.RoundTripper
	drops int
}

func (p *q21w2DropTerminalACK) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path != "/append" {
		return p.base.RoundTrip(req)
	}
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(b))
	var ar authority.AppendRequest
	if json.Unmarshal(b, &ar) != nil || ar.Kind != authority.KindRecoveryComplete {
		return p.base.RoundTrip(req)
	}
	resp, err := p.base.RoundTrip(req)
	if err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		p.drops++
		_ = resp.Body.Close()
		return nil, errors.New("q21w2: dropped recovery_complete response after 2xx (lost terminal ACK)")
	}
	return resp, err
}

// Sub-case 2 (same counted invocation, fresh fixture): (c) lost durable
// ACK — terminal append accepted, response lost; retry is read-only.
func q21w2LostTerminalACK(t *testing.T, rig *drillRig) {
	fx := pp10SupplementFixture(t, rig)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	t.Log("Q21W2_LOSTACK positive M/I/L/A served before admission (sensitivity control)")
	svc := replayRecovery(t, fx)
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	o := q21w2NewObs(t, fx, surfaces, rid, gen)
	if o.compBase != 0 {
		t.Fatalf("Q21W2 lost-ACK completion frontier baseline=%d want 0", o.compBase)
	}
	o.assertClosed(t, "lostack-a-admission", "admitted", 0, 0, o.auditBase, 1)
	var barrier pp10BarrierReceipt
	cap := pp10CompleteEmptyRecovery(t, fx, svc, rid, gen, &barrier)
	o.assertClosed(t, "lostack-a-capture", "fenced", 0, 0, o.auditBase, 0)
	if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	o.assertClosed(t, "lostack-b-attestation-pre-s6", "attested", 1, 0, o.auditBase, 0)
	att, ap, preHead, preChain := q21w2Attestation(t, fx, rid)
	if ap.Generation != gen || ap.FenceID != cap.FenceID || preHead.AuthorityHead != att.Position || preHead.AuthorityHeadDigest != att.Digest {
		t.Fatal("Q21W2 lost-ACK attestation tuple not exact")
	}
	auditBeforeS6 := o.completionAudits(t)
	fx.operatorTransport.mu.RLock()
	base := fx.operatorTransport.delegate
	fx.operatorTransport.mu.RUnlock()
	drop := &q21w2DropTerminalACK{base: base}
	fx.operatorTransport.Use(drop)
	err = svc.Complete(ctx, tenant, rid, gen)
	fx.operatorTransport.Use(base)
	if err == nil || drop.drops != 1 {
		t.Fatalf("Q21W2 lost-ACK drop not observed exactly once: drops=%d err=%v", drop.drops, err)
	}
	// The caller saw an error; the durable AC state is the opposite of
	// the omitted-append seam: terminal PRESENT, owner cleared,
	// frontier advanced. Read-only observations only until the retry
	// (no surface reads may move the governing image first).
	expected := q21w2ReadS6(t, fx, rid, gen, att, o.rootBase)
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
	if head.RecoveryActive || head.ControlSlot.Kind != "" || head.CompletionCount != o.compBase+1 || head.CompletionRoot != expected.NewRoot || head.SlotHead != preHead.SlotHead+1 || len(chain) != len(preChain)+1 {
		t.Fatal("Q21W2 lost-ACK: terminal is not durably present with owner cleared despite the caller error")
	}
	terminal := chain[len(chain)-1]
	for j := range preChain {
		if chain[j].Digest != preChain[j].Digest {
			t.Fatal("Q21W2 lost-ACK terminal changed the authenticated pre-append prefix")
		}
	}
	var got authority.RecoveryCompletePayload
	if terminal.Kind != authority.KindRecoveryComplete || terminal.Slot != preHead.SlotHead+1 || terminal.PrevDigest != preChain[len(preChain)-1].Digest || json.Unmarshal(terminal.Payload, &got) != nil || got != expected {
		t.Fatal("Q21W2 lost-ACK exact terminal tuple mismatch")
	}
	if n := o.completionAudits(t); n != auditBeforeS6+1 {
		t.Fatalf("Q21W2 lost-ACK completion audits=%d want exactly one new (before=%d)", n, auditBeforeS6)
	}
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateOpenCurrent {
		t.Fatalf("Q21W2 lost-ACK guarded readiness=%s want %s (terminal durable; serving login requalification is separate)", state, records.GateOpenCurrent)
	}
	before := q21w2PGSnapshot(t, fx, rid, att)
	t.Logf("Q21W2_LOSTACK_DROPPED slot=%d generation=%d caller_error=true terminal_present=true owner_cleared=true exact_pg_tuple=true distinct_from_omitted_append=true", terminal.Slot, gen)
	// Same-owner retries: read-only completedRecoveryReadback. No new
	// append, no duplicate terminal, no synthetic audit, PG snapshot
	// byte-identical.
	for i := 1; i <= 2; i++ {
		if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
			t.Fatalf("Q21W2 lost-ACK retry %d: %v", i, err)
		}
		h2, err := fx.operator.Head(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		c2, err := fx.operator.Chain(ctx, tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		if h2.SlotHead != head.SlotHead || len(c2) != len(chain) || c2[len(c2)-1].Digest != terminal.Digest || h2.CompletionCount != o.compBase+1 || h2.CompletionRoot != expected.NewRoot {
			t.Fatalf("Q21W2 lost-ACK retry %d duplicated or moved the terminal", i)
		}
		terms := 0
		for _, rec := range c2 {
			if rec.Kind == authority.KindRecoveryComplete {
				var p authority.RecoveryCompletePayload
				if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
					terms++
				}
			}
		}
		if terms != 1 {
			t.Fatalf("Q21W2 lost-ACK retry %d terminal census=%d want exactly 1", i, terms)
		}
		if n := o.completionAudits(t); n != auditBeforeS6+1 {
			t.Fatalf("Q21W2 lost-ACK retry %d completion audits=%d want exactly one new (never synthetic)", i, n)
		}
		if q21w2ReadS6(t, fx, rid, gen, att, o.rootBase) != expected {
			t.Fatalf("Q21W2 lost-ACK retry %d PG tuple moved", i)
		}
		if snap := q21w2PGSnapshot(t, fx, rid, att); snap != before {
			t.Fatalf("Q21W2 lost-ACK retry %d changed the committed PG snapshot", i)
		}
		t.Logf("Q21W2_LOSTACK_RETRY retry=%d exact_readback=true no_new_append=true no_synthetic_audit=true pg_snapshot_identical=true", i)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	t.Log("Q21W2_LOSTACK reopened: all surfaces 200 after lost-ACK readback")
}
