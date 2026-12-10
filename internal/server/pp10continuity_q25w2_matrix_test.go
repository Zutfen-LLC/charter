//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-25 surviving-clauses fault x observation matrix (charter-74 w2).
//
// The pre-existing Q-25 rows (pp10RecoveryRow25 / replayDrillQ25) execute
// clauses (a) behind-head, (b) same-position unresolved intent, (c) the five
// prepare/PG-receipt/progress StepFault boundaries with earlier-cursor
// restore (replayEarlierCursorCases), and (d) tamper rows/receipt/cursor --
// but as separate drivers with partial per-cell observations. This fixture
// completes the matrix in one disposable native invocation: every boundary
// cell (5 boundaries x 2 position shapes) and every tamper cell (rows,
// receipt, cursor) records ALL named observations at the interrupted and
// resumed states: exact 503 closed surfaces (M/I/L/A), zero committed allow
// delta across the fault+resume window, exact prepare/receipt/progress
// identity (pp10CheckReplayStep + replayIdentityCursor cursor identity),
// gate closed until exactly one attestation/completion, and no attestation
// at all on tamper refusals.
//
// Interruption fidelity: boundaries are REAL interruptions only at the
// established StepFault seam -- svc.Step aborts in-process at the named
// boundary (recovery.StepFault), the Service is then discarded, and an
// authenticated earlier cursor is restored (rows + cursor surrogate delete
// of the PG receipt, AC prepare/progress retained) before a FRESH
// recovery.Service resumes the exact immutable plan, mirroring the pilot
// Q-26 B-leg1 shape. A per-boundary os.Exit/process-kill cell is NOT
// constructible inside one test invocation without the reserved Q-35 CRASH
// two-invocation staged-bridge machinery (cf. pp10continuity_e1_crash_drill
// D-09-CRASH-BOUNDARY/ANCESTRY, which self-terminates with exit 23 and
// cannot carry 10 matrix cells) -- flagged for SPEC. Real data-directory
// restore legs remain replayEarlierCursorCases' custody (drill rig only);
// this native fixture claims no physical rollback or engine termination.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// q25w2Fixture replicates newPP10ContinuityFixtureFromReads with the AC
// endpoint spelled "http://ac" (no trailing slash). The shared harness
// passes "http://ac/", so every client POST targets "http://ac//append";
// the authority mux 301-redirects the double-slash path and the client
// re-issues it as a GET, yielding 405 and failing handoff.NewService's
// operator probe inside fixture creation (verified 2026-12-10 at
// d629b11: even TestPP10Q33HistoricalBridgePositive fails identically).
// This is a pre-existing native-harness defect, flagged for SPEC; the
// drill rig is unaffected (r.acURL has no trailing slash). Self-contained
// replica keeps this fixture test-only in one new file.
func q25w2Fixture(t *testing.T) *pp10ContinuityFixture {
	t.Helper()
	f := newReadsHTTP(t)
	recovery.DrainIdleExcludePrefix = "charter_test_"
	t.Cleanup(func() { recovery.DrainIdleExcludePrefix = "" })
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Provision(dir, "charter74-continuity", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	acServer := &http.Server{Handler: srv.Handler()}
	go func() { _ = acServer.Serve(ln) }()
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := authority.UnixTransport(sock)
	operatorSwitch := &pp10TransportSwitch{delegate: transport}
	operator := authority.NewClient("http://ac", genesis.DeploymentID, genesis.GenesisDigest, vk, operatorSwitch).WithOperator(op)
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	serving := authority.NewClient("http://ac", genesis.DeploymentID, genesis.GenesisDigest, vk, transport).WithLineage(lineage)
	guarded := guardedWriterPool(t, f)
	handoffService, err := handoff.NewService(operator, guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err := handoffService.Bootstrap(f.ctx, f.e.tenant, lineage.Digest()); err != nil {
		t.Fatal(err)
	}
	gate := records.NewAuthorityGate(serving)
	if err := gate.Startup(f.ctx); err != nil {
		t.Fatalf("authority gate startup: %v", err)
	}
	gated, err := NewSyntheticProtectedReadsGated(f.ctx, f.e.auth.Verifier, f.identity, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("gated composition: %v", err)
	}
	f.h = gated
	ff := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, operatorTransport: operatorSwitch, lineage: lineage, handoff: handoffService, pool: f.records, guarded: guarded, audit: f.e.st.DB, listener: ln, acServer: acServer, ac: srv, genesis: genesis, vk: vk}
	ff.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, f) }
	return ff
}

var q25w2Boundaries = []string{
	recovery.StepBoundaryPrepareAck,
	recovery.StepBoundaryPGPrecommit,
	recovery.StepBoundaryPGCommitAck,
	recovery.StepBoundaryProgressAppend,
	recovery.StepBoundaryProgressAck,
}

const q25w2InterruptionFidelity = "StepFault in-process abort at each named boundary + fresh recovery.Service resume of the exact immutable plan after restoring the earlier authenticated cursor (pilot Q-26 B-leg1 shape); per-boundary process kill (os.Exit) is not constructible in one invocation without the reserved Q-35 CRASH two-invocation staged bridge -- flagged for SPEC. No physical data-directory rollback or engine-termination claim in this native fixture."

func q25w2Want(boundary string) (receipt, progress bool) {
	receipt = boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
	progress = boundary == recovery.StepBoundaryProgressAck
	return receipt, progress
}

// q25w2ClosedObservations asserts every named observation required while a
// recovery is interrupted or refusing: all surfaces exact sanitized 503,
// zero committed allow delta since allowBase, gate not open.
func q25w2ClosedObservations(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, allowBase int, where string) {
	t.Helper()
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if delta := fx.counts().Allow - allowBase; delta != 0 {
		t.Fatalf("%s: committed allow delta=%d since recovery start, want 0", where, delta)
	}
	replayGateClosed(t, fx)
}

func q25w2AttestationCount(t *testing.T, fx *pp10ContinuityFixture, rid string) int {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindRecoveryAttestation {
			continue
		}
		var p authority.RecoveryAttestationPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
			n++
		}
	}
	return n
}

func q25w2Cursor(t *testing.T, fx *pp10ContinuityFixture) replayCursorExpectation {
	t.Helper()
	var c replayCursorExpectation
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&c.position, &c.acked, &c.ackDigest); err != nil {
		t.Fatal(err)
	}
	return c
}

// q25w2DeleteReceipt emulates the restored earlier-cursor image: the PG
// step receipt is gone while AC prepare/progress records remain (the AC
// never rewinds). Disposable-fixture surrogate only.
func q25w2DeleteReceipt(t *testing.T, fx *pp10ContinuityFixture, rid, stepID string) {
	t.Helper()
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, stepID); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if err = tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
}

func q25w2FaultStep(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, rid, fenceID, boundary string, step recovery.StepPlan) {
	t.Helper()
	var injected int
	oldFault := recovery.StepFault
	recovery.StepFault = func(got string) bool {
		if got == boundary {
			injected++
			return true
		}
		return false
	}
	stepErr := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, fenceID, step)
	recovery.StepFault = oldFault
	if stepErr == nil || injected != 1 {
		t.Fatalf("boundary %s not injected exactly once: n=%d err=%v", boundary, injected, stepErr)
	}
}

func q25w2FreshService(t *testing.T, fx *pp10ContinuityFixture) *recovery.Service {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

// Shape (a)+(c): behind-head gap, crash at boundary, restore earlier
// authenticated cursor, fresh-Service exact resume, one attestation.
func q25w2ShapeABehindHead(t *testing.T, boundary string) map[string]any {
	fx := q25w2Fixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	m := pp10SurfaceByID(t, surfaces, "M")
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(m.Grant), "", http.StatusNoContent)
	var source authority.Record
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range chain {
		if r.Kind == authority.KindRevoke && r.Position > acked {
			source = r
		}
	}
	if source.Kind == "" {
		t.Fatal("source revoke absent")
	}
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest || cap.ImagePosition != acked {
		t.Fatalf("shape-a capture mismatch: gap=%d image=%d acked=%d", len(cap.Gap), cap.ImagePosition, acked)
	}
	allowBase := fx.counts().Allow
	step := pp10ReplayExactRevoke(t, fx, source, "q25w2-a-"+boundary, "", 0)
	pre := q25w2Cursor(t, fx)
	if pre.position != acked || pre.acked != acked {
		t.Fatalf("pre-step cursor is not the authenticated captured image: %+v acked=%d", pre, acked)
	}

	q25w2FaultStep(t, fx, svc, rid, cap.FenceID, boundary, step)
	wantReceipt, wantProgress := q25w2Want(boundary)
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, wantReceipt, wantProgress)
	faultCursor := pre
	if wantReceipt {
		faultCursor.position = source.Position
	}
	replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, wantReceipt, wantProgress, &faultCursor)
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "shape-a interrupted at "+boundary)
	if n := q25w2AttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("shape-a interrupted: %d attestations before resume", n)
	}

	// Restore the earlier authenticated cursor (AC prepare/progress retained).
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	q25w2DeleteReceipt(t, fx, rid, step.ID)
	if c := q25w2Cursor(t, fx); c.position != pre.position || c.acked != pre.acked || !equalReplayBytes(c.ackDigest, pre.ackDigest) {
		t.Fatalf("restored cursor differs from authenticated pre-step cursor: %+v want %+v", c, pre)
	}

	fresh := q25w2FreshService(t, fx)
	if err := fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("shape-a exact resume after %s: %v", boundary, err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	after := pre
	after.position = source.Position
	replayIdentityCursor(t, fx, fresh, rid, generation, cap.FenceID, step, true, true, &after)
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID); n != 1 {
		t.Fatalf("shape-a resume receipts=%d want exactly 1", n)
	}
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "shape-a resumed at "+boundary)

	if err := fresh.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("shape-a attestation: %v", err)
	}
	if err := fresh.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("shape-a completion: %v", err)
	}
	if n := q25w2AttestationCount(t, fx, rid); n != 1 {
		t.Fatalf("shape-a attestations=%d want exactly 1", n)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	return map[string]any{
		"shape": "a-behind-head", "boundary": boundary, "recovery_id": rid, "generation": generation,
		"step_id": step.ID, "prepare_digest": hex.EncodeToString(mustPrepareDigest(t, fx, rid, step.ID)),
		"fault_receipt_present": wantReceipt, "fault_progress_present": wantProgress,
		"cursor_at_fault": map[string]any{"position": faultCursor.position, "acked": faultCursor.acked},
		"cursor_identity": "exact pre-step authenticated cursor restored; resume at position=acked-image+1 with acked_digest unchanged",
		"resume_receipts": 1, "closed_surfaces": len(surfaces), "allow_delta_window": 0,
		"attestations": 1, "gate": "closed until exact completion, then open-current",
	}
}

// Shape (b)+(c): same authority position with unresolved intent, crash at
// boundary on the resolve-intent step, restore earlier cursor (receipt
// deletion; cursor itself never moved), fresh-Service exact resume.
func q25w2ShapeBSamePosition(t *testing.T, boundary string) map[string]any {
	fx := q25w2Fixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentID := "q25w2-same-position-" + boundary
	pp10AppendIntentOnly(t, fx, intentID, authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "33333333-3333-4333-8333-333333333333", ActorID: fx.http.e.users["erin"]})
	headIntent, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headIntent.AuthorityHead != head.AuthorityHead {
		t.Fatal("unresolved intent changed authority position")
	}
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if cap.ImagePosition != head.AuthorityHead || len(cap.UnresolvedIntents) != 1 || cap.UnresolvedIntents[0] != intentID {
		t.Fatalf("shape-b capture mismatch: %+v", cap)
	}
	if len(cap.Gap) != 0 {
		t.Fatalf("shape-b gap=%d want 0 (same-position shape)", len(cap.Gap))
	}
	allowBase := fx.counts().Allow
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := recovery.StepPlan{
		ID: "q25w2-b-" + boundary, Index: 0, Operation: "resolve_intent",
		BeforeDigest: before, AfterDigest: before,
		Affected:  replayJSON(t, map[string]any{"intent_id": intentID, "source_intent_digest": replayIntentDigest(t, fx, intentID)}),
		Rationale: "same-position intent explicitly not carried forward",
		IntentID:  intentID, Disposition: "not_carried_forward",
	}
	pre := q25w2Cursor(t, fx)
	if pre.position != head.AuthorityHead || pre.acked != head.AuthorityHead {
		t.Fatalf("shape-b pre-step cursor is not the captured same-position image: %+v head=%d", pre, head.AuthorityHead)
	}

	q25w2FaultStep(t, fx, svc, rid, cap.FenceID, boundary, step)
	wantReceipt, wantProgress := q25w2Want(boundary)
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, wantReceipt, wantProgress)
	replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, wantReceipt, wantProgress, &pre)
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "shape-b interrupted at "+boundary)
	if n := q25w2AttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("shape-b interrupted: %d attestations before resume", n)
	}

	q25w2DeleteReceipt(t, fx, rid, step.ID)
	if c := q25w2Cursor(t, fx); c.position != pre.position || c.acked != pre.acked || !equalReplayBytes(c.ackDigest, pre.ackDigest) {
		t.Fatalf("shape-b restored cursor differs: %+v want %+v", c, pre)
	}

	fresh := q25w2FreshService(t, fx)
	if err := fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("shape-b exact resume after %s: %v", boundary, err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	replayIdentityCursor(t, fx, fresh, rid, generation, cap.FenceID, step, true, true, &pre)
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID); n != 1 {
		t.Fatalf("shape-b resume receipts=%d want exactly 1", n)
	}
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "shape-b resumed at "+boundary)

	if err := fresh.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("shape-b attestation: %v", err)
	}
	if err := fresh.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("shape-b completion: %v", err)
	}
	if n := q25w2AttestationCount(t, fx, rid); n != 1 {
		t.Fatalf("shape-b attestations=%d want exactly 1", n)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, nil)
	return map[string]any{
		"shape": "b-same-position-unresolved-intent", "boundary": boundary, "recovery_id": rid, "generation": generation,
		"step_id": step.ID, "intent_id": intentID, "disposition": step.Disposition,
		"prepare_digest":        hex.EncodeToString(mustPrepareDigest(t, fx, rid, step.ID)),
		"fault_receipt_present": wantReceipt, "fault_progress_present": wantProgress,
		"cursor_at_fault": map[string]any{"position": pre.position, "acked": pre.acked},
		"cursor_identity": "position==acked==authority head throughout (same-position shape); receipt deleted to earlier cursor, exact resume re-commits it",
		"resume_receipts": 1, "closed_surfaces": len(surfaces), "allow_delta_window": 0,
		"attestations": 1, "gate": "closed until exact completion, then open-current",
	}
}

// Clause (d): tamper rows / receipt / cursor -- each refuses, stays closed
// with zero allow, and produces no attestation for the recovery.
func q25w2TamperRows(t *testing.T) map[string]any {
	fx := q25w2Fixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	replayBarrier(t, fx, svc, rid, generation)
	allowBase := fx.counts().Allow
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if tag, terr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, fx.http.e.tenant, fx.http.e.users["erin"]); terr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("q25w2 governing-row tamper fixture inactive: %v", terr)
	}
	if _, err = svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("tampered projected row was fenced")
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headAfter.SlotHead != headBefore.SlotHead {
		t.Fatalf("tamper-rows refusal changed chain state: slot %d -> %d", headBefore.SlotHead, headAfter.SlotHead)
	}
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "tamper-rows")
	if n := q25w2AttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("tamper-rows produced %d attestations, want 0", n)
	}
	return map[string]any{"tamper": "rows", "refusal": "CaptureAndFence refused tampered governing row", "closed_surfaces": len(surfaces), "allow_delta_window": 0, "attestations": 0, "chain_slot_unchanged": true}
}

func q25w2TamperReceipt(t *testing.T) map[string]any {
	fx := q25w2Fixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	svc, rid, _, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	allowBase := fx.counts().Allow
	m := pp10SurfaceByID(t, surfaces, "M")
	step := replayStepPlan(t, fx, rid, "q25w2-tamper-receipt", m.Grant, 0)
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatal(err)
	}
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `UPDATE synthetic_recovery_steps SET after_digest=$4 WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID, make([]byte, 32)); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if err = tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil {
		t.Fatal("tampered PG receipt accepted on resume")
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headAfter.SlotHead != headBefore.SlotHead {
		t.Fatalf("tamper-receipt refusal changed chain state: slot %d -> %d", headBefore.SlotHead, headAfter.SlotHead)
	}
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "tamper-receipt")
	if n := q25w2AttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("tamper-receipt produced %d attestations, want 0", n)
	}
	return map[string]any{"tamper": "receipt", "refusal": "Step resume refused tampered PG receipt after_digest", "closed_surfaces": len(surfaces), "allow_delta_window": 0, "attestations": 0, "chain_slot_unchanged": true}
}

func q25w2TamperCursor(t *testing.T) map[string]any {
	fx := q25w2Fixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	replayBarrier(t, fx, svc, rid, generation)
	allowBase := fx.counts().Allow
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("tampered acknowledged cursor accepted")
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headAfter.SlotHead != headBefore.SlotHead {
		t.Fatalf("tamper-cursor refusal changed chain state: slot %d -> %d", headBefore.SlotHead, headAfter.SlotHead)
	}
	q25w2ClosedObservations(t, fx, surfaces, allowBase, "tamper-cursor")
	if n := q25w2AttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("tamper-cursor produced %d attestations, want 0", n)
	}
	return map[string]any{"tamper": "cursor", "refusal": "CaptureAndFence refused tampered acked_digest cursor", "closed_surfaces": len(surfaces), "allow_delta_window": 0, "attestations": 0, "chain_slot_unchanged": true}
}

func TestPP10Q25W2Matrix(t *testing.T) {
	cells := make([]map[string]any, 0, 13)
	for _, boundary := range q25w2Boundaries {
		b := boundary
		t.Run("a/"+b, func(t *testing.T) { cells = append(cells, q25w2ShapeABehindHead(t, b)) })
	}
	for _, boundary := range q25w2Boundaries {
		b := boundary
		t.Run("b/"+b, func(t *testing.T) { cells = append(cells, q25w2ShapeBSamePosition(t, b)) })
	}
	t.Run("t-rows", func(t *testing.T) { cells = append(cells, q25w2TamperRows(t)) })
	t.Run("t-receipt", func(t *testing.T) { cells = append(cells, q25w2TamperReceipt(t)) })
	t.Run("t-cursor", func(t *testing.T) { cells = append(cells, q25w2TamperCursor(t)) })

	if len(cells) != 13 {
		t.Fatalf("matrix incomplete: %d of 13 cells (5 boundaries x 2 shapes + 3 tamper)", len(cells))
	}
	receipt := map[string]any{
		"row": "Q-25", "fixture": "q25w2", "producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
		"clauses":                     []string{"(a) behind head", "(b) same authority position with unresolved intent", "(c) crash at each prepare/PG receipt/progress boundary + restore earlier authenticated cursor", "(d) tamper rows/receipt/cursor"},
		"paths":                       "M/I/L/A",
		"cells":                       cells,
		"cell_count":                  len(cells),
		"interruption_fidelity":       q25w2InterruptionFidelity,
		"named_observations_per_cell": []string{"closed surfaces 503 (M/I/L/A)", "no allow (delta=0 across fault+resume/refusal window)", "exact resume receipts (exactly 1)", "cursor identity (position/acked/acked_digest exact)"},
		"backend":                     "native PostgreSQL/in-process AC; StepFault abort + fresh-Service resume; not topology or data-directory rollback qualification",
	}
	b, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PP10_Q25W2_MATRIX %s", b)
	if dir := os.Getenv("PP10_Q25W2_LANE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		pretty, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "q25w2-matrix-receipt.json"), pretty, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
