//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-25-PHYSICAL-LEGS (charter-74 wave3, OWNER-DECISIONS decision 3): one
// drill invocation covering all four physical legs of clause Q-25 (c).01.
//
// Legs (a) behind-head, (b) same-position and (c) earlier-cursor real
// restore are the existing composed physical legs, invoked unmodified via
// replayDrillQ25: it snapshots/rolls back the pgA data directory, replays
// a >=4-record gap, exercises replaySamePositionIntent, and runs
// replayEarlierCursorCases over the five StepFault boundaries with real
// pgA restore.
//
// Leg (d) physical post-restore tamper is new: three cells (rows, receipt,
// cursor), each performing a REAL q08-snapshot/q08-rollback cycle on the
// drill rig (pp10SupplementFixture) BEFORE tampering the restored image,
// then asserting the exact refusal. The tamper assertions mirror the
// native q25w2 tamper cells (the accepted semantics); the ONLY delta is
// the real snapshot/rollback before tampering. Snapshot points are chosen
// so the restored image contains the state the tamper targets (receipt
// cell: snapshot AFTER the durable step receipt exists). After rollback
// the AC chain is monotonic: the slot-head assertions span the tamper
// refusal only, never the rollback itself.
//
// Fidelity boundary (verbatim): StepFault boundaries are injected faults
// (not os.Exit/process kill); process-kill crash fidelity belongs to the
// Q-35 arm-CRASH reservation and is NOT claimed here.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-25-PHYSICAL-LEGS", q25physDrillRow})
}

// q25physDrillRow composes legs (a)-(d) into one invocation and returns the
// row note with the parsed existing Q-25 note, the three tamper-cell
// receipts, and the physical-restore statement.
func q25physDrillRow(t *testing.T, r *drillRig) string {
	t.Helper()
	note := replayDrillQ25(t, r)
	existing := q25physParseQ25Note(t, r, note)
	cells := map[string]any{
		"rows":    q25physTamperRows(t, r),
		"receipt": q25physTamperReceipt(t, r),
		"cursor":  q25physTamperCursor(t, r),
	}
	return replayRowNote(t, r, "Q-25-PHYSICAL-LEGS", map[string]any{
		"q25_existing_note": existing,
		"tamper_cells":      cells,
		"physical_restore":  "real pgA q08 snapshot/rollback per tamper cell + inside replayDrillQ25",
		"fidelity_boundary": "StepFault boundaries are injected faults (not os.Exit/process kill); process-kill crash fidelity belongs to the Q-35 arm-CRASH reservation and is NOT claimed here.",
		"clauses":           []string{"(a) behind-head", "(b) same-position unresolved intent", "(c) earlier-cursor real restore over the five StepFault boundaries", "(d) physical post-restore tamper rows/receipt/cursor"},
		"tamper_semantics":  "native q25w2 tamper assertions mirrored; the only delta is the real q08 snapshot/rollback before tampering the restored image",
	})
}

// q25physParseQ25Note reads back the lane receipt replayDrillQ25 wrote via
// replayRowNote (row "Q-25" -> q25-replay-lane.json beside r.results) and
// returns it parsed. The returned note string is kept as a fallback field.
func q25physParseQ25Note(t *testing.T, r *drillRig, note string) map[string]any {
	t.Helper()
	name := strings.ToLower(strings.ReplaceAll("Q-25", "-", "")) + "-replay-lane.json"
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(r.results), name))
	if err != nil {
		t.Fatalf("q25phys: read existing Q-25 lane receipt %s: %v", name, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("q25phys: parse existing Q-25 lane receipt: %v", err)
	}
	parsed["_replay_note_return"] = note
	return parsed
}

func q25physSnapshot(t *testing.T, r *drillRig) {
	t.Helper()
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
}

func q25physRollback(t *testing.T, r *drillRig) {
	t.Helper()
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
}

func q25physCursor(t *testing.T, fx *pp10ContinuityFixture) replayCursorExpectation {
	t.Helper()
	var c replayCursorExpectation
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&c.position, &c.acked, &c.ackDigest); err != nil {
		t.Fatal(err)
	}
	return c
}

func q25physSlotHead(t *testing.T, fx *pp10ContinuityFixture) uint64 {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	return head.SlotHead
}

func q25physAttestationCount(t *testing.T, fx *pp10ContinuityFixture, rid string) int {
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

// q25physClosed asserts the exact refusal observations shared by all three
// tamper cells: every surface closed (sanitized 503), zero committed allow
// delta since allowBase (captured on the restored image, after rollback),
// and the protected-release gate still closed.
func q25physClosed(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, allowBase int, where string) {
	t.Helper()
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if delta := fx.counts().Allow - allowBase; delta != 0 {
		t.Fatalf("%s: committed allow delta=%d since restored-image baseline, want 0", where, delta)
	}
	replayGateClosed(t, fx)
}

// q25physRefusalTail finishes a tamper cell after the refused operation:
// attestations for the recovery must be exactly 0.
func q25physRefusalTail(t *testing.T, fx *pp10ContinuityFixture, rid, where string) {
	t.Helper()
	if n := q25physAttestationCount(t, fx, rid); n != 0 {
		t.Fatalf("%s produced %d attestations for the refused recovery, want 0", where, n)
	}
}

// q25physAdmissionDrained mirrors replayBarrierStart up to (but excluding)
// CaptureAndFence, so the tamper cells can assert that CaptureAndFence
// itself is the refusing operation on the restored image.
func q25physAdmissionDrained(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) (string, uint64) {
	t.Helper()
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("recovery admission: %v", err)
	}
	replayClosedSurfaces(t, fx, surfaces)
	replayBarrier(t, fx, svc, rid, generation)
	return rid, generation
}

// Leg (d) rows: snapshot the drained image, roll pgA back to it, tamper a
// governing row in the RESTORED image, and assert CaptureAndFence refuses
// with the AC slot head unchanged across the refusal, all surfaces closed
// with zero allow delta, and zero attestations.
func q25physTamperRows(t *testing.T, r *drillRig) map[string]any {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	rid, generation := q25physAdmissionDrained(t, fx, surfaces)

	q25physSnapshot(t, r)
	q25physRollback(t, r)

	// Restored-image witness: the governing row is in its pre-tamper state.
	var disabledNull bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["erin"]).Scan(&disabledNull); err != nil || !disabledNull {
		t.Fatalf("q25phys rows: restored image does not contain the exact pre-tamper governing row: disabled_null=%t err=%v", disabledNull, err)
	}
	allowBase := fx.counts().Allow

	tag, err := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, fx.http.e.tenant, fx.http.e.users["erin"])
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("q25phys rows: governing-row tamper fixture inactive: rows=%d err=%v", tag.RowsAffected(), err)
	}
	var tamperedNull bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["erin"]).Scan(&tamperedNull); err != nil || tamperedNull {
		t.Fatalf("q25phys rows: tamper did not land on the restored image: disabled_null=%t err=%v", tamperedNull, err)
	}

	slotBefore := q25physSlotHead(t, fx)
	svc := replayRecovery(t, fx)
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("q25phys rows: tampered projected row was fenced after real restore")
	}
	if slotAfter := q25physSlotHead(t, fx); slotAfter != slotBefore {
		t.Fatalf("q25phys rows: tamper refusal changed the AC slot head: %d -> %d", slotBefore, slotAfter)
	}
	q25physClosed(t, fx, surfaces, allowBase, "q25phys tamper-rows")
	q25physRefusalTail(t, fx, rid, "q25phys tamper-rows")
	return map[string]any{
		"tamper":                              "rows",
		"refusal":                             "CaptureAndFence refused tampered governing row in the restored image",
		"physical_restore":                    "real pgA q08 snapshot/rollback before tamper",
		"restored_image_witness":              "users.disabled_at IS NULL read back after rollback, tamper RowsAffected==1 and disabled_at NOT NULL read back before refusal",
		"recovery_id":                         rid,
		"generation":                          generation,
		"closed_surfaces":                     len(surfaces),
		"allow_delta_window":                  0,
		"attestations":                        0,
		"chain_slot_unchanged_across_refusal": true,
	}
}

// Leg (d) receipt: create a durable recovery step receipt, snapshot, roll
// pgA back (receipt present in the restored image), tamper the receipt's
// after_digest in the RESTORED image via the established replica-role
// bypass, and assert the exact Step resume refuses with the AC slot head
// unchanged across the refusal, all surfaces closed with zero allow delta,
// and zero attestations.
func q25physTamperReceipt(t *testing.T, r *drillRig) map[string]any {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	svc := replayRecovery(t, fx)
	rid, generation, cap, _ := replayBarrierStart(t, r, fx, svc, surfaces)

	m := pp10SurfaceByID(t, surfaces, "M")
	step := replayStepPlan(t, fx, rid, "q25phys-tamper-receipt", m.Grant, 0)
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("q25phys receipt: durable step receipt creation: %v", err)
	}
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID); n != 1 {
		t.Fatalf("q25phys receipt: durable receipts=%d before snapshot, want exactly 1", n)
	}

	// Snapshot AFTER the step receipt exists, so the restored image
	// contains the receipt the tamper targets.
	q25physSnapshot(t, r)
	q25physRollback(t, r)

	var restoredAfter []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID).Scan(&restoredAfter); err != nil {
		t.Fatalf("q25phys receipt: receipt absent from the restored image: %v", err)
	}
	if !equalReplayBytes(restoredAfter, step.AfterDigest[:]) {
		t.Fatal("q25phys receipt: restored receipt after_digest differs from the committed step receipt")
	}
	allowBase := fx.counts().Allow

	fakeDigest := make([]byte, 32)
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	tag, err := tx.Exec(fx.http.ctx, `UPDATE synthetic_recovery_steps SET after_digest=$4 WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID, fakeDigest)
	if err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		_ = tx.Rollback(context.Background())
		t.Fatalf("q25phys receipt: tamper changed %d rows, want exactly 1", tag.RowsAffected())
	}
	if err = tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	var tamperedAfter []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID).Scan(&tamperedAfter); err != nil || !equalReplayBytes(tamperedAfter, fakeDigest) {
		t.Fatalf("q25phys receipt: tamper did not land on the restored image: err=%v", err)
	}

	slotBefore := q25physSlotHead(t, fx)
	fresh := replayRecovery(t, fx)
	if err := fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil {
		t.Fatal("q25phys receipt: tampered PG receipt accepted on exact Step resume after real restore")
	}
	if slotAfter := q25physSlotHead(t, fx); slotAfter != slotBefore {
		t.Fatalf("q25phys receipt: tamper refusal changed the AC slot head: %d -> %d", slotBefore, slotAfter)
	}
	q25physClosed(t, fx, surfaces, allowBase, "q25phys tamper-receipt")
	q25physRefusalTail(t, fx, rid, "q25phys tamper-receipt")
	return map[string]any{
		"tamper":                              "receipt",
		"refusal":                             "exact Step resume refused tampered PG receipt after_digest in the restored image",
		"physical_restore":                    "real pgA q08 snapshot/rollback before tamper",
		"restored_image_witness":              "synthetic_recovery_steps receipt present after rollback with the exact committed after_digest; snapshot taken after the receipt was created",
		"recovery_id":                         rid,
		"generation":                          generation,
		"step_id":                             step.ID,
		"closed_surfaces":                     len(surfaces),
		"allow_delta_window":                  0,
		"attestations":                        0,
		"chain_slot_unchanged_across_refusal": true,
	}
}

// Leg (d) cursor: snapshot the drained image, roll pgA back to it, tamper
// synthetic_authority_position.acked_digest in the RESTORED image via the
// guarded writer, and assert CaptureAndFence refuses with the AC slot head
// unchanged across the refusal, all surfaces closed with zero allow delta,
// and zero attestations.
func q25physTamperCursor(t *testing.T, r *drillRig) map[string]any {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	rid, generation := q25physAdmissionDrained(t, fx, surfaces)
	pre := q25physCursor(t, fx)

	q25physSnapshot(t, r)
	q25physRollback(t, r)

	restored := q25physCursor(t, fx)
	if restored.position != pre.position || restored.acked != pre.acked || !equalReplayBytes(restored.ackDigest, pre.ackDigest) {
		t.Fatalf("q25phys cursor: restored cursor differs from the snapshot cursor: %+v want %+v", restored, pre)
	}
	allowBase := fx.counts().Allow

	fakeDigest := make([]byte, 32)
	if _, err := fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, fakeDigest); err != nil {
		t.Fatalf("q25phys cursor: guarded-writer tamper: %v", err)
	}
	tampered := q25physCursor(t, fx)
	if !equalReplayBytes(tampered.ackDigest, fakeDigest) || tampered.position != pre.position || tampered.acked != pre.acked {
		t.Fatalf("q25phys cursor: tamper did not land on the restored image: %+v", tampered)
	}

	slotBefore := q25physSlotHead(t, fx)
	svc := replayRecovery(t, fx)
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("q25phys cursor: tampered acknowledged cursor accepted after real restore")
	}
	if slotAfter := q25physSlotHead(t, fx); slotAfter != slotBefore {
		t.Fatalf("q25phys cursor: tamper refusal changed the AC slot head: %d -> %d", slotBefore, slotAfter)
	}
	q25physClosed(t, fx, surfaces, allowBase, "q25phys tamper-cursor")
	q25physRefusalTail(t, fx, rid, "q25phys tamper-cursor")
	return map[string]any{
		"tamper":                              "cursor",
		"refusal":                             "CaptureAndFence refused tampered acked_digest cursor in the restored image",
		"physical_restore":                    "real pgA q08 snapshot/rollback before tamper",
		"restored_image_witness":              "synthetic_authority_position (position, acked_position, acked_digest) read back identical after rollback; guarded-writer tamper read back before refusal",
		"recovery_id":                         rid,
		"generation":                          generation,
		"cursor_at_snapshot":                  map[string]any{"position": pre.position, "acked": pre.acked},
		"closed_surfaces":                     len(surfaces),
		"allow_delta_window":                  0,
		"attestations":                        0,
		"chain_slot_unchanged_across_refusal": true,
	}
}
