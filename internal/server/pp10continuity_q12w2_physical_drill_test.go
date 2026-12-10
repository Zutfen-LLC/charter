//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-12-PHYSICAL-COMPOSITE", drillQ12W2PhysicalComposite})
}

// Q-12 PHYSICAL COMPOSITE (wave-2 successor for the surviving PARTIAL cells
// Q-12-scenario.01 / -disclosure.01 / -audit.01 / -ac.01).
//
// The in-process Q-12 surrogate (TestPP10ContinuityQualification/t=Q-12,
// pp10RecoveryRow12) and the Q-FX-RECOVERY-READY physical row already
// executed at their recorded producers: the former is scoped to the
// in-process synthetic AC (its "ready"/closed label is not an independent
// physical readiness assertion), and the latter proves the unauthorized
// constructor and the tampered-digest capture refusal on the two-PostgreSQL
// + mTLS-AC rig but never reads a protected surface. This row adds the
// missing successor PHYSICAL per-surface readiness composite on that rig:
//
//   - scenario: positive M/I/L/A reads first (sensitivity), then an
//     authorized admission, an unauthorized serving-lineage recovery
//     attempt (recovery.NewService refuses the serving client), and a
//     tampered/foreign acked digest on the guarded image; the authorized
//     capture must refuse at R2 with the exact product error.
//   - disclosure: after EACH leg, every surface (M/I/L/A) returns the exact
//     sanitized 503 body {"error":"unavailable"} with no gate-state token,
//     no digest/position metadata, no tenant/grant identity and no
//     protected bytes. The closed gate maps to 503 (records.ErrGateClosed
//     -> synthetic unavailable), never the open-gate 404 non-revelation
//     shape (404 is reserved for open-gate unknown/revoked-scope answers);
//     exact-body equality plus the token sweep pin that distinction.
//   - audit: zero allow delta per surface and tenant-wide across both
//     refusal loops, with the durable refusal/unknown ledger advancing by
//     exactly one per surface call (drillRequireClosedRelease).
//   - ac: the operator head and the complete signed chain are unchanged
//     across the unauthorized attempt, the tamper and the refused capture
//     (no recovery fence is appended), and the PostgreSQL markers
//     (position/acked/digest/root) are unchanged except for the fixture's
//     own deliberate one-byte digest tamper, which the refused capture
//     must not "repair" or advance.
//
// Ordering boundary (explicit omission, not a silent gap): the tampered
// capture can only reach the R2 check after the positive physical barrier
// (replayBarrier -> pp10PositiveBarrier), which NOLOGINs and terminates
// the serving role by design — the same ordering Q-FX-RECOVERY-READY
// proved. Post-barrier per-surface HTTP reads are therefore not asserted
// (no serving login exists to make them); post-capture readiness is
// asserted instead through the guarded-pool GateStateFor evaluation
// (RECOVERY_PENDING, C8-first in records AuthorityGate.evaluate), the
// unchanged guarded image markers, and the unchanged signed chain. The
// per-surface HTTP assertions for the tampered image run pre-barrier,
// while the serving stack is live and the gate is already
// RECOVERY_PENDING, so the refusal shape asserted is the product's.
func drillQ12W2PhysicalComposite(t *testing.T, rig *drillRig) string {
	custody := fxStartCustody(t, rig, "Q-12-PHYSICAL-COMPOSITE")
	fx := fxScopedDrillFixture(t, rig, rig.lineage, custody, "target")
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	if len(surfaces) != 4 {
		t.Fatalf("Q12W2 surface census=%d want=4", len(surfaces))
	}
	// Positive sensitivity control: every surface serves exactly, +1 allow
	// each, only while the gate is OPEN_CURRENT.
	for _, s := range surfaces {
		q06SurfaceRead(t, fx, s)
	}
	t.Log("Q12W2_CHECK_00 positive M/I/L/A served exact with one allow each")

	baseline := q12w2Snapshot(t, fx, rig)
	if baseline.image.position != baseline.image.acked ||
		baseline.image.acked != baseline.head.AuthorityHead ||
		!bytes.Equal(baseline.image.digest, baseline.head.AuthorityHeadDigest[:]) {
		t.Fatal("Q12W2 baseline markers/head disagree")
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)

	svc := replayRecovery(t, fx)
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil || rid == "" || gen == 0 {
		t.Fatalf("Q12W2 admission: %v", err)
	}
	admitted := q12w2Snapshot(t, fx, rig)
	// Product shape at this head (records.RunFenceAppend): admission is a
	// two-record fence append — P0 fence_pending (slot N+1, binding the
	// exact P1 request) then P1 recovery_admission (slot N+2) — not the
	// single-record append the pre-F8 FX row observed. Pin that shape
	// exactly, including both payloads and the untouched authority head.
	if admitted.head.SlotHead != baseline.head.SlotHead+2 ||
		admitted.head.AuthorityHead != baseline.head.AuthorityHead ||
		admitted.head.AuthorityHeadDigest != baseline.head.AuthorityHeadDigest ||
		!admitted.head.RecoveryActive ||
		admitted.head.ControlSlot.Kind != "recovery" ||
		admitted.head.ControlSlot.ID != rid ||
		admitted.head.ControlSlot.Generation != gen ||
		admitted.head.ControlSlot.Stage != "admitted" ||
		!reflect.DeepEqual(admitted.chain[:len(baseline.chain)], baseline.chain) ||
		len(admitted.chain) != len(baseline.chain)+2 {
		t.Fatal("Q12W2 admission did not append exactly the pending+admission fence records")
	}
	pend := admitted.chain[len(baseline.chain)]
	adm := admitted.chain[len(admitted.chain)-1]
	if pend.Kind != authority.KindFencePending || adm.Kind != authority.KindRecoveryAdmission {
		t.Fatalf("Q12W2 admission suffix kinds=%s,%s want=%s,%s", pend.Kind, adm.Kind, authority.KindFencePending, authority.KindRecoveryAdmission)
	}
	var pendPayload authority.FencePendingPayload
	var admPayload authority.RecoveryAdmissionPayload
	if json.Unmarshal(pend.Payload, &pendPayload) != nil ||
		pendPayload.ControlClass != "recovery" || pendPayload.OpID != rid || pendPayload.Generation != gen ||
		pendPayload.Request.Kind != authority.KindRecoveryAdmission ||
		pendPayload.Request.TenantID != tenant ||
		pendPayload.Request.ExpectedSlot != baseline.head.SlotHead+2 ||
		pendPayload.Request.ExpectedAuthorityHead != baseline.head.AuthorityHead ||
		pendPayload.Request.Admission == nil ||
		pendPayload.Request.Admission.Kind != "recovery" || pendPayload.Request.Admission.ID != rid || pendPayload.Request.Admission.Generation != gen {
		t.Fatal("Q12W2 fence_pending payload does not bind the exact admission request")
	}
	if json.Unmarshal(adm.Payload, &admPayload) != nil ||
		admPayload.RecoveryID != rid || admPayload.Generation != gen ||
		admPayload.PriorLineage != baseline.head.ActiveLineage {
		t.Fatal("Q12W2 recovery_admission payload identity/prior-lineage mismatch")
	}
	if !reflect.DeepEqual(admitted.image, baseline.image) {
		t.Fatal("Q12W2 admission changed PostgreSQL markers")
	}
	q12w2RequirePending(t, fx)
	t.Logf("Q12W2_CHECK_01 admitted rid=%s gen=%d slots=%d", rid, gen, admitted.head.SlotHead)

	// Leg 1: unauthorized actor (serving-lineage client) recovery attempt.
	bad, err := recovery.NewService(fx.serving, fx.guarded)
	if bad != nil || err == nil || err.Error() != "recovery requires operator-class authority client" {
		t.Fatalf("Q12W2 unauthorized serving-lineage constructor: svc=%v err=%v", bad, err)
	}
	custody.record(t, map[string]any{"event": "unauthorized-constructor-refused", "phase": "unauthorized-leg"})
	q12w2RequireUnchanged(t, fx, rig, admitted, "unauthorized-constructor")
	q12w2ClosedAll(t, fx, surfaces, "unauthorized-constructor")
	q12w2RequireUnchanged(t, fx, rig, admitted, "unauthorized-constructor-closed-reads")
	q12w2RequirePending(t, fx)
	t.Log("Q12W2_CHECK_02 unauthorized actor: M/I/L/A exact sanitized 503, zero allow, authority and markers unchanged")

	// Leg 2: tampered/foreign acked digest on the guarded image. Exactly
	// one byte flips; every other marker and the signed chain stay put.
	origDigest := append([]byte(nil), admitted.image.digest...)
	tampered := append([]byte(nil), origDigest...)
	tampered[0] ^= 1
	if len(tampered) != 32 || bytes.Equal(tampered, origDigest) || bytes.Equal(tampered, admitted.head.AuthorityHeadDigest[:]) {
		t.Fatal("Q12W2 tamper construction malformed")
	}
	if _, err := fx.guarded.Exec(ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, tenant, tampered); err != nil {
		t.Fatalf("Q12W2 tamper exec: %v", err)
	}
	custody.record(t, map[string]any{"event": "acked-digest-tampered", "phase": "tampered-leg"})
	tamperedSnap := q12w2Snapshot(t, fx, rig)
	if !bytes.Equal(tamperedSnap.image.digest, tampered) ||
		tamperedSnap.image.position != admitted.image.position ||
		tamperedSnap.image.acked != admitted.image.acked ||
		!bytes.Equal(tamperedSnap.image.root, admitted.image.root) ||
		!reflect.DeepEqual(tamperedSnap.head, admitted.head) ||
		!reflect.DeepEqual(tamperedSnap.chain, admitted.chain) {
		t.Fatal("Q12W2 tamper changed more than the acknowledged digest byte")
	}
	q12w2RequirePending(t, fx)
	q12w2ClosedAll(t, fx, surfaces, "tampered-image")
	q12w2RequireUnchanged(t, fx, rig, tamperedSnap, "tampered-image-closed-reads")
	q12w2RequirePending(t, fx)
	t.Log("Q12W2_CHECK_03 tampered image: M/I/L/A exact sanitized 503, zero allow, authority and tampered markers unchanged")

	// Positive physical barrier, then the authorized capture must refuse
	// at R2 on the tampered/foreign digest without changing anything.
	barrier := replayBarrier(t, fx, svc, rid, gen)
	if barrier.ControlID != rid || barrier.Generation != gen || barrier.Lineage != fx.lineage.Digest() || barrier.RemainingBackends != 0 || barrier.PreparedRemaining != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("Q12W2 physical barrier mismatch")
	}
	q12w2RequireUnchanged(t, fx, rig, tamperedSnap, "post-barrier")
	fenceAllowsBefore := q12w2FenceAllows(t, fx)
	capture, err := svc.CaptureAndFence(ctx, tenant, rid, gen)
	if capture != nil || err == nil || err.Error() != "R2 refused: PostgreSQL acknowledged digest does not match verified AC record" {
		t.Fatalf("Q12W2 tampered capture: capture=%v err=%v", capture, err)
	}
	custody.record(t, map[string]any{"event": "tampered-capture-refused-r2", "phase": "tampered-leg"})
	q12w2RequireUnchanged(t, fx, rig, tamperedSnap, "tampered-capture-refused")
	if got := q12w2FenceAllows(t, fx); got != fenceAllowsBefore {
		t.Fatalf("Q12W2 refused capture wrote fence audit rows: before=%d after=%d", fenceAllowsBefore, got)
	}
	after := q12w2Snapshot(t, fx, rig)
	for _, rec := range after.chain {
		if rec.Kind == authority.KindRecoveryFence {
			t.Fatal("Q12W2 recovery fence appended for a tampered/foreign image")
		}
	}
	q12w2RequirePending(t, fx)
	t.Logf("Q12W2_CHECK_04 capture refused R2 exact; no fence; chain slots=%d markers position=%d acked=%d still RECOVERY_PENDING", after.head.SlotHead, after.image.position, after.image.acked)

	return "Q-12 physical readiness composite on two-PostgreSQL+mTLS-AC rig: positive M/I/L/A sensitivity; unauthorized serving-lineage recovery refused at construction and tampered/foreign acked digest refused at capture (exact R2 product error, no fence); after each leg M/I/L/A returned the exact sanitized 503 unavailable body with no gate-state/digest/position/identity disclosure and zero allow (one durable refusal/unknown per surface); operator head, complete signed chain and PostgreSQL markers unchanged across both refusals (except the fixture's deliberate one-byte tamper); post-barrier HTTP reads omitted by design (positive barrier NOLOGIN-terminates the serving role) with post-capture readiness asserted via guarded RECOVERY_PENDING evaluation"
}

type q12w2SnapshotState struct {
	image fxReadyImage
	head  authority.HeadInfo
	chain []authority.Record
}

// q12w2Snapshot brackets a guarded-pool marker read with two operator
// Head/Chain reads on the same mTLS client; a changed head across the
// bracket refuses. The Head is mTLS-authenticated, not signed; the chain
// itself is pinned-key verified.
func q12w2Snapshot(t *testing.T, fx *pp10ContinuityFixture, rig *drillRig) q12w2SnapshotState {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	first, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("Q12W2 operator head: %v", err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatalf("Q12W2 operator chain: %v", err)
	}
	last, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("Q12W2 operator second head: %v", err)
	}
	first, last = fxReadyHead(first), fxReadyHead(last)
	if !reflect.DeepEqual(first, last) {
		t.Fatal("Q12W2 operator head changed across signed-chain bracket")
	}
	if first.GenesisDigest != rig.genesis.GenesisDigest || uint64(len(chain)) != first.SlotHead || len(chain) == 0 {
		t.Fatal("Q12W2 chain census/genesis mismatch")
	}
	if err := fx.operator.VerifyChain(chain, first); err != nil {
		t.Fatalf("Q12W2 signed chain verify: %v", err)
	}
	var position uint64
	var positioned authority.Digest
	for i, rec := range chain {
		if rec.Slot != uint64(i+1) || rec.TenantID != tenant || rec.DeploymentID != rig.genesis.DeploymentID || rec.DigestOf() != rec.Digest || !rec.VerifySignature(rig.vk) {
			t.Fatalf("Q12W2 signed chain identity/link mismatch at slot %d", i+1)
		}
		if rec.Kind.IsAuthority() {
			position, positioned = rec.Position, rec.Digest
		}
	}
	if position != first.AuthorityHead || positioned != first.AuthorityHeadDigest {
		t.Fatal("Q12W2 positioned head digest mismatch")
	}
	return q12w2SnapshotState{image: fxReadyReadImage(t, fx), head: first, chain: chain}
}

func q12w2RequireUnchanged(t *testing.T, fx *pp10ContinuityFixture, rig *drillRig, want q12w2SnapshotState, phase string) {
	t.Helper()
	got := q12w2Snapshot(t, fx, rig)
	if !reflect.DeepEqual(got.image, want.image) || !reflect.DeepEqual(got.head, want.head) || !reflect.DeepEqual(got.chain, want.chain) {
		t.Fatalf("Q12W2 %s changed image/head/chain", phase)
	}
}

func q12w2RequirePending(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	if got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); got != records.GateRecoveryPending {
		t.Fatalf("Q12W2 guarded readiness=%s want RECOVERY_PENDING", got)
	}
}

// q12w2ClosedAll asserts the §13 Q-12 readiness cell on every surface:
// exact sanitized 503, zero allow (per surface inside
// drillRequireClosedRelease, tenant-wide membership allow here), one
// durable refusal/unknown per call (inside drillRequireClosedRelease),
// and no gate-state or protected-data disclosure in the body.
func q12w2ClosedAll(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, phase string) {
	t.Helper()
	allowBefore := fx.counts().Allow
	for _, s := range surfaces {
		body := drillRequireClosedRelease(t, fx, s)
		if body != "{\"error\":\"unavailable\"}\n" {
			t.Fatalf("Q12W2 %s %s refusal body=%q want exact sanitized unavailable", phase, s.ID, body)
		}
		for _, token := range []string{
			"OPEN_CURRENT", "CLOSED_CONFLICT", "CLOSED_UNVERIFIED",
			"CLOSED_TRANSITION", "CLOSED_LINEAGE", "RECOVERY_PENDING",
			"gate", "digest", "position", "protected fixture body",
			fx.http.e.tenant, s.Grant,
		} {
			if token != "" && strings.Contains(body, token) {
				t.Fatalf("Q12W2 %s %s refusal disclosed %q", phase, s.ID, token)
			}
		}
	}
	if got := fx.counts().Allow; got != allowBefore {
		t.Fatalf("Q12W2 %s tenant-wide allow delta=%d want=0", phase, got-allowBefore)
	}
}

func q12w2FenceAllows(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	var n int
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='fence' AND outcome='allow'`, fx.http.e.tenant).Scan(&n); err != nil {
		t.Fatalf("Q12W2 fence audit census: %v", err)
	}
	return n
}
