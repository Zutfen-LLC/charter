//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-32 surviving clauses (.1-.4 PARTIAL at the wave-2 census): consecutive
// no-op/omitted steps at identical governing digests. The pre-existing Q-32
// drill row (pp10continuity_replay_drill_test.go replayDrillQ32) proves the
// happy composition only and stops before completion; the native Q-32 row
// (pp10continuity_recovery_replay_rows_test.go pp10RecoveryRow32) completes
// only after a manual cursor advance. This fixture adds, per no-op, isolated
// missing/wrong identity controls (digest / predecessor / rationale /
// source identity, each mutated alone against the valid plan), the
// absent-omitted-approval-then-later-revoke composition including a
// revoke-before-approval ordering refusal, exact-retry resume by identity,
// and a physical Attest/Complete/reopen leg on the two-PostgreSQL drill
// topology (positive barrier, S6 completion, guarded login requalification).
//
// Validator basis (internal/recovery/recovery.go verifyProjectedNoOp +
// Service.Step): a no_op requires Before==After, Apply==nil, a well-formed
// NoOpSource (non-zero position/digest, projected grant table, non-empty
// grant id), a chain record at exactly (position, digest) inside the fence
// gap whose transition binds (grant table, grant id), and exactly one of:
// approve+omitted_approval+empty predecessor, or
// revoke+revoke_omitted_approval+non-empty predecessor whose completed
// prepare/progress bind the same grant at the same before digest. All
// controls below refuse inside verifyProjectedNoOp, i.e. before any prepare
// append; each refusal asserts no prepare/progress/receipt and an unchanged
// AC head and governing digest.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

const q32w2AbsentGrant = "11111111-1111-4111-8111-111111111111"
const q32w2UnrelatedGrant = "22222222-2222-4222-8222-222222222222"

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q-32-W2", pp10Q32W2DrillRow})
}

func q32w2FlippedDigest(d authority.Digest) authority.Digest {
	out := d
	out[0] ^= 0xff
	if out == authority.ZeroDigest {
		out[31] = 0xff
	}
	return out
}

func q32w2Source(t *testing.T, source authority.Record, grantID string) recovery.NoOpSource {
	t.Helper()
	return recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: grantID}
}

// q32w2ExpectRefusal presents one mutated step and requires a pre-prepare
// refusal: error, no PG receipt, no AC prepare, no AC progress, AC head and
// governing digest unchanged.
func q32w2ExpectRefusal(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, rid, fenceID, label string, step recovery.StepPlan, gov authority.Digest) {
	t.Helper()
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	err = svc.Step(fx.http.ctx, fx.http.e.tenant, rid, fenceID, step)
	if err == nil {
		t.Fatalf("q32w2 %s: mutated step %q was accepted", label, step.ID)
	}
	t.Logf("Q32W2_REFUSED %s step=%s err=%v", label, step.ID, err)
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID); n != 0 {
		t.Fatalf("q32w2 %s: refusal left %d PG receipts", label, n)
	}
	chain, cerr := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if cerr != nil {
		t.Fatal(cerr)
	}
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare && rec.Kind != authority.KindReplayProgress {
			continue
		}
		var p struct {
			RecoveryID string `json:"recovery_id"`
			StepID     string `json:"step_id"`
		}
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == step.ID {
			t.Fatalf("q32w2 %s: refusal left an AC %s record for step %q", label, rec.Kind, step.ID)
		}
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if headAfter.SlotHead != headBefore.SlotHead || headAfter.AuthorityHead != headBefore.AuthorityHead {
		t.Fatalf("q32w2 %s: refusal changed AC head slot=%d/%d authority=%d/%d", label, headBefore.SlotHead, headAfter.SlotHead, headBefore.AuthorityHead, headAfter.AuthorityHead)
	}
	got, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil || got != gov {
		t.Fatalf("q32w2 %s: refusal changed governing digest err=%v equal=%t", label, err, got == gov)
	}
}

// q32w2Exercise runs the isolated controls and the consecutive
// omitted-approval -> revoke-of-omitted-approval composition, stopping
// before attestation so callers can assert the gate is still closed.
func q32w2Exercise(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, rid string, generation uint64, cap *recovery.Capture, approved, revoked authority.Record) (first, second recovery.StepPlan, gov authority.Digest) {
	t.Helper()
	if len(cap.Gap) != 2 || cap.Gap[0].Position != approved.Position || cap.Gap[1].Position != revoked.Position || cap.Gap[0].Digest != approved.Digest || cap.Gap[1].Digest != revoked.Digest {
		t.Fatalf("q32w2 gap is not exactly the omitted approval/revoke pair: image=%d gap=%d", cap.ImagePosition, len(cap.Gap))
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	approveSource := q32w2Source(t, approved, q32w2AbsentGrant)
	revokeSource := q32w2Source(t, revoked, q32w2AbsentGrant)
	first = recovery.StepPlan{ID: "q32w2-omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, approveSource), Rationale: "omitted_approval"}
	second = recovery.StepPlan{ID: "q32w2-revoke-omitted-approval", Index: 1, Predecessor: first.ID, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, revokeSource), Rationale: "revoke_omitted_approval"}

	mutatedApproval := func(id string, mutate func(*recovery.StepPlan, *recovery.NoOpSource)) recovery.StepPlan {
		step := first
		step.ID = id
		src := approveSource
		mutate(&step, &src)
		step.Affected = replayJSON(t, src)
		return step
	}
	mutatedRevoke := func(id string, mutate func(*recovery.StepPlan, *recovery.NoOpSource)) recovery.StepPlan {
		step := second
		step.ID = id
		src := revokeSource
		mutate(&step, &src)
		step.Affected = replayJSON(t, src)
		return step
	}

	// Ordering control: the revoke presented before its omitted-approval
	// predecessor completes must refuse, and must leave no prepare binding
	// the valid revoke identity (the same plan succeeds below).
	q32w2ExpectRefusal(t, fx, svc, rid, cap.FenceID, "revoke-before-approval-completed", second, gov)

	approvalControls := []struct {
		label string
		step  recovery.StepPlan
	}{
		{"approval-wrong-source-digest", mutatedApproval("q32w2-ctl-appr-srcdigest", func(_ *recovery.StepPlan, src *recovery.NoOpSource) {
			src.SourceDigest = q32w2FlippedDigest(src.SourceDigest)
		})},
		{"approval-missing-grant-id", mutatedApproval("q32w2-ctl-appr-nogrant", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { src.GrantID = "" })},
		{"approval-wrong-grant-table", mutatedApproval("q32w2-ctl-appr-table", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { src.GrantTable = "synthetic_membership_grants" })},
		{"approval-wrong-source-position", mutatedApproval("q32w2-ctl-appr-srcpos", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { src.SourcePosition = approved.Position + 1 })},
		{"approval-wrong-rationale", mutatedApproval("q32w2-ctl-appr-rationale", func(step *recovery.StepPlan, _ *recovery.NoOpSource) { step.Rationale = "revoke_omitted_approval" })},
		{"approval-nonempty-predecessor", mutatedApproval("q32w2-ctl-appr-predecessor", func(step *recovery.StepPlan, _ *recovery.NoOpSource) { step.Predecessor = "q32w2-bogus-predecessor" })},
		{"approval-before-ne-after", mutatedApproval("q32w2-ctl-appr-digests", func(step *recovery.StepPlan, _ *recovery.NoOpSource) {
			step.AfterDigest = q32w2FlippedDigest(step.AfterDigest)
		})},
	}
	for _, c := range approvalControls {
		q32w2ExpectRefusal(t, fx, svc, rid, cap.FenceID, c.label, c.step, gov)
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, first); err != nil {
		t.Fatalf("q32w2 valid omitted-approval no-op after isolated refusals: %v", err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, first, true, true)

	revokeControls := []struct {
		label string
		step  recovery.StepPlan
	}{
		{"revoke-wrong-source-digest", mutatedRevoke("q32w2-ctl-rev-srcdigest", func(_ *recovery.StepPlan, src *recovery.NoOpSource) {
			src.SourceDigest = q32w2FlippedDigest(src.SourceDigest)
		})},
		{"revoke-missing-grant-id", mutatedRevoke("q32w2-ctl-rev-nogrant", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { src.GrantID = "" })},
		{"revoke-wrong-target", mutatedRevoke("q32w2-ctl-rev-target", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { src.GrantID = q32w2UnrelatedGrant })},
		{"revoke-approval-source", mutatedRevoke("q32w2-ctl-rev-apprsrc", func(_ *recovery.StepPlan, src *recovery.NoOpSource) { *src = approveSource })},
		{"revoke-wrong-rationale", mutatedRevoke("q32w2-ctl-rev-rationale", func(step *recovery.StepPlan, _ *recovery.NoOpSource) { step.Rationale = "omitted_approval" })},
		{"revoke-wrong-predecessor", mutatedRevoke("q32w2-ctl-rev-predecessor", func(step *recovery.StepPlan, _ *recovery.NoOpSource) {
			step.Predecessor = "q32w2-nonexistent-predecessor"
		})},
		{"revoke-before-ne-after", mutatedRevoke("q32w2-ctl-rev-digests", func(step *recovery.StepPlan, _ *recovery.NoOpSource) {
			step.AfterDigest = q32w2FlippedDigest(step.AfterDigest)
		})},
	}
	for _, c := range revokeControls {
		q32w2ExpectRefusal(t, fx, svc, rid, cap.FenceID, c.label, c.step, gov)
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
		t.Fatalf("q32w2 valid revoke-of-omitted-approval no-op after isolated refusals: %v", err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, second, true, true)

	// Exact retry of the first step resumes by identity: no new receipt,
	// no new AC slot.
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, first); err != nil {
		t.Fatalf("q32w2 exact retry of completed approval no-op: %v", err)
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headAfter.SlotHead != headBefore.SlotHead {
		t.Fatalf("q32w2 exact retry changed AC head: err=%v before=%d after=%d", err, headBefore.SlotHead, headAfter.SlotHead)
	}

	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND after_digest=$3`, fx.http.e.tenant, rid, gov[:]); n != 2 {
		t.Fatalf("q32w2 identical-digest receipts=%d want=2", n)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	prepares := map[string]authority.Digest{}
	receipts := map[string]authority.Digest{}
	for _, rec := range chain {
		var p authority.ReplayPreparePayload
		if rec.Kind == authority.KindReplayPrepare && json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
			prepares[p.StepID] = rec.Digest
		}
		var prog authority.ReplayProgressPayload
		if rec.Kind == authority.KindReplayProgress && json.Unmarshal(rec.Payload, &prog) == nil && prog.RecoveryID == rid {
			receipts[prog.StepID] = prog.ReceiptDigest
		}
	}
	if prepares[first.ID] == authority.ZeroDigest || prepares[second.ID] == authority.ZeroDigest || prepares[first.ID] == prepares[second.ID] {
		t.Fatal("q32w2 consecutive no-ops lack distinct prepare digests")
	}
	if receipts[first.ID] == authority.ZeroDigest || receipts[second.ID] == authority.ZeroDigest || receipts[first.ID] == receipts[second.ID] {
		t.Fatal("q32w2 consecutive no-ops lack distinct receipt digests")
	}
	got, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil || got != gov {
		t.Fatalf("q32w2 governing digest drifted across no-ops: err=%v equal=%t", err, got == gov)
	}
	return first, second, gov
}

// q32w2Complete advances the PG cursor over the consumed no-op gap (a no_op
// has Apply==nil by validator construction, so the cursor moves only by this
// explicit, CAS-pinned operator advance — the Q-32 native / Q-33 first
// recovery shape), then attests and completes exactly.
func q32w2Complete(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, rid string, generation uint64, cap *recovery.Capture, revoked authority.Record, gov authority.Digest) {
	t.Helper()
	var pos uint64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pos); err != nil {
		t.Fatal(err)
	}
	if pos != cap.ImagePosition {
		t.Fatalf("q32w2 PG cursor=%d want captured image position %d before completion advance", pos, cap.ImagePosition)
	}
	tag, err := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, revoked.Position, cap.ImagePosition)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("q32w2 cursor advance to gap end: err=%v rows=%d", err, tag.RowsAffected())
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("q32w2 attestation: %v", err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("q32w2 completion: %v", err)
	}
	complete := pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	if complete.AttestationPosition != revoked.Position+1 {
		t.Fatalf("q32w2 attestation position=%d want gap end + 1 (%d)", complete.AttestationPosition, revoked.Position+1)
	}
	_ = gov
}

// TestPP10Q32W2SurvivingNoOpsNative is the fast native leg of the same core
// (single PostgreSQL + in-process AC, protocol drain seam). Topology
// justification: identity controls and composition are AC/PG-validator
// behavior observable natively; the physical complete/reopen leg requires
// the drill's positive barrier + guarded login requalification and is
// covered by the Q-32-W2 drill row below.
func TestPP10Q32W2SurvivingNoOpsNative(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	approved := replayAppendTransition(t, fx, "q32w2-approve-intent", "approve", q32w2AbsentGrant)
	revoked := replayAppendTransition(t, fx, "q32w2-revoke-intent", "revoke", q32w2AbsentGrant)
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	_, _, gov := q32w2Exercise(t, fx, svc, rid, generation, cap, approved, revoked)
	replayClosedSurfaces(t, fx, surfaces)
	q32w2Complete(t, fx, svc, rid, generation, cap, revoked, gov)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

func pp10Q32W2DrillRow(t *testing.T, r *drillRig) string {
	// Custody-first: registered before any fixture acquisition so it runs
	// last (LIFO) and reflects the final outcome even on a setup fatal.
	// This row creates no schema objects; Docker containers/network/
	// volumes are controller-owned by scripts/pp10_drill.sh.
	t.Cleanup(func() {
		contract := map[string]any{
			"version": "pp10-q32w2-custody-v1", "row_id": "Q-32-W2",
			"producer_sha":     os.Getenv("PP10_PRODUCER_SHA"),
			"test_owned":       []string{},
			"controller_owned": []string{"containers", "network", "volumes"},
			"partial_setup":    "fixture pools carry per-resource t.Cleanup in the shared harness; no row-owned SQL objects",
			"namespace":        os.Getenv("PP10_DRILL_NAMESPACE"),
			"cleanup_proven":   false, "test_failed": t.Failed(),
			"inherited_fixture_note": "shared drill fixture pools/schemas are disposed by harness t.Cleanup registrations; absence of controller Docker resources is proven by the controller cleanup receipt, not by this row",
			"controller_obligations": []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"},
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q32w2.json")
			f, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr == nil {
				_, err = f.Write(append(raw, '\n'))
				if cerr := f.Close(); err == nil {
					err = cerr
				}
			} else {
				err = ferr
			}
		}
		if err == nil {
			t.Logf("Q32W2_CLEANUP_CONTRACT %s", raw)
		} else {
			t.Errorf("q32w2 custody contract artifact: %v", err)
		}
	})

	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	approved := replayAppendTransition(t, fx, "q32w2-approve-intent", "approve", q32w2AbsentGrant)
	revoked := replayAppendTransition(t, fx, "q32w2-revoke-intent", "revoke", q32w2AbsentGrant)
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrier := replayBarrierStart(t, r, fx, svc, surfaces)
	if cap.ImagePosition >= approved.Position || cap.Gap[len(cap.Gap)-1].Position != revoked.Position {
		t.Fatal("q32w2 did not capture the exact omitted approval/revoke gap")
	}
	first, second, gov := q32w2Exercise(t, fx, svc, rid, generation, cap, approved, revoked)
	replayClosedSurfaces(t, fx, surfaces)
	q32w2Complete(t, fx, svc, rid, generation, cap, revoked, gov)
	// Physical reopen leg: the positive barrier disabled the serving
	// login; only exact completion + guarded requalification readmits it.
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	return replayRowNote(t, r, "Q-32-W2", map[string]any{
		"source_approval_position": approved.Position, "source_revoke_position": revoked.Position,
		"steps":                     []string{first.ID, second.ID},
		"identical_digest":          gov.String(),
		"isolated_controls":         []string{"revoke-before-approval-completed", "approval-wrong-source-digest", "approval-missing-grant-id", "approval-wrong-grant-table", "approval-wrong-source-position", "approval-wrong-rationale", "approval-nonempty-predecessor", "approval-before-ne-after", "revoke-wrong-source-digest", "revoke-missing-grant-id", "revoke-wrong-target", "revoke-approval-source", "revoke-wrong-rationale", "revoke-wrong-predecessor", "revoke-before-ne-after"},
		"exact_retry_first_step":    "resumed by identity, no new slot",
		"identical_digest_receipts": 2,
		"complete_reopen":           "attest+complete on pgA/mTLS AC; guarded requalification; all surfaces 200",
		"cursor_advance":            fmt.Sprintf("explicit CAS %d->%d (no_op Apply is nil by validator construction)", cap.ImagePosition, revoked.Position),
		"surfaces":                  len(surfaces),
	})
}
