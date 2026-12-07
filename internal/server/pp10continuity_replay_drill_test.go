//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q-25", replayDrillQ25},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q-31", replayDrillQ31},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q-32", replayDrillQ32},
	)
}

type replayBarrierRequest struct {
	TenantID   string           `json:"tenant_id"`
	RecoveryID string           `json:"recovery_id"`
	Generation uint64           `json:"generation"`
	Lineage    authority.Digest `json:"lineage"`
}

type replayBarrierEvidence struct {
	DatabaseSystemIdentifier string `json:"database_system_identifier"`
	TenantID                 string `json:"tenant_id"`
	RecoveryID               string `json:"recovery_id"`
	Generation               uint64 `json:"generation"`
	Lineage                  string `json:"lineage"`
	ServingRole              string `json:"serving_role"`
	RoleNoLogin              bool   `json:"role_no_login"`
	OldCredentialRejected    bool   `json:"old_credential_rejected"`
	BackendInventory         []struct {
		PID     int32  `json:"pid"`
		Outcome string `json:"outcome"`
		State   string `json:"state"`
	} `json:"backend_inventory"`
	PreparedResolved bool `json:"prepared_resolved"`
	TerminalCensus   bool `json:"terminal_census"`
}

func replayBarrier(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, recoveryID string, generation uint64) pp10BarrierReceipt {
	t.Helper()
	receipt := pp10PositiveBarrier(t, fx, recoveryID, generation)
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, recoveryID, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: mustPP10JSON(t, receipt),
	}); err != nil {
		t.Fatalf("admission-bound verified drain: %v", err)
	}
	return receipt
}

func replayRecovery(t *testing.T, fx *pp10ContinuityFixture) *recovery.Service {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("recovery service: %v", err)
	}
	return svc
}

func replayClosedSurfaces(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) {
	t.Helper()
	for _, surface := range surfaces {
		before := pp10SurfaceAllows(t, fx, surface)
		body := fx.http.call(t, "alice", http.MethodGet, surface.Path, "", http.StatusServiceUnavailable)
		if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, surface) != before {
			t.Fatalf("%s closed refusal was not sanitized or committed an allow", surface.ID)
		}
	}
}

func replayIdentity(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, recoveryID string, generation uint64, fenceID string, step recovery.StepPlan, wantReceipt, wantProgress bool) {
	t.Helper()
	replayIdentityCursor(t, fx, svc, recoveryID, generation, fenceID, step, wantReceipt, wantProgress, nil)
}

type replayCursorExpectation struct {
	position, acked uint64
	ackDigest       []byte
}

func replayIdentityCursor(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, recoveryID string, generation uint64, fenceID string, step recovery.StepPlan, wantReceipt, wantProgress bool, expected *replayCursorExpectation) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var prep *authority.Record
	var prepPayload authority.ReplayPreparePayload
	var progress *authority.ReplayProgressPayload
	for i := range chain {
		rec := chain[i]
		switch rec.Kind {
		case authority.KindReplayPrepare:
			var got authority.ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &got) == nil && got.RecoveryID == recoveryID && got.StepID == step.ID {
				x := rec
				prep = &x
				prepPayload = got
			}
		case authority.KindReplayProgress:
			var got authority.ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &got) == nil && got.RecoveryID == recoveryID && got.StepID == step.ID {
				x := got
				progress = &x
			}
		}
	}
	if prep == nil || prepPayload.Generation != generation || prepPayload.FenceID != fenceID || prepPayload.StepIndex != step.Index || prepPayload.Predecessor != step.Predecessor || prepPayload.Operation != step.Operation || prepPayload.BeforeDigest != step.BeforeDigest || prepPayload.AfterDigest != step.AfterDigest || prepPayload.Rationale != step.Rationale || string(prepPayload.Affected) != string(step.Affected) {
		t.Fatal("AC prepare does not exactly bind owner/fence/index/predecessor/operation/projection")
	}
	var stepIndex uint64
	var prepareBytes, afterBytes []byte
	err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT step_index,prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, recoveryID, step.ID).Scan(&stepIndex, &prepareBytes, &afterBytes)
	if wantReceipt {
		if err != nil || stepIndex != step.Index || !equalReplayBytes(prepareBytes, prep.Digest[:]) || !equalReplayBytes(afterBytes, step.AfterDigest[:]) {
			t.Fatalf("local replay receipt mismatch: index=%d err=%v", stepIndex, err)
		}
	} else if err == nil {
		t.Fatal("local receipt exists before PG commit")
	}
	if wantProgress {
		if progress == nil || progress.Generation != generation || progress.FenceID != fenceID || progress.PrepareDigest != prep.Digest || progress.AfterDigest != step.AfterDigest || progress.IntentID != step.IntentID || progress.Disposition != step.Disposition {
			t.Fatal("AC progress does not exactly bind the committed receipt and prepare")
		}
		joined := append(append([]byte(nil), prepareBytes...), afterBytes...)
		if wantReceipt && progress.ReceiptDigest != authority.Digest(sha256.Sum256(joined)) {
			t.Fatal("AC progress receipt digest differs from exact local receipt")
		}
	} else if progress != nil {
		t.Fatal("AC progress exists before progress append")
	}
	if !wantReceipt && err != nil && err != pgx.ErrNoRows {
		t.Fatalf("receipt absence query failed unexpectedly: %v", err)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !head.RecoveryActive || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != recoveryID || head.ControlSlot.Generation != generation {
		t.Fatal("AC recovery control slot/owner/generation changed before terminal completion")
	}
	var pos, acked uint64
	var ackDigest []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pos, &acked, &ackDigest); err != nil {
		t.Fatal(err)
	}
	if expected == nil {
		if pos != acked {
			t.Fatalf("replay cursor is split: position=%d acked=%d", pos, acked)
		}
	} else if pos != expected.position || acked != expected.acked || !equalReplayBytes(ackDigest, expected.ackDigest) {
		t.Fatalf("replay cursor differs from exact prepared state: position=%d want=%d acked=%d want=%d digest_equal=%t", pos, expected.position, acked, expected.acked, equalReplayBytes(ackDigest, expected.ackDigest))
	}
}

func equalReplayBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func replayStepPlan(t *testing.T, fx *pp10ContinuityFixture, rid, id, grantID string, index uint64) recovery.StepPlan {
	t.Helper()
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	invalidation := recovery.Invalidation{GrantTable: "synthetic_membership_grants", GrantID: grantID, Reason: "uncertain"}
	// The canonical digest includes every metadata column, including created_at.
	// Preview and committed application must use the same exact prepared value.
	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	apply := func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO synthetic_grant_invalidations(tenant_id,grant_table,grant_id,recovery_id,reason,created_at) VALUES($1,$2,$3,$4,'uncertain',$5) ON CONFLICT DO NOTHING`, fx.http.e.tenant, invalidation.GrantTable, invalidation.GrantID, rid, createdAt)
		return err
	}
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = apply(fx.http.ctx, tx); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(fx.http.ctx, tx, fx.http.e.tenant)
	_ = tx.Rollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return recovery.StepPlan{ID: id, Index: index, Operation: "invalidate_stale", BeforeDigest: before, AfterDigest: after, Affected: mustReplayJSON(t, invalidation), Rationale: "uncertain", Apply: apply}
}

func mustReplayJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func replayBarrierStart(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, svc *recovery.Service, surfaces []pp10Surface) (string, uint64, *recovery.Capture, pp10BarrierReceipt) {
	t.Helper()
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("recovery admission: %v", err)
	}
	replayClosedSurfaces(t, fx, surfaces)
	receipt := replayBarrier(t, fx, svc, rid, generation)
	cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation)
	if err != nil {
		t.Fatalf("recovery capture/fence: %v", err)
	}
	return rid, generation, cap, receipt
}

func replayRowNote(t *testing.T, r *drillRig, row string, details any) string {
	t.Helper()
	if r == nil {
		b, err := json.Marshal(map[string]any{"row": row, "producer_sha": os.Getenv("PP10_PRODUCER_SHA"), "backend": "native PostgreSQL/in-process AC; not topology qualification", "details": details})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("PP10_REPLAY_NATIVE %s", b)
		return row + " native replay assertions passed"
	}
	parent := filepath.Dir(r.results)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatalf("create result directory: %v", err)
	}
	producer := os.Getenv("PP10_PRODUCER_SHA")
	receipt := map[string]any{"row": row, "producer_sha": producer, "details": details}
	b, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	name := strings.ToLower(strings.ReplaceAll(row, "-", "")) + "-replay-lane.json"
	if err := os.WriteFile(filepath.Join(parent, name), b, 0o600); err != nil {
		t.Fatalf("write lane receipt: %v", err)
	}
	return fmt.Sprintf("%s replay evidence captured; producer=%s", row, producer)
}

func replayGateClosed(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	gate := records.NewAuthorityGate(fx.serving)
	if state := gate.GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); state == records.GateOpenCurrent {
		t.Fatal("protected-release gate opened before exact recovery completion")
	}
}

func replayGapRevokes(t *testing.T, fx *pp10ContinuityFixture, svc *recovery.Service, rid string, generation uint64, cap *recovery.Capture, surfaces []pp10Surface) error {
	byGrant := make(map[string]pp10Surface, 2*len(surfaces))
	for _, surface := range surfaces {
		identity := surface.Grant
		if surface.ID == "I" {
			// The inspection transition records the request row id as its
			// applied target (plan.grantID is empty; beforeRow/afterRow
			// resolve synthetic_inspection_requests.id). Map both the
			// request id and the grant id so a gap revoke can be resolved
			// from either the transition GrantID or its applied state.
			var requestID string
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, fx.http.e.tenant, surface.Grant).Scan(&requestID); err != nil {
				return fmt.Errorf("inspection request identity: %w", err)
			}
			if _, exists := byGrant[requestID]; exists {
				return fmt.Errorf("duplicate surface identity")
			}
			byGrant[requestID] = surface
		}
		if _, exists := byGrant[identity]; exists {
			return fmt.Errorf("duplicate surface identity")
		}
		byGrant[identity] = surface
	}
	var initialPosition, initialAcked uint64
	var initialAckDigest []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&initialPosition, &initialAcked, &initialAckDigest); err != nil {
		return err
	}
	if initialPosition != cap.ImagePosition || initialAcked != cap.ImagePosition {
		return fmt.Errorf("initial replay cursor differs from captured image: position=%d acked=%d image=%d", initialPosition, initialAcked, cap.ImagePosition)
	}
	seen := make(map[string]bool, len(surfaces))
	index := uint64(0)
	predecessor := ""
	for _, source := range cap.Gap {
		if source.Kind != authority.KindRevoke {
			continue
		}
		var transition authority.TransitionPayload
		if err := json.Unmarshal(source.Payload, &transition); err != nil {
			return fmt.Errorf("decode source revoke: %w", err)
		}
		surface, ok := byGrant[transition.GrantID]
		if !ok {
			// Inspection revokes carry the request row identity in the
			// applied state, not in TransitionPayload.GrantID.
			var applied struct {
				GrantID string `json:"grant_id"`
			}
			if json.Unmarshal(transition.Applied, &applied) == nil && applied.GrantID != "" {
				surface, ok = byGrant[applied.GrantID]
			}
		}
		if !ok || transition.Kind != "revoke" {
			return fmt.Errorf("gap revoke does not map to an exercised surface")
		}
		if seen[surface.ID] {
			return fmt.Errorf("duplicate gap revoke for %s", surface.ID)
		}
		seen[surface.ID] = true
		table := "synthetic_read_grants"
		id := transition.GrantID
		if surface.ID == "M" {
			table = "synthetic_membership_grants"
		} else if surface.ID == "I" {
			table = "synthetic_inspection_requests"
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, fx.http.e.tenant, surface.Grant).Scan(&id); err != nil {
				return fmt.Errorf("inspection request identity: %w", err)
			}
		}
		if transition.GrantTable != table {
			return fmt.Errorf("gap revoke table mismatch for %s", surface.ID)
		}
		var position uint64
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position); err != nil {
			return err
		}
		if position+1 != source.Position {
			return fmt.Errorf("non-contiguous replay source position: local=%d source=%d", position, source.Position)
		}
		at := time.Now().UTC()
		apply := func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE `+table+` SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, fx.http.e.tenant, id, at)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("revoke replay changed %d rows", tag.RowsAffected())
			}
			tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, position)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("cursor replay changed %d rows", tag.RowsAffected())
			}
			return nil
		}
		before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
		if err != nil {
			return err
		}
		tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
		if err != nil {
			return err
		}
		if err = apply(fx.http.ctx, tx); err != nil {
			_ = tx.Rollback(context.Background())
			return err
		}
		after, err := records.GoverningDigest(fx.http.ctx, tx, fx.http.e.tenant)
		_ = tx.Rollback(context.Background())
		if err != nil {
			return err
		}
		affected, _ := json.Marshal(map[string]any{"source_position": source.Position, "source_digest": source.Digest, "grant_table": table, "grant_id": id})
		step := recovery.StepPlan{ID: fmt.Sprintf("q25-replay-%02d-%s", index, surface.ID), Index: index, Predecessor: predecessor, Operation: "apply_narrowing", BeforeDigest: before, AfterDigest: after, Affected: affected, Rationale: "recorded revoke exact before/after", Apply: apply}
		if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			return fmt.Errorf("step %s: %w", step.ID, err)
		}
		// The applied cursor advances atomically with each receipt; the image
		// acknowledgment remains unchanged until the S6 completion transaction.
		replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, true, true, &replayCursorExpectation{position: source.Position, acked: cap.ImagePosition, ackDigest: initialAckDigest})
		predecessor = step.ID
		index++
	}
	if index != 4 {
		return fmt.Errorf("replayed %d revocations; expected 4", index)
	}
	var position, acked uint64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
		return err
	}
	if position != cap.Gap[len(cap.Gap)-1].Position || acked != cap.ImagePosition {
		return fmt.Errorf("replay cursor differs from prepared gap: position=%d acked=%d", position, acked)
	}
	return nil
}

func replaySamePositionIntent(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, surfaces []pp10Surface, suffix string) map[string]any {
	t.Helper()
	ctx := fx.http.ctx
	headBefore, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentID := "replay-same-position-" + suffix
	transition := authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "33333333-3333-4333-8333-333333333333", ActorID: "replay-fixture", IntentID: intentID}
	_, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: headBefore.SlotHead + 1, ExpectedAuthorityHead: headBefore.AuthorityHead, Payload: replayJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})})
	if err != nil {
		t.Fatalf("append same-position unresolved intent: %v", err)
	}
	headIntent, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || headIntent.AuthorityHead != headBefore.AuthorityHead {
		t.Fatal("intent changed authority position")
	}
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrierReceipt := replayBarrierStart(t, r, fx, svc, surfaces)
	if cap.ImagePosition != headIntent.AuthorityHead || len(cap.UnresolvedIntents) != 1 || cap.UnresolvedIntents[0] != intentID {
		t.Fatalf("same-position unresolved intent shape missing: image=%d head=%d intents=%v", cap.ImagePosition, headIntent.AuthorityHead, cap.UnresolvedIntents)
	}
	before, err := records.GoverningDigest(ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentDigest := replayIntentDigest(t, fx, intentID)
	resolve := recovery.StepPlan{ID: "resolve-intent-" + suffix, Index: 0, Operation: "resolve_intent", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, map[string]any{"intent_id": intentID, "source_intent_digest": intentDigest}), Rationale: "same-position intent explicitly not carried forward", IntentID: intentID, Disposition: "not_carried_forward"}
	if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, resolve); err != nil {
		t.Fatalf("resolve same-position intent: %v", err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, resolve, true, true)
	var grantID string
	if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 ORDER BY id LIMIT 1`, fx.http.e.tenant).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	second := replayStepPlan(t, fx, rid, "between-steps-"+suffix, grantID, 1)
	second.Predecessor = resolve.ID
	previousFault := recovery.StepFault
	recovery.StepFault = func(point string) bool { return point == recovery.StepBoundaryPrepareAck }
	if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, second); err == nil {
		t.Fatal("between-step prepare boundary did not inject interruption")
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, second, false, false)
	recovery.StepFault = nil
	if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
		t.Fatalf("resume second step after between-step interruption: %v", err)
	}
	recovery.StepFault = previousFault
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, second, true, true)
	replayGateClosed(t, fx)
	if err := svc.Attest(ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("same-position attestation: %v", err)
	}
	if err := svc.Complete(ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("same-position completion: %v", err)
	}
	pp10ReopenAfterQualification(t, fx, barrierReceipt)
	return map[string]any{"position_shape": "same_position_unresolved_intent", "authority_position": headIntent.AuthorityHead, "intent_id": intentID, "steps": []string{resolve.ID, second.ID}, "between_steps_boundary": recovery.StepBoundaryPrepareAck, "barrier": barrierReceipt}
}

func replayDrillQ25(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, 200)
	}
	// Exercise the controller's existing full data-directory snapshot/restore
	// markers so PostgreSQL returns to an earlier authenticated cursor while AC
	// remains monotonic.
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	for _, surface := range surfaces {
		path := readRevokePath(records.SyntheticReadGrant{ID: surface.Grant})
		if surface.ID == "M" {
			path = membershipRevokePath(surface.Grant)
		} else if surface.ID == "I" {
			path = "/v1/synthetic/inspection/grants/" + surface.Grant + "/revoke"
		}
		fx.http.call(t, "erin", http.MethodPost, path, "", http.StatusNoContent)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	before := make(map[string]int)
	for _, surface := range surfaces {
		before[surface.ID] = pp10SurfaceAllows(t, fx, surface)
	}
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrierReceipt := replayBarrierStart(t, r, fx, svc, surfaces)
	if len(cap.Gap) < 4 || cap.ImagePosition >= cap.Gap[len(cap.Gap)-1].Position {
		t.Fatalf("expected multi-record behind-head gap, image=%d gap=%d", cap.ImagePosition, len(cap.Gap))
	}
	// The controller-certified rollback must leave the exact pre-transition
	// grants and marker cursor; only prepared replay steps can close the gap.
	for _, surface := range surfaces {
		var err error
		var exists bool
		var revokedAt *time.Time
		if surface.ID == "M" {
			err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at IS NULL,revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, surface.Grant).Scan(&exists, &revokedAt)
		} else if surface.ID == "I" {
			err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at IS NULL,revoked_at FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, fx.http.e.tenant, surface.Grant).Scan(&exists, &revokedAt)
		} else {
			err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT revoked_at IS NULL,revoked_at FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, surface.Grant).Scan(&exists, &revokedAt)
		}
		if err != nil || !exists || revokedAt != nil {
			t.Fatalf("restored %s row is not exact pre-revoke image: err=%v", surface.ID, err)
		}
	}
	if err := replayGapRevokes(t, fx, svc, rid, generation, cap, surfaces); err != nil {
		t.Fatalf("replay gap: %v", err)
	}
	replayGateClosed(t, fx)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("Q-25 attestation: %v", err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("Q-25 completion: %v", err)
	}
	pp10ReopenAfterQualification(t, fx, barrierReceipt)
	for _, surface := range surfaces {
		beforeAllows := before[surface.ID]
		fx.http.call(t, "alice", http.MethodGet, surface.Path, "", http.StatusNotFound)
		if pp10SurfaceAllows(t, fx, surface) != beforeAllows {
			t.Fatalf("%s recovery changed allow count", surface.ID)
		}
	}
	sameShape := replaySamePositionIntent(t, r, fx, surfaces, "q25")
	restored := replayEarlierCursorCases(t, r, "q25", 1)
	return replayRowNote(t, r, "Q-25", map[string]any{"position_shape": "behind_head_and_same_position_intent", "gap_records": len(cap.Gap), "closed_surfaces": len(surfaces), "allow_counts_before": before, "image_position": cap.ImagePosition, "recovery_id": rid, "generation": generation, "barrier": barrierReceipt, "same_position": sameShape, "earlier_cursor_real_restore": restored})
}

// This native surrogate creates a behind-head gap without a physical restore:
// the AC receives four transitions while PostgreSQL retains its original image.
// It exercises the same Q-25 replay and completion assertions, not topology.
func TestPP10ReplayGapCursorLocal(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		table, id := "synthetic_read_grants", surface.Grant
		if surface.ID == "M" {
			table = "synthetic_membership_grants"
		} else if surface.ID == "I" {
			table = "synthetic_inspection_requests"
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, fx.http.e.tenant, surface.Grant).Scan(&id); err != nil {
				t.Fatal(err)
			}
		}
		head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		tr := authority.TransitionPayload{Kind: "revoke", GrantTable: table, GrantID: id, ActorID: "replay-fixture", IntentID: "q25-local-" + surface.ID}
		if _, _, err = fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, authority.IntentPayload{IntentID: tr.IntentID, Transition: tr})}); err != nil {
			t.Fatal(err)
		}
		head, err = fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindRevoke, TenantID: fx.http.e.tenant, Position: head.AuthorityHead + 1, GoverningDigest: authority.Digest{1}, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, tr)}); err != nil {
			t.Fatal(err)
		}
	}
	before := make(map[string]int, len(surfaces))
	for _, surface := range surfaces {
		before[surface.ID] = pp10SurfaceAllows(t, fx, surface)
	}
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrier := replayBarrierStart(t, nil, fx, svc, surfaces)
	if err := replayGapRevokes(t, fx, svc, rid, generation, cap, surfaces); err != nil {
		t.Fatal(err)
	}
	replayGateClosed(t, fx)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, surface := range surfaces {
		fx.http.call(t, "alice", http.MethodGet, surface.Path, "", http.StatusNotFound)
		if pp10SurfaceAllows(t, fx, surface) != before[surface.ID] {
			t.Fatalf("%s recovery changed allow count", surface.ID)
		}
	}
	replaySamePositionIntent(t, nil, fx, surfaces, "q25-local")
}

// This native entry point exercises shared row assertions but cannot qualify
// the independent rollback topology or AC storage/crash boundaries.
func TestPP10ReplayBoundariesLocal(t *testing.T) { replayDrillQ31(t, nil) }

// This regression exercises the production automatic narrowing planner, not
// the fixture's externally prepared StepPlan implementation.
func TestPP10RecoveryInvalidateLocal(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	target := pp10SurfaceByID(t, surfaces, "M")
	svc := replayRecovery(t, fx)
	rid, generation, cap, _ := replayBarrierStart(t, nil, fx, svc, surfaces)
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: target.Grant, Reason: "uncertain"}}); err != nil {
		t.Fatalf("automatic invalidation must apply its exact authenticated preview: %v", err)
	}
	var gotRecovery, reason string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT recovery_id,reason FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_membership_grants' AND grant_id=$2`, fx.http.e.tenant, target.Grant).Scan(&gotRecovery, &reason); err != nil || gotRecovery != rid || reason != "uncertain" {
		t.Fatalf("automatic invalidation durable identity differs: %v", err)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.ID != rid || head.ControlSlot.Generation != generation {
		t.Fatal("automatic invalidation released or changed recovery ownership")
	}
	replayClosedSurfaces(t, fx, surfaces)
}

func replayDrillQ31(t *testing.T, r *drillRig) string {
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	observations := make([]map[string]any, 0, len(boundaries))
	previousFault := recovery.StepFault
	defer func() { recovery.StepFault = previousFault }()
	for n, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			svc := replayRecovery(t, fx)
			rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatalf("admission: %v", err)
			}
			replayClosedSurfaces(t, fx, surfaces)
			barrierReceipt := replayBarrier(t, fx, svc, rid, generation)
			cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation)
			if err != nil {
				t.Fatalf("capture: %v", err)
			}
			var grantID string
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 ORDER BY id LIMIT 1`, fx.http.e.tenant).Scan(&grantID); err != nil {
				t.Fatal(err)
			}
			step := replayStepPlan(t, fx, rid, fmt.Sprintf("q31-step-%02d", n), grantID, uint64(n))
			injected := 0
			recovery.StepFault = func(at string) bool {
				if at == boundary {
					injected++
					return true
				}
				return false
			}
			if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil || injected != 1 {
				t.Fatalf("expected exact injected boundary %s once, observed %d: %v", boundary, injected, err)
			}
			wantReceipt := boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
			wantProgress := boundary == recovery.StepBoundaryProgressAck
			replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, wantReceipt, wantProgress)
			// Retry with the exact immutable plan after the simulated lost ACK.
			recovery.StepFault = nil
			if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
				t.Fatalf("exact retry after %s: %v", boundary, err)
			}
			replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
			replayGateClosed(t, fx)
			if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("attest: %v", err)
			}
			if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("complete: %v", err)
			}
			pp10ReopenAfterQualification(t, fx, barrierReceipt)
			sameShape := replaySamePositionIntent(t, r, fx, surfaces, fmt.Sprintf("q31-%02d", n))
			observations = append(observations, map[string]any{"boundary": boundary, "recovery_id": rid, "generation": generation, "step_id": step.ID, "prepare_digest": hex.EncodeToString(mustPrepareDigest(t, fx, rid, step.ID)), "receipt": true, "progress": true, "surfaces": len(surfaces), "barrier": barrierReceipt, "same_position_and_between_steps": sameShape})
		})
	}
	if len(observations) != len(boundaries) {
		t.Fatalf("replay boundary population incomplete: observed=%d wanted=%d", len(observations), len(boundaries))
	}
	restored := replayEarlierCursorCases(t, r, "q31", 2)
	return replayRowNote(t, r, "Q-31", map[string]any{"boundaries": observations, "same_position_intent_and_between_steps_cases": len(observations), "earlier_cursor_real_restore": restored})
}

// replayEarlierCursorCases uses the controller's real pgA data-directory restore.
// The native runner cannot exercise this topology and does not run these cases.
func replayEarlierCursorCases(t *testing.T, r *drillRig, row string, repeats int) []map[string]any {
	t.Helper()
	if r == nil {
		return nil
	}
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	observations := make([]map[string]any, 0, len(boundaries))
	previousFault := recovery.StepFault
	defer func() { recovery.StepFault = previousFault }()
	for n, boundary := range boundaries {
		t.Run(row+"-real-restore-"+boundary, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			ctx := fx.http.ctx
			surfaces := pp10AllSurfaces(t, fx)
			target := pp10SurfaceByID(t, surfaces, "L")
			member := pp10SurfaceByID(t, surfaces, "M")
			source := replayAppendTransition(t, fx, fmt.Sprintf("%s-restore-source-%d", row, n), "revoke", target.Grant)
			svc := replayRecovery(t, fx)
			rid, generation, cap, barrier := replayBarrierStart(t, r, fx, svc, surfaces)
			if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest || cap.ImagePosition+1 != source.Position {
				t.Fatal("restore case did not capture the exact one-record earlier cursor")
			}
			var pre replayCursorExpectation
			if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pre.position, &pre.acked, &pre.ackDigest); err != nil {
				t.Fatal(err)
			}
			if pre.position != cap.ImagePosition || pre.acked != cap.ImagePosition || !equalReplayBytes(pre.ackDigest, cap.ImageDigest[:]) {
				t.Fatal("pre-step cursor is not the authenticated captured image")
			}
			// Snapshot after fixture setup and local/AC recovery fence creation.
			drillSignal(t, r, "q08-snapshot", "")
			drillWait(t, r, "q08-snapshot")
			step := replayStepPlan(t, fx, rid, fmt.Sprintf("%s-restore-step-%d", row, n), member.Grant, 0)
			originalApply := step.Apply
			at := time.Now().UTC().Truncate(time.Microsecond)
			step.Operation = "apply_narrowing"
			step.Affected = replayJSON(t, map[string]any{"source_position": source.Position, "source_digest": source.Digest, "grant_table": "synthetic_read_grants", "grant_id": target.Grant, "invalidated_membership": member.Grant})
			step.Rationale = "recorded revoke and uncertain membership narrowing"
			step.Apply = func(ctx context.Context, tx pgx.Tx) error {
				if err := originalApply(ctx, tx); err != nil {
					return err
				}
				tag, err := tx.Exec(ctx, `UPDATE synthetic_read_grants SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, fx.http.e.tenant, target.Grant, at)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("revoke changed %d rows", tag.RowsAffected())
				}
				tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$3 WHERE tenant_id=$1 AND position=$2`, fx.http.e.tenant, pre.position, source.Position)
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("cursor changed %d rows", tag.RowsAffected())
				}
				return nil
			}
			tx, err := fx.http.e.st.DB.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := step.Apply(ctx, tx); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			step.AfterDigest, err = records.GoverningDigest(ctx, tx, fx.http.e.tenant)
			_ = tx.Rollback(ctx)
			if err != nil {
				t.Fatal(err)
			}
			injected := 0
			recovery.StepFault = func(point string) bool {
				if point == boundary {
					injected++
					return true
				}
				return false
			}
			err = svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step)
			recovery.StepFault = nil
			if err == nil || injected != 1 {
				t.Fatalf("fault %s invoked %d times: %v", boundary, injected, err)
			}
			committed := boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
			progressed := boundary == recovery.StepBoundaryProgressAck
			faultCursor := pre
			if committed {
				faultCursor.position = source.Position
			}
			replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, committed, progressed, &faultCursor)
			chain, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			chainBytes := mustReplayJSON(t, chain)
			after := pre
			after.position = source.Position
			for cycle := 0; cycle < repeats; cycle++ {
				drillSignal(t, r, "q08-rollback", "")
				drillWait(t, r, "q08-rollback")
				chain, err = fx.operator.Chain(ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				if string(mustReplayJSON(t, chain)) != string(chainBytes) {
					t.Fatal("AC chain changed across real pgA restore")
				}
				replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, false, progressed, &pre)
				live, err := records.GoverningDigest(ctx, fx.http.e.st.DB, fx.http.e.tenant)
				if err != nil || live != step.BeforeDigest {
					t.Fatalf("restored governing preimage differs: %v", err)
				}
				replayClosedSurfaces(t, fx, surfaces)
				svc = replayRecovery(t, fx)
				if err := svc.Step(ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
					t.Fatalf("exact retry after real restore %s cycle %d: %v", boundary, cycle+1, err)
				}
				replayIdentityCursor(t, fx, svc, rid, generation, cap.FenceID, step, true, true, &after)
				live, err = records.GoverningDigest(ctx, fx.http.e.st.DB, fx.http.e.tenant)
				if err != nil || live != step.AfterDigest {
					t.Fatalf("retry after-state differs: %v", err)
				}
				var receipts, invalidations int
				if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, rid).Scan(&receipts); err != nil {
					t.Fatal(err)
				}
				if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, rid).Scan(&invalidations); err != nil {
					t.Fatal(err)
				}
				if receipts != 1 || invalidations != 1 {
					t.Fatalf("retry duplicate/widening receipts=%d invalidations=%d", receipts, invalidations)
				}
				newChain, err := fx.operator.Chain(ctx, fx.http.e.tenant, 0)
				if err != nil {
					t.Fatal(err)
				}
				if progressed && string(mustReplayJSON(t, newChain)) != string(chainBytes) {
					t.Fatal("exact retry changed already-progressed AC chain")
				}
				chainBytes = mustReplayJSON(t, newChain)
				progressed = true
				replayClosedSurfaces(t, fx, surfaces)
			}
			replayGateClosed(t, fx)
			if err := svc.Attest(ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("restore attestation: %v", err)
			}
			if err := svc.Complete(ctx, fx.http.e.tenant, rid, generation); err != nil {
				t.Fatalf("restore completion: %v", err)
			}
			pp10ReopenAfterQualification(t, fx, barrier)
			pp10RequireGateState(t, fx, records.GateOpenCurrent)
			fx.http.call(t, "alice", http.MethodGet, target.Path, "", http.StatusNotFound)
			pp10SurfaceRead(t, fx, pp10SurfaceByID(t, surfaces, "A"), http.StatusOK)
			observations = append(observations, map[string]any{"boundary": boundary, "restore": "real pgA data-directory snapshot/restore", "restore_retry_cycles": repeats, "image_position": pre.position, "replayed_position": source.Position, "recovery_id": rid, "generation": generation, "step_id": step.ID, "prepare_digest": hex.EncodeToString(mustPrepareDigest(t, fx, rid, step.ID)), "receipt": true, "progress": true, "barrier": barrier})
		})
	}
	if len(observations) != len(boundaries) {
		t.Fatalf("real restore cases incomplete: %d of %d", len(observations), len(boundaries))
	}
	return observations
}

func mustPrepareDigest(t *testing.T, fx *pp10ContinuityFixture, rid, stepID string) []byte {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayPrepare {
			continue
		}
		var p authority.ReplayPreparePayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == stepID {
			return append([]byte(nil), rec.Digest[:]...)
		}
	}
	t.Fatalf("prepare record missing for %s", stepID)
	return nil
}

func replayAppendTransition(t *testing.T, fx *pp10ContinuityFixture, intentID, kind, grantID string) authority.Record {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	transition := authority.TransitionPayload{Kind: kind, GrantTable: "synthetic_read_grants", GrantID: grantID, ActorID: "replay-fixture", IntentID: intentID}
	_, _, err = fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})})
	if err != nil {
		t.Fatalf("append %s intent: %v", kind, err)
	}
	head, err = fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.Kind(kind), TenantID: fx.http.e.tenant, Position: head.AuthorityHead + 1, GoverningDigest: authority.Digest{1}, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, transition)})
	if err != nil {
		t.Fatalf("append %s authority record: %v", kind, err)
	}
	return *rec
}

func replayIntentDigest(t *testing.T, fx *pp10ContinuityFixture, id string) authority.Digest {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind != authority.KindIntent {
			continue
		}
		var p authority.IntentPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == id {
			return rec.Digest
		}
	}
	t.Fatalf("intent record missing: %s", id)
	return authority.ZeroDigest
}

func replayJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func replayDrillQ32(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, 200)
	}
	grantID := "11111111-1111-4111-8111-111111111111"
	approved := replayAppendTransition(t, fx, "q32-approve-intent", "approve", grantID)
	revoked := replayAppendTransition(t, fx, "q32-revoke-intent", "revoke", grantID)
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrierReceipt := replayBarrierStart(t, r, fx, svc, surfaces)
	if cap.ImagePosition >= approved.Position || cap.Gap[len(cap.Gap)-1].Position < revoked.Position {
		t.Fatal("Q-32 did not capture the exact source-transition gap")
	}
	replayClosedSurfaces(t, fx, surfaces)
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	approvalEvidence := recovery.NoOpSource{SourcePosition: approved.Position, SourceDigest: approved.Digest, GrantTable: "synthetic_read_grants", GrantID: grantID}
	first := recovery.StepPlan{ID: "q32-omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, approvalEvidence), Rationale: "omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, first); err != nil {
		t.Fatalf("explicit absent approval no-op: %v", err)
	}
	revokeEvidence := recovery.NoOpSource{SourcePosition: revoked.Position, SourceDigest: revoked.Digest, GrantTable: "synthetic_read_grants", GrantID: grantID}
	second := recovery.StepPlan{ID: "q32-revoke-omitted-approval", Index: 1, Predecessor: first.ID, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, revokeEvidence), Rationale: "revoke_omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
		t.Fatalf("later revoke absent-state no-op: %v", err)
	}
	unrelated := recovery.StepPlan{ID: "q32-unrelated-absence", Index: 2, Predecessor: second.ID, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: revoked.Position, SourceDigest: revoked.Digest, GrantTable: "synthetic_read_grants", GrantID: "22222222-2222-4222-8222-222222222222"}), Rationale: "revoke_omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, unrelated); err == nil {
		t.Fatal("unrelated absent target was accepted as projected no-op")
	}
	for _, step := range []recovery.StepPlan{first, second} {
		replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
	}
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND after_digest=$3`, fx.http.e.tenant, rid, before[:]).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("identical-digest no-op receipts=%d want=2", n)
	}
	_ = barrierReceipt // Retained in row details while this recovery remains closed.
	replayClosedSurfaces(t, fx, surfaces)
	return replayRowNote(t, r, "Q-32", map[string]any{"source_approval_position": approved.Position, "source_revoke_position": revoked.Position, "steps": []string{first.ID, second.ID}, "identical_digest_receipts": n, "unrelated_absence": "refused", "surfaces": len(surfaces)})
}
