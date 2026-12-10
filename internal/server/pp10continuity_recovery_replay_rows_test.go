//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10ContinuityRecoveryReplayRowDriver = pp10RecoveryReplayMatrixRow
}

// TestPP10Q33HistoricalBridgePositive is the executable Q33 producer-to-
// consumer contract: a restored image with authenticated prior completion
// history must complete through the guarded recovery service and reopen the
// actual protected HTTP surfaces. The matrix row keeps its refusal controls.
func TestPP10Q33HistoricalBridgePositive(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	row := pp10RecoveryRow33(t, fx, fx.counts())
	if row.HTTPStatus != http.StatusOK || !row.ProtectedOutput {
		t.Fatalf("Q33 historical bridge positive not qualified: status=%d protected_output=%t qualification=%q note=%s", row.HTTPStatus, row.ProtectedOutput, row.Qualification, row.Note)
	}
}

func pp10RecoveryReplayMatrixRow(t *testing.T, fx *pp10ContinuityFixture, id string, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	switch id {
	case "Q-11":
		return pp10RecoveryRow11(t, fx, before)
	case "Q-12":
		return pp10RecoveryRow12(t, fx, before)
	case "Q-25":
		return pp10RecoveryRow25(t, fx, before)
	case "Q-26":
		return pp10RecoveryRow26(t, fx, before)
	case "Q-32":
		return pp10RecoveryRow32(t, fx, before)
	case "Q-33":
		return pp10RecoveryRow33(t, fx, before)
	case "Q-34":
		return pp10RecoveryRow34(t, fx, before)
	default:
		t.Fatalf("unexpected recovery/replay matrix row %q", id)
		return pp10ContinuityRow{}
	}
}

func pp10RecoverySetup(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) (*recovery.Service, string, uint64, *recovery.Capture, pp10BarrierReceipt) {
	t.Helper()
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("recovery admission: %v", err)
	}
	// The in-process row uses the protocol's explicit verified-drain seam;
	// it does not claim external engine termination or physical D-15 custody.
	replayClosedSurfaces(t, fx, surfaces)
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: replayJSON(t, map[string]any{"fixture_assumption": "protocol-only; physical D-15 proof is outside this in-process row", "executor": "declared-terminated"}),
	}); err != nil {
		t.Fatalf("fixture drain: %v", err)
	}
	cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation)
	if err != nil {
		t.Fatalf("recovery capture/fence: %v", err)
	}
	return svc, rid, generation, cap, pp10BarrierReceipt{ControlID: "protocol-only-fixture-drain"}
}

func pp10ImageMarkers(t *testing.T, fx *pp10ContinuityFixture) (uint64, uint64, []byte, []byte) {
	t.Helper()
	var position, acked uint64
	var digest, root []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked, &digest, &root); err != nil {
		t.Fatal(err)
	}
	return position, acked, digest, root
}

func pp10RestoreGrantAndCursor(t *testing.T, fx *pp10ContinuityFixture, table, grantID string, position, acked uint64, digest, root []byte) {
	t.Helper()
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		t.Fatalf("restore-surrogate trigger bypass: %v", err)
	}
	if table != "" {
		// synthetic_inspection_requests is keyed by the request id; the
		// inspection surface's identifier is its grant id, stored in the
		// request row's grant_id column. A restore that matches nothing must
		// fail loudly — a silent no-op leaves the live governing digest
		// diverged from the acknowledged image and R3 correctly refuses.
		allowed := map[string]string{"synthetic_membership_grants": "id", "synthetic_inspection_requests": "grant_id", "synthetic_read_grants": "id"}
		column, ok := allowed[table]
		if !ok {
			t.Fatalf("restore-surrogate refused unexpected table %q", table)
		}
		tag, err := tx.Exec(fx.http.ctx, `UPDATE `+pgx.Identifier{table}.Sanitize()+` SET revoked_at=NULL WHERE tenant_id=$1 AND `+pgx.Identifier{column}.Sanitize()+`=$2`, fx.http.e.tenant, grantID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("restore-surrogate grant row (%s by %s): matched=%d err=%v", table, column, tag.RowsAffected(), err)
		}
	}
	if _, err := tx.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2,acked_position=$3,acked_digest=$4,completion_root=$5 WHERE tenant_id=$1`, fx.http.e.tenant, position, acked, digest, root); err != nil {
		t.Fatalf("restore-surrogate authority cursor: %v", err)
	}
	if err := tx.Commit(fx.http.ctx); err != nil {
		t.Fatalf("commit restore surrogate: %v", err)
	}
}

func pp10CheckReplayStep(t *testing.T, fx *pp10ContinuityFixture, rid string, generation uint64, fenceID string, step recovery.StepPlan, wantReceipt, wantProgress bool) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var prepare *authority.Record
	var prep authority.ReplayPreparePayload
	var progress *authority.ReplayProgressPayload
	for i := range chain {
		rec := chain[i]
		if rec.Kind == authority.KindReplayPrepare {
			var p authority.ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == step.ID {
				copy := rec
				prepare = &copy
				prep = p
			}
		}
		if rec.Kind == authority.KindReplayProgress {
			var p authority.ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == step.ID {
				copy := p
				progress = &copy
			}
		}
	}
	if prepare == nil || prep.Generation != generation || prep.FenceID != fenceID || prep.StepIndex != step.Index || prep.Predecessor != step.Predecessor || prep.Operation != step.Operation || prep.BeforeDigest != step.BeforeDigest || prep.AfterDigest != step.AfterDigest || prep.Rationale != step.Rationale || string(prep.Affected) != string(step.Affected) {
		t.Fatalf("step %s lacks exact immutable prepare binding", step.ID)
	}
	var index uint64
	var pgPrepare, pgAfter []byte
	err = fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT step_index,prepare_digest,after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID).Scan(&index, &pgPrepare, &pgAfter)
	if wantReceipt {
		if err != nil || index != step.Index || string(pgPrepare) != string(prepare.Digest[:]) || string(pgAfter) != string(step.AfterDigest[:]) {
			t.Fatalf("step %s PG receipt mismatch: %v", step.ID, err)
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("step %s unexpectedly has a PG receipt: %v", step.ID, err)
	}
	if wantProgress {
		if progress == nil || progress.Generation != generation || progress.FenceID != fenceID || progress.PrepareDigest != prepare.Digest || progress.AfterDigest != step.AfterDigest {
			t.Fatalf("step %s AC progress mismatch", step.ID)
		}
		joined := append(append([]byte(nil), pgPrepare...), pgAfter...)
		if progress.ReceiptDigest != authority.Digest(sha256.Sum256(joined)) {
			t.Fatalf("step %s progress receipt digest mismatch", step.ID)
		}
	} else if progress != nil {
		t.Fatalf("step %s has unexpected AC progress", step.ID)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.ID != rid || head.ControlSlot.Generation != generation {
		t.Fatalf("step %s changed active recovery ownership", step.ID)
	}
}

func pp10AppendIntentOnly(t *testing.T, fx *pp10ContinuityFixture, intentID string, transition authority.TransitionPayload) authority.Record {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	transition.IntentID = intentID
	if transition.RequestedBy == "" {
		transition.RequestedBy = transition.ActorID
	}
	payload := replayJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})
	rec, _, err := fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: payload})
	if err != nil {
		t.Fatalf("append unresolved intent %s: %v", intentID, err)
	}
	return *rec
}

func pp10ReplayExactRevoke(t *testing.T, fx *pp10ContinuityFixture, source authority.Record, stepID, predecessor string, index uint64) recovery.StepPlan {
	t.Helper()
	var transition authority.TransitionPayload
	if source.Kind != authority.KindRevoke || json.Unmarshal(source.Payload, &transition) != nil || transition.Kind != "revoke" {
		t.Fatalf("record %d is not an authenticated revoke transition", source.Position)
	}
	allowed := map[string]bool{"synthetic_membership_grants": true, "synthetic_inspection_requests": true, "synthetic_read_grants": true}
	if !allowed[transition.GrantTable] {
		t.Fatalf("unexpected replay table %q", transition.GrantTable)
	}
	var applied struct {
		GrantID   string  `json:"grant_id"`
		RevokedAt float64 `json:"revoked_at"`
	}
	if json.Unmarshal(transition.Applied, &applied) != nil || applied.RevokedAt == 0 {
		t.Fatalf("source revoke %d has no exact applied timestamp", source.Position)
	}
	// The inspection family's records carry the row identity in the projected
	// after-image (grant_id), not the top-level grant_id; the membership and
	// read families carry it at the top level. The projected state is the
	// authenticated replay basis either way (the record's governing digest
	// binds the row bytes).
	grantID := transition.GrantID
	keyColumn := "id"
	if grantID == "" {
		if transition.GrantTable != "synthetic_inspection_requests" || applied.GrantID == "" {
			t.Fatalf("record %d has no authenticated grant identity", source.Position)
		}
		grantID, keyColumn = applied.GrantID, "grant_id"
	}
	at := time.UnixMicro(int64(applied.RevokedAt * 1e6)).UTC()
	apply := func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE `+pgx.Identifier{transition.GrantTable}.Sanitize()+` SET revoked_at=$3 WHERE tenant_id=$1 AND `+pgx.Identifier{keyColumn}.Sanitize()+`=$2 AND revoked_at IS NULL`, fx.http.e.tenant, grantID, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("prepared exact revoke changed %d rows", tag.RowsAffected())
		}
		tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, source.Position-1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("prepared authenticated cursor advance changed %d rows", tag.RowsAffected())
		}
		return nil
	}
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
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
	affected, err := json.Marshal(map[string]any{"source_position": source.Position, "source_digest": source.Digest, "grant_table": transition.GrantTable, "grant_id": grantID, "applied": transition.Applied})
	if err != nil {
		t.Fatal(err)
	}
	return recovery.StepPlan{ID: stepID, Index: index, Predecessor: predecessor, Operation: "apply_narrowing", BeforeDigest: before, AfterDigest: after, Affected: affected, Rationale: "recorded revoke exact before/after", Apply: apply}
}

func pp10AssertCompletedRecovery(t *testing.T, fx *pp10ContinuityFixture, recoveryID string, generation uint64, expectedGap []authority.Record) authority.RecoveryCompletePayload {
	t.Helper()
	return pp10AssertCompletedRecoveryAtGate(t, fx, recoveryID, generation, expectedGap, records.GateOpenCurrent)
}

// pp10AssertCompletedRecoveryAtGate is the stage-parameterized form of
// pp10AssertCompletedRecovery: identical completed-recovery assertions
// (signed chain, attestation/completion identity, S6 durable
// acknowledgement) with a caller-chosen final gate expectation. Rows
// whose target key is granted by completion pass GateOpenCurrent; the
// F8 preservation row is still ungranted at S6/completion per the v4
// stage-5 contract and passes GateClosedLineage there, deferring the
// OPEN_CURRENT admission check to its post-handoff-grant stage.
func pp10AssertCompletedRecoveryAtGate(t *testing.T, fx *pp10ContinuityFixture, recoveryID string, generation uint64, expectedGap []authority.Record, wantGate records.GateState) authority.RecoveryCompletePayload {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil {
		t.Fatalf("verify completed recovery chain: %v", err)
	}
	var att *authority.Record
	var attPayload authority.RecoveryAttestationPayload
	var complete *authority.RecoveryCompletePayload
	for i := range chain {
		rec := chain[i]
		if rec.Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID {
				x := rec
				att = &x
				attPayload = p
			}
		}
		if rec.Kind == authority.KindRecoveryComplete {
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID {
				x := p
				complete = &x
			}
		}
	}
	if att == nil || complete == nil || complete.Generation != generation || complete.AttestationPosition != att.Position || complete.AttestationDigest != att.Digest || complete.NewRoot != head.CompletionRoot || complete.NewRoot == authority.ZeroDigest || head.RecoveryActive || head.ControlSlot.Kind != "" {
		t.Fatal("recovery attestation/completion identity or completion-root binding mismatch")
	}
	var gapDigests []byte
	for _, rec := range expectedGap {
		gapDigests = append(gapDigests, rec.Digest[:]...)
	}
	if attPayload.AuditGapDigest != authority.Digest(sha256.Sum256(gapDigests)) || attPayload.PostRecoveryDigest == authority.ZeroDigest {
		t.Fatal("attestation did not bind exact authenticated gap and post-recovery image")
	}
	var position, acked uint64
	var ackDigest, receiptDigest, root, completionPayload []byte
	var auditID int64
	var recordDigest []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked, &ackDigest); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT record_digest,receipt_digest,audit_id,completion_root,completion_payload FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, fx.http.e.tenant, complete.AttestationPosition).Scan(&recordDigest, &receiptDigest, &auditID, &root, &completionPayload); err != nil {
		t.Fatal(err)
	}
	var receiptAudit string
	var receiptBytes []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion' AND outcome='allow' ORDER BY synthetic_recovery_audit.id DESC LIMIT 1`, fx.http.e.tenant).Scan(&receiptAudit, &receiptBytes); err != nil {
		t.Fatal(err)
	}
	if position != head.AuthorityHead || acked != head.AuthorityHead || string(ackDigest) != string(complete.AttestationDigest[:]) || string(recordDigest) != string(complete.AttestationDigest[:]) || string(receiptDigest) != string(complete.ReceiptDigest[:]) || string(root) != string(complete.NewRoot[:]) || receiptAudit != complete.AuditID || string(receiptBytes) != string(complete.ReceiptDigest[:]) {
		t.Fatalf("S6 acknowledgement, receipt, audit, root and head mismatch: position=%d acked=%d head=%d", position, acked, head.AuthorityHead)
	}
	var stored authority.RecoveryCompletePayload
	if err := json.Unmarshal(completionPayload, &stored); err != nil || stored != *complete {
		t.Fatal("S6 durable completion payload differs from AC recovery_complete")
	}
	pp10RequireGateState(t, fx, wantGate)
	return *complete
}

// pp10Q11Audit brackets one operation and checks its one durable decision,
// including action and outcome, rather than inferring it from aggregate totals.
func pp10Q11Audit(t *testing.T, fx *pp10ContinuityFixture, table, order, actor, action, outcome string, operation func()) {
	t.Helper()
	query := "SELECT count(*) FROM " + table + " WHERE tenant_id=$1"
	before := pp10Count(t, fx, query, fx.http.e.tenant)
	operation()
	if delta := pp10Count(t, fx, query, fx.http.e.tenant) - before; delta != 1 {
		t.Fatalf("Q-11 %s %s audit delta=%d, want 1", table, action, delta)
	}
	var gotActor, gotAction, gotOutcome string
	err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT actor_id::text,action,outcome FROM "+table+" WHERE tenant_id=$1 ORDER BY "+order+" DESC LIMIT 1", fx.http.e.tenant).Scan(&gotActor, &gotAction, &gotOutcome)
	if err != nil || gotActor != fx.http.e.users[actor] || gotAction != action || gotOutcome != outcome {
		t.Fatalf("Q-11 %s decision: actor=%s action=%s outcome=%s err=%v", table, gotActor, gotAction, gotOutcome, err)
	}
}

func pp10RecoveryRow11(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-11", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	pp10SeedHolds(t, fx, 5)
	pp10SeedAudit(t, fx, 5)
	var membership, inspection, lifecycle, audit pp10Surface
	for _, s := range surfaces {
		switch s.ID {
		case "M":
			membership = s
		case "I":
			inspection = s
		case "L":
			lifecycle = s
		case "A":
			audit = s
		}
	}
	// Save an authorized result and continuation from the pre-restore image.
	pagePath := readPagePath(records.SyntheticReadGrant{ID: lifecycle.Grant}, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed")
	page := decodeMembership[records.SyntheticReadPage](t, fx.http.call(t, "alice", http.MethodGet, pagePath, "", http.StatusOK))
	if page.NextCursor == "" || len(page.Rows) != 2 {
		t.Fatal("Q-11 did not save a pre-recovery result and continuation cursor")
	}
	cursor := page.NextCursor
	auditPagePath := readPagePath(records.SyntheticReadGrant{ID: audit.Grant}, "audit", fx.http.e.p1, fx.http.matter, "&limit=2")
	auditPage := decodeMembership[records.SyntheticReadPage](t, fx.http.call(t, "alice", http.MethodGet, auditPagePath, "", http.StatusOK))
	if auditPage.NextCursor == "" || len(auditPage.Rows) != 2 {
		t.Fatal("Q-11 did not save an audit continuation")
	}
	for _, s := range []pp10Surface{membership, inspection, lifecycle, audit} {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	decisionCount := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant)
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	// Two source revocations advance the AC; restoring those two grant rows
	// and the acknowledged cursor produces a real authenticated gap image.
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(inspection), "", http.StatusNoContent)
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", membership.Grant, position, acked, digest, root)
	pp10RestoreGrantAndCursor(t, fx, "synthetic_inspection_requests", inspection.Grant, position, acked, digest, root)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	svc, rid, generation, cap, barrier := pp10RecoverySetup(t, fx, surfaces)
	if len(cap.Gap) != 2 || cap.ImagePosition != acked {
		t.Fatalf("Q-11 restored image gap mismatch: image=%d gap=%d", cap.ImagePosition, len(cap.Gap))
	}
	predecessor := ""
	for i, source := range cap.Gap {
		step := pp10ReplayExactRevoke(t, fx, source, fmt.Sprintf("q11-revoke-%02d", i), predecessor, uint64(i))
		if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			t.Fatalf("Q-11 exact revoke replay at %d: %v", source.Position, err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
		predecessor = step.ID
	}
	invalidationsBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant)
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: inspection.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatalf("Q-11 gap-touched invalidation: %v", err)
	}
	if delta := pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, fx.http.e.tenant) - invalidationsBefore; delta != 1 {
		t.Fatalf("Q-11 invalidation durable stale marker delta=%d", delta)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("Q-11 attestation: %v", err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatalf("Q-11 completion: %v", err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant) != decisionCount {
		t.Fatal("Q-11 recovery fabricated or imported source decision audits")
	}
	for _, s := range []pp10Surface{membership, inspection} {
		pp10Q11Audit(t, fx, s.AuditTable, s.Order, "alice", "use", "deny", func() {
			body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusNotFound)
			if strings.Contains(body, "protected fixture body") || pp10SurfaceAllows(t, fx, s) != 1 {
				t.Fatalf("Q-11 restored %s grant revived or changed its saved allow", s.ID)
			}
		})
	}
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_inspection_requests' AND grant_id=$2 AND recovery_id=$3 AND reason='gap_touched'`, fx.http.e.tenant, inspection.Grant, rid) != 1 {
		t.Fatal("Q-11 gap-touched grant lacks its exact stale disposition")
	}
	pp10Q11Audit(t, fx, lifecycle.AuditTable, lifecycle.Order, "alice", "read", "deny", func() {
		if body := fx.http.call(t, "alice", http.MethodGet, pagePath+"&cursor="+cursor, "", http.StatusNotFound); strings.Contains(body, "rows") || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q-11 saved cursor served after recovery: %q", body)
		}
		if pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE id=(SELECT max(id) FROM synthetic_read_decisions WHERE tenant_id=$1) AND projection='lifecycle' AND action='read' AND outcome='deny' AND reason_class='cursor'`, fx.http.e.tenant) != 1 {
			t.Fatal("Q-11 lifecycle cursor denial lacks cursor reason")
		}
	})
	pp10Q11Audit(t, fx, audit.AuditTable, audit.Order, "alice", "read", "deny", func() {
		if body := fx.http.call(t, "alice", http.MethodGet, auditPagePath+"&cursor="+auditPage.NextCursor, "", http.StatusNotFound); strings.Contains(body, "rows") {
			t.Fatalf("Q-11 saved audit cursor served after recovery: %q", body)
		}
		if pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE id=(SELECT max(id) FROM synthetic_read_decisions WHERE tenant_id=$1) AND projection='audit' AND action='read' AND outcome='deny' AND reason_class='cursor'`, fx.http.e.tenant) != 1 {
			t.Fatal("Q-11 audit cursor denial lacks cursor reason")
		}
	})
	pp10SurfaceRead(t, fx, lifecycle, http.StatusOK)
	pp10SurfaceRead(t, fx, audit, http.StatusOK)
	var request records.SyntheticMembershipRequest
	pp10Q11Audit(t, fx, membership.AuditTable, membership.Order, "carol", "request", "allow", func() { request = fx.http.propose(t) })
	var fresh records.SyntheticMembershipGrant
	pp10Q11Audit(t, fx, membership.AuditTable, membership.Order, "erin", "approve", "allow", func() { fresh = fx.http.grant(t, request) })
	if fresh.ID == membership.Grant {
		t.Fatal("Q-11 fresh request/approval reused the restored grant identity")
	}
	pp10Q11Audit(t, fx, membership.AuditTable, membership.Order, "alice", "use", "allow", func() {
		freshBody := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, fresh.ID), "", http.StatusOK)
		if freshBody != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
			t.Fatalf("Q-11 fresh request/approval did not produce exact bytes: %q", freshBody)
		}
	})
	f := fx.http
	var holdID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT hold_id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, f.e.tenant, inspection.Grant).Scan(&holdID); err != nil {
		t.Fatal(err)
	}
	var ir records.SyntheticRequestResult
	pp10Q11Audit(t, fx, inspection.AuditTable, inspection.Order, "dave", "request", "allow", func() {
		ir = decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"surface qualification"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, holdID, f.e.users["alice"]), 201))
	})
	var ig records.SyntheticGrant
	pp10Q11Audit(t, fx, inspection.AuditTable, inspection.Order, "erin", "approve", "allow", func() {
		ig = decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	})
	if ig.ID == inspection.Grant || ig.ID == "" {
		t.Fatal("Q-11 fresh inspection identity not distinct")
	}
	is := inspection
	is.Grant = ig.ID
	is.Path = "/v1/synthetic/inspection/grants/" + ig.ID + "/events"
	pp10Q11Audit(t, fx, is.AuditTable, is.Order, "alice", "use", "allow", func() { pp10SurfaceRead(t, fx, is, http.StatusOK) })
	for _, old := range []pp10Surface{lifecycle, audit} {
		projection := "lifecycle"
		if old.ID == "A" {
			projection = "audit"
		}
		var rr records.SyntheticReadRequest
		pp10Q11Audit(t, fx, old.AuditTable, old.Order, "dave", "request", "allow", func() { rr = readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, 90) })
		var rg records.SyntheticReadGrant
		pp10Q11Audit(t, fx, old.AuditTable, old.Order, "erin", "approve", "allow", func() { rg = readApprove(t, f, "erin", rr) })
		if rg.ID == old.Grant || rg.ID == "" {
			t.Fatalf("Q-11 fresh %s identity not distinct", old.ID)
		}
		s := old
		s.Grant = rg.ID
		s.Path = readPagePath(rg, projection, f.e.p1, f.matter, "")
		pp10Q11Audit(t, fx, s.AuditTable, s.Order, "alice", "read", "allow", func() { pp10SurfaceRead(t, fx, s, http.StatusOK) })
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "verified recovery after restored Q-06 image; revoke, gap-touched stale disposition, fresh approval, saved result/cursor", "ready (OPEN_CURRENT)", http.StatusNotFound
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput = true
	row.Qualification = "PASS"
	row.Note = fmt.Sprintf("exact M and I source revokes replayed; I also marked gap_touched; revoked IDs refused, L/A saved cursors refused and retained grants readable; fresh M/I/L/A request, approval and exact projection use have distinct IDs and individual durable allow decisions; positive barrier=%s; attestation gap, head=acked=position, S6 receipt/audit/root and recovery_complete matched; in-place restore surrogate, not physical restore", barrier.ControlID)
	return row
}

func pp10RecoveryRow12(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-12", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	// The L/A grant approvals inside the surface setup commit their own
	// allow rows; the §13 "0 allow" contract governs the row's refusal
	// events, so the zero-allow assertion is measured after setup.
	setup := fx.counts()
	beforePosition, beforeAcked, beforeDigest, _ := pp10ImageMarkers(t, fx)
	beforeHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.NewService(fx.serving, fx.guarded); err == nil {
		t.Fatal("Q-12 unauthorized serving-lineage actor constructed recovery service")
	}
	afterUnauthorizedPosition, afterUnauthorizedAcked, afterUnauthorizedDigest, _ := pp10ImageMarkers(t, fx)
	afterUnauthorizedHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || beforePosition != afterUnauthorizedPosition || beforeAcked != afterUnauthorizedAcked || string(beforeDigest) != string(afterUnauthorizedDigest) || beforeHead.SlotHead != afterUnauthorizedHead.SlotHead {
		t.Fatal("Q-12 unauthorized recovery attempt changed AC or PostgreSQL state")
	}
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	replayClosedSurfaces(t, fx, surfaces)
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true, Evidence: replayJSON(t, map[string]string{"fixture_assumption": "protocol-only; physical D-15 proof is outside this in-process row"})}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	position, acked, digest, _ := pp10ImageMarkers(t, fx)
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chainBefore, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
		t.Fatal("Q-12 capture accepted an image with tampered acknowledged digest")
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chainAfter, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	posAfter, ackAfter, digestAfter, _ := pp10ImageMarkers(t, fx)
	if headBefore.SlotHead != headAfter.SlotHead || headBefore.AuthorityHead != headAfter.AuthorityHead || len(chainBefore) != len(chainAfter) || position != posAfter || acked != ackAfter || string(digest) != string(digestAfter) {
		t.Fatal("Q-12 tampered-image refusal changed AC or PostgreSQL state")
	}
	for _, s := range surfaces {
		body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusServiceUnavailable)
		if body != "{\"error\":\"unavailable\"}\n" || strings.Contains(body, "gate") || strings.Contains(body, "digest") || strings.Contains(body, "position") || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q-12 %s refusal disclosed state or data: %q", s.ID, body)
		}
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "unauthorized recovery actor and tampered acknowledged digest", "closed", http.StatusServiceUnavailable
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput, row.Qualification = false, "PASS"
	if delta := fx.counts().Allow - setup.Allow; delta != 0 {
		t.Fatalf("Q-12 committed allow delta=%d", delta)
	}
	row.Note = "serving-lineage actor was refused without state change; after a positive drain, capture rejected a tampered acknowledged digest without adding a fence or changing the chain/image; M/I/L/A each returned exact sanitized 503 with no gate metadata or protected bytes; zero allow."
	return row
}

func pp10Count(t *testing.T, fx *pp10ContinuityFixture, query string, args ...any) int {
	t.Helper()
	var n int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func pp10AssertClosedSurfaces(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface) {
	t.Helper()
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusServiceUnavailable)
	}
}

func pp10RecoveryRow25(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-25", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	m, i := pp10SurfaceByID(t, surfaces, "M"), pp10SurfaceByID(t, surfaces, "I")
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(m.Grant), "", http.StatusNoContent)
	fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(i), "", http.StatusNoContent)
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	pp10RestoreGrantAndCursor(t, fx, "synthetic_inspection_requests", i.Grant, position, acked, digest, root)
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if cap.ImagePosition != acked || len(cap.Gap) != 2 {
		t.Fatalf("Q-25 behind-head image/gap mismatch: %d/%d", cap.ImagePosition, len(cap.Gap))
	}
	predecessor := ""
	for n, source := range cap.Gap {
		step := pp10ReplayExactRevoke(t, fx, source, fmt.Sprintf("q25-behind-%02d", n), predecessor, uint64(n))
		if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			t.Fatal(err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
		predecessor = step.ID
	}
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: i.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	// A second capture at the same positioned authority head with an
	// unresolved intent exercises the other position shape and exact explicit
	// non-carry-forward disposition.
	same := pp10SamePositionUnresolvedRecovery(t, fx, surfaces, "q25")
	// The completed recoveries above legitimately re-serve their positive
	// control reads; §13 "no allow" governs the interruption and refusal
	// controls below (each on independent fixtures), so measure from here.
	refusals := fx.counts().Allow
	// The five crash boundaries are run against independent real fixtures;
	// they prove server receipts/readbacks without conflating one crash state.
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	for _, boundary := range boundaries {
		t.Run("boundary-"+boundary, func(t *testing.T) { pp10RecoveryBoundaryCase(t, boundary) })
	}
	// Refusal controls: changed projected rows, tampered local receipt, and a
	// tampered acknowledged cursor each leave the recovery owner closed.
	pp10RecoveryTamperCases(t)
	row.Scenario, row.Readiness, row.HTTPStatus = "behind-head and same-position unresolved-intent recovery with five crash boundaries and three tamper refusals", "closed during every interruption; opens only after exact completion", http.StatusServiceUnavailable
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput, row.Qualification = false, "PASS"
	if delta := fx.counts().Allow - refusals; delta != 0 {
		t.Fatalf("Q-25 recovery committed allow delta=%d", delta)
	}
	row.Note = fmt.Sprintf("behind-head gap replay and same-position unresolved intent both stayed closed until exact completion; boundary resumes=%v; tampered rows/receipt/cursor refused without an attestation; same-position receipt=%v. In-process restore surrogates do not claim physical data-directory rollback or independently proven engine termination.", boundaries, same)
	return row
}

func pp10SamePositionUnresolvedRecovery(t *testing.T, fx *pp10ContinuityFixture, surfaces []pp10Surface, suffix string) string {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentID := "pp10-" + suffix + "-same-position-intent"
	transition := authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "33333333-3333-4333-8333-333333333333", ActorID: fx.http.e.users["erin"], IntentID: intentID}
	_, _, err = fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})})
	if err != nil {
		t.Fatal(err)
	}
	headIntent, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headIntent.AuthorityHead != head.AuthorityHead {
		t.Fatal("unresolved intent changed authority position")
	}
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if cap.ImagePosition != head.AuthorityHead || len(cap.UnresolvedIntents) != 1 || cap.UnresolvedIntents[0] != intentID {
		t.Fatalf("same-position capture mismatch: %+v", cap)
	}
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := recovery.StepPlan{ID: "q25-not-carried-forward", Index: 0, Operation: "resolve_intent", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, map[string]any{"intent_id": intentID, "source_intent_digest": replayIntentDigest(t, fx, intentID)}), Rationale: "same-position intent explicitly not carried forward", IntentID: intentID, Disposition: "not_carried_forward"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatal(err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, nil)
	return step.ID
}

func pp10RecoveryBoundaryCase(t *testing.T, boundary string) {
	t.Helper()
	fx := newPP10ContinuityFixture(t)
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
	if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest {
		t.Fatal("boundary case did not capture exact source gap")
	}
	step := pp10ReplayExactRevoke(t, fx, source, "q25-boundary-step", "", 0)
	var injected int
	oldFault := recovery.StepFault
	recovery.StepFault = func(got string) bool {
		if got == boundary {
			injected++
			return true
		}
		return false
	}
	stepErr := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step)
	recovery.StepFault = oldFault
	if stepErr == nil || injected != 1 {
		t.Fatalf("boundary %s not injected once: n=%d err=%v", boundary, injected, stepErr)
	}
	wantReceipt := boundary == recovery.StepBoundaryPGCommitAck || boundary == recovery.StepBoundaryProgressAppend || boundary == recovery.StepBoundaryProgressAck
	wantProgress := boundary == recovery.StepBoundaryProgressAck
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, wantReceipt, wantProgress)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	// For every boundary, restore the before-image and authenticated cursor,
	// while retaining AC prepare/progress; retry the immutable plan under a
	// fresh Service. This is not a PostgreSQL data-directory rollback claim.
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(fx.http.ctx, `DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	fresh, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err = fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("exact retry after restored cursor: %v", err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err = fresh.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err = fresh.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
}

func pp10RecoveryTamperCases(t *testing.T) {
	t.Helper()
	t.Run("rows", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		svc := replayRecovery(t, fx)
		rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		replayBarrier(t, fx, svc, rid, generation)
		// Diverge a real authority-bearing governing row after the barrier
		// (the projects epoch trigger neutralizes direct counter writes, and
		// an interval cannot be added to the bigint epoch).
		if tag, terr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, fx.http.e.tenant, fx.http.e.users["erin"]); terr != nil || tag.RowsAffected() != 1 {
			t.Fatalf("Q-25 governing-row tamper fixture inactive: %v", terr)
		}
		if _, err = svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
			t.Fatal("tampered projected row was fenced")
		}
		pp10AssertClosedSurfaces(t, fx, surfaces)
	})
	t.Run("receipt", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		svc, rid, _, cap, _ := pp10RecoverySetup(t, fx, surfaces)
		m := pp10SurfaceByID(t, surfaces, "M")
		step := replayStepPlan(t, fx, rid, "q25-tamper-receipt", m.Grant, 0)
		if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			t.Fatal(err)
		}
		// Disposable fixture only: emulate a restored image whose receipt was
		// tampered, bypassing the immutability trigger exactly like the
		// invalidation-cursor fixtures (no physical rollback claim).
		ttx, terr := fx.http.e.st.DB.Begin(fx.http.ctx)
		if terr != nil {
			t.Fatal(terr)
		}
		if _, terr = ttx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); terr != nil {
			_ = ttx.Rollback(context.Background())
			t.Fatal(terr)
		}
		if _, terr = ttx.Exec(fx.http.ctx, `UPDATE synthetic_recovery_steps SET after_digest=$4 WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, fx.http.e.tenant, rid, step.ID, make([]byte, 32)); terr != nil {
			_ = ttx.Rollback(context.Background())
			t.Fatal(terr)
		}
		if terr = ttx.Commit(fx.http.ctx); terr != nil {
			t.Fatal(terr)
		}
		if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err == nil {
			t.Fatal("tampered PG receipt accepted")
		}
		pp10AssertClosedSurfaces(t, fx, surfaces)
	})
	t.Run("cursor", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		svc := replayRecovery(t, fx)
		rid, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		replayBarrier(t, fx, svc, rid, generation)
		if _, err = fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err = svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, generation); err == nil {
			t.Fatal("tampered acknowledged cursor accepted")
		}
		pp10AssertClosedSurfaces(t, fx, surfaces)
	})
}

func pp10RecoveryRow32(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-32", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	absent := "11111111-1111-4111-8111-111111111111"
	approved := replayAppendTransition(t, fx, "q32-omitted-approval", "approve", absent)
	revoked := replayAppendTransition(t, fx, "q32-later-revoke", "revoke", absent)
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if len(cap.Gap) < 2 || cap.Gap[len(cap.Gap)-1].Position != revoked.Position {
		t.Fatal("Q-32 missing authenticated omitted approval/revoke gap")
	}
	beforeGov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	first := recovery.StepPlan{ID: "q32-omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: beforeGov, AfterDigest: beforeGov, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: approved.Position, SourceDigest: approved.Digest, GrantTable: "synthetic_read_grants", GrantID: absent}), Rationale: "omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, first); err != nil {
		t.Fatalf("Q-32 omitted approval no-op: %v", err)
	}
	second := recovery.StepPlan{ID: "q32-revoke-after-approval", Index: 1, Predecessor: first.ID, Operation: "no_op", BeforeDigest: beforeGov, AfterDigest: beforeGov, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: revoked.Position, SourceDigest: revoked.Digest, GrantTable: "synthetic_read_grants", GrantID: absent}), Rationale: "revoke_omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, second); err != nil {
		t.Fatalf("Q-32 later absent revoke no-op: %v", err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, first, true, true)
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, second, true, true)
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND after_digest=$3`, fx.http.e.tenant, rid, beforeGov[:]) != 2 {
		t.Fatal("Q-32 did not persist distinct identical-digest receipts")
	}
	headBefore, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	bad := recovery.StepPlan{ID: "q32-unrelated-absent", Index: 2, Predecessor: second.ID, Operation: "no_op", BeforeDigest: beforeGov, AfterDigest: beforeGov, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: revoked.Position, SourceDigest: revoked.Digest, GrantTable: "synthetic_read_grants", GrantID: "22222222-2222-4222-8222-222222222222"}), Rationale: "revoke_omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, bad); err == nil {
		t.Fatal("unrelated absent state accepted")
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headBefore.SlotHead != headAfter.SlotHead {
		t.Fatal("unrelated absence refusal changed AC state")
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	// The no-op projections consume their source positions without applying
	// rows (§9.4 resume-by-identity); advance the authenticated cursor to
	// the gap end before the attestation so completion binds the exact
	// post-gap image (pos == attestation position - 1).
	if tag, aerr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, revoked.Position, approved.Position-1); aerr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Q-32 cursor advance to the gap end: err=%v rows=%d", aerr, tag.RowsAffected())
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "absent omitted approval then later revoke at identical governing digest", "ready after exact completion", http.StatusOK
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput = true
	row.Qualification = "PASS"
	row.Note = "two explicit plan-bound no-ops have distinct immutable step ids/indexes, PG receipts, AC prepares/progress and equal before/after governing digests; exact retry is identity-bound; unrelated absent target refused without chain/receipt change; gate remained closed until exact completion."
	return row
}

func pp10RecoveryRow26(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-26", Path: "M/I/L/A"}
	// Exercise each automatic narrowing family against its exact captured
	// before-image, and keep omitted approval/revoke behavior distinct.
	pp10NarrowingIntentCase(t, fx, "revoke")
	t.Run("revoke-prepare-resume", func(t *testing.T) { pp10RecoveryBoundaryCase(t, recovery.StepBoundaryPrepareAck) })
	t.Run("disable-before-after", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		m := pp10SurfaceByID(t, surfaces, "M")
		// Disposable fixture deployment emulation: this deployment's
		// recovery writer also owns user-disable replay, granted the same
		// way the base fixture grants revoked_at to the inspection group.
		fx.http.exec(t, `GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery`)
		source := pp10AppendNarrowingSource(t, fx, "disable", fx.http.e.users["alice"], "")
		svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
		pp10AssertClosedSurfaces(t, fx, surfaces)
		step := pp10NarrowingReplayStep(t, fx, "disable", fx.http.e.users["alice"], "", "q26-disable-replay", "", 0, source.Position)
		oldFault := recovery.StepFault
		injected := 0
		recovery.StepFault = func(boundary string) bool {
			if boundary == recovery.StepBoundaryPrepareAck {
				injected++
				return true
			}
			return false
		}
		err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step)
		recovery.StepFault = oldFault
		if err == nil || injected != 1 {
			t.Fatalf("Q-26 disable prepare interruption: count=%d err=%v", injected, err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, false, false)
		pp10AssertClosedSurfaces(t, fx, surfaces)
		fresh, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		if err := fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			t.Fatalf("Q-26 disable narrowing replay: %v", err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
		var disabled bool
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["alice"]).Scan(&disabled); err != nil || !disabled {
			t.Fatalf("Q-26 disable replay did not apply the exact after-state: %v", err)
		}
		// The disabled reader's own grant is refused at the identity layer
		// (403, no protected bytes); the narrowing's exact after-state is the
		// durable disabled flag above, not a closed-gate 503.
		disabledRead := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusForbidden)
		if strings.Contains(disabledRead, "protected fixture body") {
			t.Fatal("Q-26 disabled reader still received protected bytes")
		}
		if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatal(err)
		}
		if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatal(err)
		}
		pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
		pp10RequireGateState(t, fx, records.GateOpenCurrent)
	})
	t.Run("remap-before-after", func(t *testing.T) {
		fx := newPP10ContinuityFixture(t)
		surfaces := pp10AllSurfaces(t, fx)
		source := pp10AppendNarrowingSource(t, fx, "remap", fx.http.e.p1, fx.http.otherMatter)
		svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
		pp10AssertClosedSurfaces(t, fx, surfaces)
		step := pp10NarrowingReplayStep(t, fx, "remap", fx.http.e.p1, fx.http.otherMatter, "q26-remap-replay", "", 0, source.Position)
		oldFault := recovery.StepFault
		injected := 0
		recovery.StepFault = func(boundary string) bool {
			if boundary == recovery.StepBoundaryPrepareAck {
				injected++
				return true
			}
			return false
		}
		err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step)
		recovery.StepFault = oldFault
		if err == nil || injected != 1 {
			t.Fatalf("Q-26 remap prepare interruption: count=%d err=%v", injected, err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, false, false)
		pp10AssertClosedSurfaces(t, fx, surfaces)
		fresh, err := recovery.NewService(fx.operator, fx.guarded)
		if err != nil {
			t.Fatal(err)
		}
		if err := fresh.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
			t.Fatalf("Q-26 remap narrowing replay: %v", err)
		}
		pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
		var matter string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1).Scan(&matter); err != nil || matter != fx.http.otherMatter {
			t.Fatalf("Q-26 remap replay did not apply the exact after-state: %v", err)
		}
		pp10AssertClosedSurfaces(t, fx, surfaces)
		if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatal(err)
		}
		if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
			t.Fatal(err)
		}
		pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
		pp10RequireGateState(t, fx, records.GateOpenCurrent)
	})
	t.Run("no-op-identities", func(t *testing.T) {
		inner := newPP10ContinuityFixture(t)
		pp10RecoveryRow32(t, inner, inner.counts())
	})
	t.Run("reenable-not-carried-forward", func(t *testing.T) { pp10ReenableNotCarriedForward(t, newPP10ContinuityFixture(t)) })
	t.Run("later-epoch-refusal", func(t *testing.T) { pp10LaterEpochRefusal(t, newPP10ContinuityFixture(t)) })
	t.Run("unexpected-projection", func(t *testing.T) { pp10RecoveryTamperCases(t) })
	t.Run("widening-phase1-retry", func(t *testing.T) {
		pp10WideningPhase1Retry(t, newPP10ContinuityFixture(t), false)
		pp10WideningPhase1Retry(t, newPP10ContinuityFixture(t), true)
	})
	row.Scenario, row.Readiness, row.HTTPStatus = "exact narrowing, omission, re-enable refusal, later-epoch ambiguity and widening Phase-1 provenance", "recovered only for exact classified states; otherwise closed", http.StatusServiceUnavailable
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput, row.Qualification = false, "PASS"
	row.Note = "revocation, disable and remap intents carry exact before-images and produce authenticated exact after-state records; absent approval/revoke no-ops have distinct receipts; re-enable stays unresolved until explicit not_carried_forward; remap after later epoch drift stays closed; widening Phase-1 is forwarded only with the same committed grant image and not after restored image. Fixture-authored unresolved intents test the in-process classifier, not a physical restore/drain topology."
	return row
}

func pp10NarrowingIntentCase(t *testing.T, fx *pp10ContinuityFixture, kind string) {
	t.Helper()
	surfaces := pp10AllSurfaces(t, fx)
	m := pp10SurfaceByID(t, surfaces, "M")
	intentID := "q26-" + kind + "-intent"
	transition := authority.TransitionPayload{ActorID: fx.http.e.users["erin"]}
	var expectedKind authority.Kind
	switch kind {
	case "revoke":
		transition.Kind, transition.GrantTable, transition.GrantID = "revoke", "synthetic_membership_grants", m.Grant
		transition.Applied = json.RawMessage(`{"revoked_at":null}`)
		expectedKind = authority.KindRevoke
	case "disable":
		transition.Kind, transition.SubKind, transition.GrantTable, transition.GrantID = "epoch_advance", "disable", "users", fx.http.e.users["alice"]
		var beforeState string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT jsonb_build_object('disabled_at',extract(epoch from disabled_at),'protected_membership_epoch',protected_membership_epoch)::text FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, transition.GrantID).Scan(&beforeState); err != nil {
			t.Fatal(err)
		}
		transition.Applied = json.RawMessage(beforeState)
		expectedKind = authority.KindEpochAdvance
	case "remap":
		transition.Kind, transition.SubKind, transition.GrantTable, transition.GrantID, transition.ProjectID = "epoch_advance", "remap", "projects", fx.http.e.p1, fx.http.e.p1
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id<>$2 ORDER BY id LIMIT 1`, fx.http.e.tenant, fx.http.e.p1).Scan(&transition.MatterID); err != nil {
			t.Fatal(err)
		}
		var matter string
		var epoch float64
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text,coalesce(protected_membership_epoch::float8,-1) FROM projects WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1).Scan(&matter, &epoch); err != nil {
			t.Fatal(err)
		}
		transition.Applied = replayJSON(t, struct {
			MatterID string  `json:"matter_id"`
			Epoch    float64 `json:"protected_membership_epoch"`
		}{matter, epoch})
		expectedKind = authority.KindEpochAdvance
	default:
		t.Fatalf("unknown narrowing case %q", kind)
	}
	pp10AppendIntentOnly(t, fx, intentID, transition)
	allowBefore := pp10SurfaceAllows(t, fx, m)
	first := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusServiceUnavailable)
	if first != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, m) != allowBefore {
		t.Fatalf("%s narrowing did not fail closed before resolution", kind)
	}
	if kind != "revoke" {
		// Disable/remap classification runs in the inspection family's
		// §7.1.1 resolveOutstanding pass, which a refused gated request
		// triggers (verifiedSelection path); the membership read above only
		// fails closed. The request itself must stay sanitized 503.
		var holdID string
		if qerr := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM holds WHERE tenant_id=$1 AND matter_id=$2 ORDER BY id LIMIT 1`, fx.http.e.tenant, fx.http.matter).Scan(&holdID); qerr != nil {
			t.Fatal(qerr)
		}
		resolution := fx.http.call(t, "dave", http.MethodPost, "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"narrowing resolution trigger"}`, fx.http.e.p1, fx.http.matter, fx.http.fixture.turn.TurnID, holdID, fx.http.e.users["alice"]), http.StatusServiceUnavailable)
		if resolution != "{\"error\":\"unavailable\"}\n" {
			t.Fatalf("%s resolution request was not sanitized: %q", kind, resolution)
		}
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var applied *authority.Record
	for i := range chain {
		rec := chain[i]
		if rec.Kind != expectedKind {
			continue
		}
		var tr authority.TransitionPayload
		if json.Unmarshal(rec.Payload, &tr) == nil && tr.IntentID == intentID {
			copy := rec
			applied = &copy
		}
	}
	if applied == nil {
		t.Fatalf("%s narrowing intent has no exact positioned authority record", kind)
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil || applied.GoverningDigest != gov {
		t.Fatalf("%s after-state digest mismatch: %v", kind, err)
	}
	switch kind {
	case "revoke":
		if got := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusNotFound); strings.Contains(got, "protected fixture body") {
			t.Fatal("revoke narrowed grant still served")
		}
	case "disable":
		var disabled bool
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, transition.GrantID).Scan(&disabled); err != nil || !disabled {
			t.Fatalf("disable exact after-state missing: %v", err)
		}
		fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusNotFound)
	case "remap":
		var matter string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, transition.GrantID).Scan(&matter); err != nil || matter != transition.MatterID {
			t.Fatalf("remap exact after-state mismatch: %v", err)
		}
		fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusNotFound)
	}
}

func pp10ReenableNotCarriedForward(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	surfaces := pp10AllSurfaces(t, fx)
	userID := fx.http.e.users["alice"]
	intentID := "q26-reenable-not-carried"
	pp10AppendIntentOnly(t, fx, intentID, authority.TransitionPayload{Kind: "epoch_advance", SubKind: "re-enable", GrantTable: "users", GrantID: userID, ActorID: fx.http.e.users["erin"], Applied: replayJSON(t, map[string]any{"disabled_at": 1, "protected_membership_epoch": 1})})
	pp10AssertClosedSurfaces(t, fx, surfaces)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(head.UnresolvedIntents) != 1 || head.UnresolvedIntents[0] != intentID {
		t.Fatal("re-enable intent was automatically applied or resolved")
	}
	var disabled bool
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, userID).Scan(&disabled); err != nil {
		t.Fatal(err)
	}
	if disabled {
		t.Fatal("fixture active user unexpectedly disabled")
	}
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := recovery.StepPlan{ID: "q26-reenable-not-carried-forward", Index: 0, Operation: "resolve_intent", BeforeDigest: before, AfterDigest: before, Affected: replayJSON(t, map[string]any{"intent_id": intentID, "source_intent_digest": replayIntentDigest(t, fx, intentID)}), Rationale: "widening re-enable is not carried forward", IntentID: intentID, Disposition: "not_carried_forward"}
	if len(cap.UnresolvedIntents) != 1 || cap.UnresolvedIntents[0] != intentID {
		t.Fatal("re-enable was not captured by guarded recovery")
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatal(err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
}

func pp10LaterEpochRefusal(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	surfaces := pp10AllSurfaces(t, fx)
	m := pp10SurfaceByID(t, surfaces, "M")
	var matter string
	var epoch float64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT matter_id::text,coalesce(protected_membership_epoch::float8,-1) FROM projects WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1).Scan(&matter, &epoch); err != nil {
		t.Fatal(err)
	}
	intentID := "q26-remap-later-epoch"
	tr := authority.TransitionPayload{Kind: "epoch_advance", SubKind: "remap", GrantTable: "projects", GrantID: fx.http.e.p1, ProjectID: fx.http.e.p1, MatterID: fx.http.otherMatter, ActorID: fx.http.e.users["erin"], Applied: replayJSON(t, struct {
		MatterID string  `json:"matter_id"`
		Epoch    float64 `json:"protected_membership_epoch"`
	}{matter, epoch})}
	pp10AppendIntentOnly(t, fx, intentID, tr)
	// Disposable fixture only: advance the epoch directly, bypassing the
	// trigger that neutralizes plain counter writes, so the recorded
	// before-image no longer matches (later epoch transition, §13 Q-26(d)).
	dtx, derr := fx.http.e.st.DB.Begin(fx.http.ctx)
	if derr != nil {
		t.Fatal(derr)
	}
	if _, derr = dtx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); derr != nil {
		_ = dtx.Rollback(context.Background())
		t.Fatal(derr)
	}
	if _, derr = dtx.Exec(fx.http.ctx, `UPDATE projects SET protected_membership_epoch=protected_membership_epoch+1 WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.p1); derr != nil {
		_ = dtx.Rollback(context.Background())
		t.Fatal(derr)
	}
	if derr = dtx.Commit(fx.http.ctx); derr != nil {
		t.Fatal(derr)
	}
	for n := 0; n < 2; n++ {
		pp10AssertClosedSurfaces(t, fx, surfaces)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(head.UnresolvedIntents) != 1 || head.UnresolvedIntents[0] != intentID {
		t.Fatal("later epoch remap was auto-resolved")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind == authority.KindEpochAdvance {
			var p authority.TransitionPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intentID {
				t.Fatal("unprovable later-epoch remap was forwarded")
			}
		}
	}
	if pp10SurfaceAllows(t, fx, m) != 0 {
		t.Fatal("ambiguous remap committed a widening allow")
	}
}

func pp10WideningPhase1Retry(t *testing.T, fx *pp10ContinuityFixture, restored bool) {
	t.Helper()
	surfaces := pp10AllSurfaces(t, fx)
	m := pp10SurfaceByID(t, surfaces, "M")
	req := fx.http.propose(t)
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	allowBefore := pp10SurfaceAllows(t, fx, m)
	path, body := approveMembershipRequest(req)
	oldFault := records.TransitionFault
	records.TransitionFault = func(phase int) bool { return phase == 1 }
	resp := fx.http.send(fx.http.ctx, "erin", http.MethodPost, path, body)
	records.TransitionFault = oldFault
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("Phase-1 widening interruption status=%d", resp.Code)
	}
	var intentID, grantID string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT intent_id FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&intentID); err != nil {
		t.Fatal(err)
	}
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT id::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND request_id=$2`, fx.http.e.tenant, req.ID).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	if restored {
		tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil {
			t.Fatal(err)
		}
		for _, q := range []struct {
			sql  string
			args []any
		}{{`DELETE FROM synthetic_authority_pending WHERE tenant_id=$1 AND intent_id=$2`, []any{fx.http.e.tenant, intentID}}, {`DELETE FROM synthetic_membership_audit WHERE tenant_id=$1 AND grant_id=$2`, []any{fx.http.e.tenant, grantID}}, {`DELETE FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, []any{fx.http.e.tenant, grantID}}, {`UPDATE synthetic_authority_position SET position=$2,acked_position=$3,acked_digest=$4,completion_root=$5 WHERE tenant_id=$1`, []any{fx.http.e.tenant, position, acked, digest, root}}} {
			if _, err = tx.Exec(fx.http.ctx, q.sql, q.args...); err != nil {
				t.Fatal(err)
			}
		}
		if err = tx.Commit(fx.http.ctx); err != nil {
			t.Fatal(err)
		}
	}
	first := fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusServiceUnavailable)
	if first != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, m) != allowBefore {
		t.Fatal("widening retry refusal leaked bytes or allow")
	}
	if restored {
		pp10AssertClosedSurfaces(t, fx, surfaces)
		head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if len(head.UnresolvedIntents) == 0 {
			t.Fatal("restored widening intent was incorrectly resolved")
		}
		chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range chain {
			if rec.Kind == authority.KindApprove {
				var p authority.TransitionPayload
				if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intentID {
					t.Fatal("restored image forwarded a widening approval")
				}
			}
		}
		return
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rec := range chain {
		if rec.Kind == authority.KindApprove {
			var p authority.TransitionPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.IntentID == intentID {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("same granted image failed to forward exact committed Phase-1 provenance")
	}
	body = fx.http.call(t, "alice", http.MethodGet, m.Path, "", http.StatusOK)
	if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" || pp10SurfaceAllows(t, fx, m) != allowBefore+1 {
		t.Fatal("same-image original grant did not yield one exact allow")
	}
}

func pp10RecoveryRow33(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-33", Path: "M/I/L/A"}
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	absent := "11111111-1111-4111-8111-111111111111"
	source := replayAppendTransition(t, fx, "q33-prior-omitted-approval", "approve", absent)
	prePos, preAcked, preDigest, preRoot := pp10ImageMarkers(t, fx)
	firstSvc, firstID, firstGen, firstCap, _ := pp10RecoverySetup(t, fx, surfaces)
	if len(firstCap.Gap) != 1 || firstCap.Gap[0].Digest != source.Digest {
		t.Fatal("Q-33 first recovery gap differs from omitted approval")
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: absent}
	priorStep := recovery.StepPlan{ID: "q33-prior-omitted-step", Index: 0, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := firstSvc.Step(fx.http.ctx, fx.http.e.tenant, firstID, firstCap.FenceID, priorStep); err != nil {
		t.Fatalf("first recovery omitted-source disposition: %v", err)
	}
	// The no-op projection consumes its source position without applying
	// rows; advance the authenticated cursor to the gap end before the
	// attestation (pos == attestation position - 1).
	if tag, aerr := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, source.Position-1); aerr != nil || tag.RowsAffected() != 1 {
		t.Fatalf("Q-33 first cursor advance to the gap end: err=%v rows=%d", aerr, tag.RowsAffected())
	}
	if err := firstSvc.Attest(fx.http.ctx, fx.http.e.tenant, firstID, firstGen); err != nil {
		t.Fatal(err)
	}
	if err := firstSvc.Complete(fx.http.ctx, fx.http.e.tenant, firstID, firstGen); err != nil {
		t.Fatal(err)
	}
	firstComplete := pp10AssertCompletedRecovery(t, fx, firstID, firstGen, firstCap.Gap)
	// Restore the pre-attestation image while the AC retains the completed
	// recovery ancestry. The projected rows still equal the old acknowledged
	// post-state, so the prior attestation appears in the next captured gap.
	pp10RestoreGrantAndCursor(t, fx, "", "", prePos, preAcked, preDigest, preRoot)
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
		{`DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, []any{fx.http.e.tenant, firstID}},
		{`DELETE FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND position=$2`, []any{fx.http.e.tenant, firstComplete.AttestationPosition}},
		{`DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2`, []any{fx.http.e.tenant, firstComplete.AuditID}},
		{`DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='attestation' AND detail_digest=$2`, []any{fx.http.e.tenant, firstComplete.AttestationDigest[:]}},
	} {
		if _, err := tx.Exec(fx.http.ctx, q.sql, q.args...); err != nil {
			_ = tx.Rollback(context.Background())
			t.Fatalf("restore prior recovery local receipt/audit: %v", err)
		}
	}
	if err := tx.Commit(fx.http.ctx); err != nil {
		t.Fatal(err)
	}
	// The fixture's own approvals and reads commit read decisions; §13
	// "absent source decision audits are not fabricated" is a relative
	// guarantee across the repeated recovery, so pin the count first.
	decisionsBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant)
	secondSvc, secondID, _, secondCap, _ := pp10RecoverySetup(t, fx, surfaces)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	var historical *authority.Record
	for i := range secondCap.Gap {
		if secondCap.Gap[i].Kind == authority.KindRecoveryAttestation {
			copy := secondCap.Gap[i]
			historical = &copy
		}
	}
	if historical == nil {
		t.Fatal("Q-33 prior recovery attestation absent from repeated-recovery gap")
	}
	secondBefore, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	firstNoOp := recovery.StepPlan{ID: "q33-replay-prior-omission", Index: 0, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, firstNoOp); err != nil {
		t.Fatalf("Q-33 exact prior source disposition: %v", err)
	}
	attNoOp := recovery.StepPlan{ID: "q33-historical-attestation-not-noop", Index: 1, Predecessor: firstNoOp.ID, Operation: "no_op", BeforeDigest: secondBefore, AfterDigest: secondBefore, Affected: replayJSON(t, recovery.NoOpSource{SourcePosition: historical.Position, SourceDigest: historical.Digest, GrantTable: "synthetic_read_grants", GrantID: absent}), Rationale: "historical recovery bridge"}
	if err := secondSvc.Step(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, attNoOp); err == nil {
		t.Fatal("Q-33 historical attestation was accepted as an ordinary no-op")
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := secondSvc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.FenceID, historical.Position); err != nil {
		t.Fatalf("Q-33 authenticated historical completion bridge: %v", err)
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if err := secondSvc.Attest(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q-33 attestation with historical bridge: %v", err)
	}
	if err := secondSvc.Complete(fx.http.ctx, fx.http.e.tenant, secondID, secondCap.Generation); err != nil {
		t.Fatalf("Q-33 S6 completion with historical bridge: %v", err)
	}
	secondComplete := pp10AssertCompletedRecovery(t, fx, secondID, secondCap.Generation, secondCap.Gap)
	if secondComplete.AttestationPosition == firstComplete.AttestationPosition {
		t.Fatal("Q-33 new S6 receipt reused the historical attestation position")
	}
	// Compare the source-decision census before new legitimate protected
	// reads append their own current-profile L/A decisions below.
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1`, fx.http.e.tenant) != decisionsBefore {
		t.Fatal("Q-33 historical bridge imported or fabricated source read-decision audits")
	}
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "repeated recovery with prior attestation and missing local S6/step provenance", "historical exact post-state bridged into new committed S6 receipt", http.StatusOK
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput = true
	row.Qualification = "PASS"
	row.Note = "the prior exact completion tuple/root and authenticated replay history were bridged into the new attestation, committed S6 receipt and completion audit; C8 accepted only that externally bound bridge, and all four protected HTTP surfaces reopened on the exact current image. Ordinary historical-attestation-as-no-op remains refused and no source read-decision audits were imported. Same-owner prepared retries reuse the exact prepared bridge plan; locally-receipted completions are never bridged so unrelated later governing changes cannot wedge later recoveries; one committed bridge supersedes multiple absent anchors while orphan bridges and tampered receipts keep C8 closed; a diverged current projected image refuses the bridge (pp10continuity_q33_bridges_test.go)."
	return row
}

func pp10RecoveryRow34(t *testing.T, fx *pp10ContinuityFixture, before pp10AuditCounts) pp10ContinuityRow {
	t.Helper()
	row := pp10ContinuityRow{ID: "Q-34", Path: "M/I/L/A"}
	t.Run("unexpected-epoch-and-projection", func(t *testing.T) { pp10LaterEpochRefusal(t, newPP10ContinuityFixture(t)) })
	t.Run("widening-restored-vs-same-image", func(t *testing.T) {
		pp10WideningPhase1Retry(t, newPP10ContinuityFixture(t), true)
		pp10WideningPhase1Retry(t, newPP10ContinuityFixture(t), false)
	})
	// The parent fixture independently proves all four release surfaces remain
	// fail-closed when an exact-but-unresolved widening intent is present.
	surfaces := pp10AllSurfaces(t, fx)
	setup := fx.counts()
	absent := "11111111-1111-4111-8111-111111111111"
	intentID := "q34-unexpected-approval"
	pp10AppendIntentOnly(t, fx, intentID, authority.TransitionPayload{Kind: "approve", GrantTable: "synthetic_read_grants", GrantID: absent, ActorID: fx.http.e.users["erin"], Applied: json.RawMessage(`{}`)})
	refusalsBefore := pp10RefusalUnknowns(t, fx)
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if delta := pp10RefusalUnknowns(t, fx) - refusalsBefore; delta != len(surfaces) {
		t.Fatalf("Q-34 closed surface refusal audit delta=%d, want=%d", delta, len(surfaces))
	}
	row.Scenario, row.Readiness, row.HTTPStatus = "unexpected projected state, unprovable later epoch and widening retry provenance", "closed on ambiguity; same-image exact provenance only", http.StatusServiceUnavailable
	row.AuditDelta = pp10AuditDelta(fx.counts(), before)
	row.ProtectedOutput = false
	row.Qualification = "PASS"
	if delta := fx.counts().Allow - setup.Allow; delta != 0 {
		t.Fatalf("Q-34 ambiguity committed allow=%d", delta)
	}
	row.Note = "later project-epoch drift remains unresolved and sanitized 503; exact approval Phase-1 provenance is not forwarded on restored image but is forwarded on the same committed grant image; all four protected surfaces remained closed with zero allow. Physical rollback/drain remain outside this in-process row."
	return row
}

// pp10AdvanceToSource advances the authenticated PostgreSQL cursor to a
// source record's position inside a replay step; a no-op replay still
// consumes its source position (§9.4 resume-by-identity).
func pp10AdvanceToSource(fx *pp10ContinuityFixture, position uint64) func(context.Context, pgx.Tx) error {
	return func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, position, position-1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("no-op replay did not advance to source position %d", position)
		}
		return nil
	}
}

// pp10AppendNarrowingSource records an authenticated epoch narrowing
// (disable/remap) transition with the exact before-image, emulating the
// crash window between the AC intent record and the fenced Phase 1 apply.
func pp10AppendNarrowingSource(t *testing.T, fx *pp10ContinuityFixture, kind, grantID, targetMatter string) authority.Record {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentID := "q26-" + kind + "-intent"
	transition := authority.TransitionPayload{Kind: "epoch_advance", SubKind: kind, IntentID: intentID, GrantTable: "users", GrantID: grantID, ActorID: fx.http.e.users["erin"]}
	if kind == "remap" {
		transition.GrantTable, transition.ProjectID, transition.MatterID = "projects", grantID, targetMatter
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	transition.Applied = replayJSON(t, map[string]any{"kind": kind, "subject": grantID, "target": targetMatter})
	if _, _, err = fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: fx.http.e.tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})}); err != nil {
		t.Fatalf("append %s intent: %v", kind, err)
	}
	head, err = fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := fx.operator.Append(fx.http.ctx, &authority.AppendRequest{Kind: authority.KindEpochAdvance, TenantID: fx.http.e.tenant, Position: head.AuthorityHead + 1, GoverningDigest: gov, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: replayJSON(t, transition)})
	if err != nil {
		t.Fatalf("append %s authority record: %v", kind, err)
	}
	return *rec
}

// pp10NarrowingReplayStep replays a recorded epoch narrowing through the
// recovery writer exactly: the scoped inspection login cannot write
// users/projects (the composition check pins that separation), so §13
// Q-26(a) resumption is the recovery writer's job — its column grants are
// exactly these writes. The projected before/after digests are computed
// once in a dry-run projection and the committed application reuses the
// identical applied value.
func pp10NarrowingReplayStep(t *testing.T, fx *pp10ContinuityFixture, kind, grantID, targetMatter, stepID, predecessor string, index uint64, sourcePosition uint64) recovery.StepPlan {
	t.Helper()
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var affected json.RawMessage
	var apply func(ctx context.Context, tx pgx.Tx) error
	switch kind {
	case "disable":
		at := time.Now().UTC().Truncate(time.Microsecond)
		affected = replayJSON(t, map[string]any{"kind": "disable", "user": grantID, "disabled_at": at.UnixMicro()})
		apply = func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE users SET disabled_at=$3 WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, fx.http.e.tenant, grantID, at)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("disable replay changed %d rows", tag.RowsAffected())
			}
			return pp10AdvanceToSource(fx, sourcePosition)(ctx, tx)
		}
	case "remap":
		affected = replayJSON(t, map[string]any{"kind": "remap", "project": grantID, "matter_id": targetMatter})
		apply = func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE projects SET matter_id=$3 WHERE tenant_id=$1 AND id=$2 AND matter_id<>$3`, fx.http.e.tenant, grantID, targetMatter)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return fmt.Errorf("remap replay changed %d rows", tag.RowsAffected())
			}
			return pp10AdvanceToSource(fx, sourcePosition)(ctx, tx)
		}
	default:
		t.Fatalf("unknown narrowing replay kind %q", kind)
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
	return recovery.StepPlan{ID: stepID, Index: index, Predecessor: predecessor, Operation: "apply_narrowing", BeforeDigest: before, AfterDigest: after, Affected: affected, Rationale: "recorded narrowing exact before/after", Apply: apply}
}
