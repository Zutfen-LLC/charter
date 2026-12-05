// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
)

// recoveryProtocolFixture provisions an operator AC, activates a bootstrap
// lineage through the guarded handoff service, and binds its PG image marker.
func recoveryProtocolFixture(t *testing.T) (*Service, *authority.Client, string) {
	// Harness pools carry a charter_test_<schema> application name; the
	// drain's idle census excludes them explicitly (production excludes
	// nothing — see DrainIdleExcludePrefix).
	DrainIdleExcludePrefix = "charter_test_"
	t.Cleanup(func() { DrainIdleExcludePrefix = "" })
	t.Helper()
	ctx := context.Background()
	pool := testdb.New(t)
	tenant, err := (&store.Store{DB: pool}).CreateTenant(ctx, "https://fixture.invalid", "recovery-protocol", "recovery protocol fixture")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Provision(dir, "recovery-protocol-test", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.Serve(ln) }()
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	transport := authority.UnixTransport(sock)
	operator := authority.NewClient("http://ac/", genesis.DeploymentID, genesis.GenesisDigest, vk, transport).WithOperator(op)
	lineageKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := handoff.NewService(operator, pool)
	if err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Bootstrap(ctx, tenant, lineageKey.Digest()); err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(operator, pool)
	if err != nil {
		t.Fatal(err)
	}
	return svc, operator, tenant
}

type recoveryRun struct {
	id         string
	generation uint64
	capture    *Capture
	step       StepPlan
}

func startRecoveryThroughStep(t *testing.T, svc *Service, lineage authority.Digest, tenant string) recoveryRun {
	t.Helper()
	ctx := context.Background()
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{
		OldLineageDigest: lineage, EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"custody_receipt":"fixture-positive"}`),
	}); err != nil {
		t.Fatalf("positive drain declaration refused: %v", err)
	}
	capture, err := svc.CaptureAndFence(ctx, tenant, id, generation)
	if err != nil {
		t.Fatalf("capture and fence: %v", err)
	}
	before, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	grantID := "123e4567-e89b-42d3-a456-426614174000"
	// D5 hashes full invalidation metadata, so created_at participates in the
	// governing digest: the fixture must write one deterministic created_at in
	// both its dry-run projection and the real apply (a default now() can
	// never match, exactly the production Invalidate defect class).
	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	insertInvalidation := func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO synthetic_grant_invalidations(tenant_id,grant_table,grant_id,recovery_id,reason,created_at) VALUES($1,'synthetic_read_grants',$2,$3,'uncertain',$4)`, tenant, grantID, id, createdAt)
		return err
	}
	dry, err := svc.PG.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = dry.QueryRow(ctx, `SELECT id FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(new(string)); err != nil {
		_ = dry.Rollback(ctx)
		t.Fatal(err)
	}
	if err = insertInvalidation(ctx, dry); err != nil {
		_ = dry.Rollback(ctx)
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(ctx, dry, tenant)
	_ = dry.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	step := StepPlan{
		ID: "invalidate-fixture-grant", Index: 0, Operation: "invalidate", BeforeDigest: before,
		AfterDigest: after, Affected: raw(Invalidation{GrantTable: "synthetic_read_grants", GrantID: grantID}),
		Rationale: "uncertain", Apply: insertInvalidation,
	}
	if err = svc.Step(ctx, tenant, id, capture.FenceID, step); err != nil {
		t.Fatalf("narrowing step: %v", err)
	}
	return recoveryRun{id: id, generation: generation, capture: capture, step: step}
}

func TestRecoveryHappyPathCompletesAndClears(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	// The test uses the activated lineage digest as the recovery's prior lineage.
	lineage, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	run := startRecoveryThroughStep(t, svc, lineage.ActiveLineage, tenant)
	if err = svc.Attest(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatalf("attest: %v", err)
	}
	preComplete, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var att *authority.Record
	for i := range chain {
		if chain[i].Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(chain[i].Payload, &p) == nil && p.RecoveryID == run.id {
				x := chain[i]
				att = &x
			}
		}
	}
	if att == nil {
		t.Fatal("recovery attestation missing from AC chain")
	}
	if err = svc.Complete(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatalf("complete: %v", err)
	}
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "" {
		t.Fatalf("control slot not cleared: %+v", head.ControlSlot)
	}
	if head.CompletionCount != 1 {
		t.Fatalf("completion count=%d, want 1", head.CompletionCount)
	}
	var position, acked uint64
	var ackDigest, root []byte
	if err = svc.PG.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&position, &acked, &ackDigest, &root); err != nil {
		t.Fatal(err)
	}
	if position != att.Position || acked != att.Position || !equalBytes(ackDigest, att.Digest[:]) {
		t.Fatalf("marker does not acknowledge attestation: position=%d acked=%d att=%d digest=%x", position, acked, att.Position, ackDigest)
	}
	var ackCount int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2 AND record_digest=$3`, tenant, att.Position, att.Digest[:]).Scan(&ackCount); err != nil {
		t.Fatal(err)
	}
	if ackCount != 1 {
		t.Fatalf("attestation acknowledgment rows=%d, want 1", ackCount)
	}
	var completion authority.RecoveryCompletePayload
	completedChain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range completedChain {
		if rec.Kind == authority.KindRecoveryComplete {
			if err = json.Unmarshal(rec.Payload, &completion); err != nil {
				t.Fatal(err)
			}
		}
	}
	tuple := authority.CompletionTuple{
		RecoveryID: completion.RecoveryID, FenceID: completion.FenceID,
		AttestationPosition: completion.AttestationPosition, AttestationDigest: completion.AttestationDigest,
		CompletionID: completion.CompletionID, ReceiptDigest: completion.ReceiptDigest,
		AuditID: completion.AuditID, ImageGeneration: completion.ImageGeneration,
	}
	if expected := authority.FoldRoot(preComplete.CompletionRoot, tuple); !equalBytes(root, expected[:]) || head.CompletionRoot != expected {
		t.Fatalf("completion root mismatch: PG=%x AC=%s expected=%s", root, head.CompletionRoot, expected)
	}
	var stepCount int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, tenant, run.id).Scan(&stepCount); err != nil {
		t.Fatal(err)
	}
	if stepCount != 1 {
		t.Fatalf("step receipts=%d, want 1", stepCount)
	}
}

func TestCaptureRequiresSuccessfulDrainBoundToAdmission(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CaptureAndFence(ctx, tenant, id, generation); err == nil {
		t.Fatal("capture/fence accepted without a persisted successful drain for this admission")
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind == authority.KindRecoveryFence {
			t.Fatal("recovery fence appended without a successful drain")
		}
	}
	current, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if current.ControlSlot.Kind != "recovery" || current.ControlSlot.ID != id || current.ControlSlot.Generation != generation || head.ActiveLineage == authority.ZeroDigest {
		t.Fatalf("refusal did not preserve exact active admission: %+v", current.ControlSlot)
	}
}

func TestRecoveryProgressDoesNotAcceptRestoredEarlierCursor(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	run := startRecoveryThroughStep(t, svc, head.ActiveLineage, tenant)

	// Model a restore to the authenticated pre-step cursor: both the exact
	// mutation and its local receipt disappear, while AC prepare/progress stay.
	if _, err = svc.PG.Exec(ctx, `ALTER TABLE synthetic_recovery_steps DISABLE TRIGGER recovery_step_immutable`); err != nil {
		t.Fatalf("disable receipt immutability for restore simulation: %v", err)
	}
	if _, err = svc.PG.Exec(ctx, `DELETE FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, run.id, run.step.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.PG.Exec(ctx, `ALTER TABLE synthetic_recovery_steps ENABLE TRIGGER recovery_step_immutable`); err != nil {
		t.Fatalf("restore receipt immutability: %v", err)
	}
	if _, err = svc.PG.Exec(ctx, `ALTER TABLE synthetic_grant_invalidations DISABLE TRIGGER grant_invalidation_immutable`); err != nil {
		t.Fatalf("disable invalidation immutability for restore simulation: %v", err)
	}
	if _, err = svc.PG.Exec(ctx, `DELETE FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND recovery_id=$2`, tenant, run.id); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.PG.Exec(ctx, `ALTER TABLE synthetic_grant_invalidations ENABLE TRIGGER grant_invalidation_immutable`); err != nil {
		t.Fatalf("restore invalidation immutability: %v", err)
	}
	before, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if before != run.step.BeforeDigest {
		t.Fatalf("restore simulation did not recover exact before-state: got=%s want=%s", before, run.step.BeforeDigest)
	}

	if err = svc.Step(ctx, tenant, run.id, run.capture.FenceID, run.step); err != nil {
		t.Fatalf("resume prepared step after authenticated earlier cursor: %v", err)
	}
	var receiptCount, invalidationCount int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, run.id, run.step.ID).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND recovery_id=$2`, tenant, run.id).Scan(&invalidationCount); err != nil {
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if receiptCount != 1 || invalidationCount != 1 || after != run.step.AfterDigest {
		t.Fatalf("replay did not restore exact state: receipts=%d invalidations=%d digest=%s want=%s", receiptCount, invalidationCount, after, run.step.AfterDigest)
	}
}

func TestRecoverySamePositionWithUnresolvedIntentCompletesByPreparedDisposition(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentID := "same-position-unresolved-intent"
	_, _, err = ac.Append(ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: mustJSON(t, authority.IntentPayload{IntentID: intentID, Transition: authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "absent-grant", ActorID: "fixture-actor"}})})
	if err != nil {
		t.Fatalf("append unresolved intent: %v", err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: head.ActiveLineage, EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"custody_receipt":"same-position-control"}`)}); err != nil {
		t.Fatal(err)
	}
	capture, err := svc.CaptureAndFence(ctx, tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture.ImagePosition != head.AuthorityHead || len(capture.UnresolvedIntents) != 1 || capture.UnresolvedIntents[0] != intentID {
		t.Fatalf("capture did not preserve same-position unresolved-intent shape: position=%d intents=%v", capture.ImagePosition, capture.UnresolvedIntents)
	}
	before, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := StepPlan{ID: "resolve-absent-intent", Index: 0, Operation: "resolve_intent", BeforeDigest: before, AfterDigest: before, Affected: raw(map[string]any{"intent_id": intentID, "target": "absent-grant"}), Rationale: "target absent in exact image", IntentID: intentID, Disposition: "not_carried_forward"}
	if err = svc.Step(ctx, tenant, id, capture.FenceID, step); err != nil {
		t.Fatalf("prepared intent disposition: %v", err)
	}
	if err = svc.Attest(ctx, tenant, id, generation); err != nil {
		t.Fatalf("attest same-position recovery: %v", err)
	}
	if err = svc.Complete(ctx, tenant, id, generation); err != nil {
		t.Fatalf("complete same-position recovery: %v", err)
	}
	completed, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if completed.ControlSlot.Kind != "" || len(completed.UnresolvedIntents) != 0 || completed.CompletionCount != head.CompletionCount+1 {
		t.Fatalf("same-position recovery did not resolve/complete exactly: slot=%+v intents=%v completions=%d", completed.ControlSlot, completed.UnresolvedIntents, completed.CompletionCount)
	}
}

func appendProjectedTransition(t *testing.T, ac *authority.Client, tenant, intentID, kind, grantID string) authority.Record {
	t.Helper()
	ctx := context.Background()
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	transition := authority.TransitionPayload{Kind: kind, GrantTable: "synthetic_read_grants", GrantID: grantID, ActorID: "projection-fixture", IntentID: intentID}
	_, _, err = ac.Append(ctx, &authority.AppendRequest{Kind: authority.KindIntent, TenantID: tenant, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: mustJSON(t, authority.IntentPayload{IntentID: intentID, Transition: transition})})
	if err != nil {
		t.Fatalf("append %s intent: %v", kind, err)
	}
	head, err = ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	record, _, err := ac.Append(ctx, &authority.AppendRequest{Kind: authority.Kind(kind), TenantID: tenant, Position: head.AuthorityHead + 1, GoverningDigest: authority.Digest{1}, ExpectedSlot: head.SlotHead + 1, ExpectedAuthorityHead: head.AuthorityHead, Payload: mustJSON(t, transition)})
	if err != nil {
		t.Fatalf("append %s transition: %v", kind, err)
	}
	return *record
}

func TestRecoveryNoOpStepsUseDistinctReceiptsAtIdenticalDigest(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	approved := appendProjectedTransition(t, ac, tenant, "projection-approve-intent", "approve", "11111111-1111-4111-8111-111111111111")
	revoked := appendProjectedTransition(t, ac, tenant, "projection-revoke-intent", "revoke", "11111111-1111-4111-8111-111111111111")
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: head.ActiveLineage, EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"custody_receipt":"no-op-control"}`)}); err != nil {
		t.Fatal(err)
	}
	capture, err := svc.CaptureAndFence(ctx, tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	before, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	first := StepPlan{ID: "omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: raw(NoOpSource{SourcePosition: approved.Position, SourceDigest: approved.Digest, GrantTable: "synthetic_read_grants", GrantID: "11111111-1111-4111-8111-111111111111"}), Rationale: "omitted_approval"}
	if err = svc.Step(ctx, tenant, id, capture.FenceID, first); err != nil {
		t.Fatalf("first plan-bound no-op: %v", err)
	}
	second := StepPlan{ID: "revoke-omitted-approval", Index: 1, Predecessor: first.ID, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: raw(NoOpSource{SourcePosition: revoked.Position, SourceDigest: revoked.Digest, GrantTable: "synthetic_read_grants", GrantID: "11111111-1111-4111-8111-111111111111"}), Rationale: "revoke_omitted_approval"}
	if err = svc.Step(ctx, tenant, id, capture.FenceID, second); err != nil {
		t.Fatalf("second plan-bound no-op: %v", err)
	}
	var receiptCount int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND after_digest=$3`, tenant, id, before[:]).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if receiptCount != 2 {
		t.Fatalf("identical-digest no-op receipts=%d, want 2 distinct step receipts", receiptCount)
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	progress := map[string]authority.ReplayProgressPayload{}
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayProgress {
			continue
		}
		var p authority.ReplayProgressPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == id {
			progress[p.StepID] = p
		}
	}
	if len(progress) != 2 || progress[first.ID].AfterDigest != before || progress[second.ID].AfterDigest != before || progress[first.ID].ReceiptDigest == progress[second.ID].ReceiptDigest {
		t.Fatalf("no-op progress failed identity/digest separation: rows=%d", len(progress))
	}
}

func TestRecoveryStepResumeIsIdempotent(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	run := startRecoveryThroughStep(t, svc, head.ActiveLineage, tenant)
	if err = svc.Step(ctx, tenant, run.id, run.capture.FenceID, run.step); err != nil {
		t.Fatalf("resuming exact step: %v", err)
	}
	var steps int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, tenant, run.id).Scan(&steps); err != nil {
		t.Fatal(err)
	}
	if steps != 1 {
		t.Fatalf("step receipts=%d after resume, want 1", steps)
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var progress int
	for _, rec := range chain {
		if rec.Kind == authority.KindReplayProgress {
			var p authority.ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == run.id && p.StepID == run.step.ID {
				progress++
			}
		}
	}
	if progress != 1 {
		t.Fatalf("replay progress records=%d, want 1", progress)
	}
	var current, after authority.Digest
	var afterBytes []byte
	if err = svc.PG.QueryRow(ctx, `SELECT after_digest FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, run.id, run.step.ID).Scan(&afterBytes); err != nil {
		t.Fatal(err)
	}
	if len(afterBytes) != len(after) {
		t.Fatalf("stored after digest length=%d, want %d", len(afterBytes), len(after))
	}
	copy(after[:], afterBytes)
	current, err = records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if current != after {
		t.Fatalf("governing state changed on duplicate step: current=%s receipt=%s", current, after)
	}
}

func TestRecoveryDrainRefusalHoldsClosed(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	active, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: active.ActiveLineage, EngineTerminated: true}); err == nil {
		t.Fatal("incomplete drain proof accepted")
	}
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id {
		t.Fatalf("recovery did not remain closed: %+v", head.ControlSlot)
	}
	var denied int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='deny'`, tenant).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if denied != 1 {
		t.Fatalf("drain denial audit count=%d, want 1", denied)
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind == authority.KindRecoveryFence {
			t.Fatal("fence appended despite drain refusal")
		}
	}
}

func TestRecoveryCaptureR2MismatchRefuses(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	active, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{
		OldLineageDigest: active.ActiveLineage, EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"custody_receipt":"fixture-positive"}`),
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, err = svc.PG.Exec(ctx, `UPDATE synthetic_authority_position SET acked_digest=decode(repeat('00',32),'hex') WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.CaptureAndFence(ctx, tenant, id, generation); err == nil {
		t.Fatal("capture accepted mismatched R2 digest")
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range chain {
		if rec.Kind == authority.KindRecoveryFence {
			t.Fatalf("R2 mismatch appended fence at slot %d", rec.Slot)
		}
	}
}
