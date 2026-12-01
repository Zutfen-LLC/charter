//go:build pp09proto

// Round-3 correction regressions (maintainer NO-GO on PR #50, reviewed head
// 9b5299e). Each test below was first executed RED at the unchanged reviewed
// head (see the round-3 evidence root, red/) and must be GREEN at the
// corrected head. They are written against the seams that exist at the
// reviewed head so the RED proof is genuine (no post-fix API in the RED
// driver). Frozen criteria: round-3 evidence root, REGRESSION-CRITERIA.md.

package pp09proto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// R3-A (charter §2 / criteria C1.1, C1.4 — CRITICAL): continuity checks must
// verify EQUIVALENCE to the independently committed state, not
// membership-coordinate presence. The reviewed head accepts a ledger whose
// committed rows disagree with the journal-proven committed state on the
// subject identity axis, the request identity axis, the reference index, and
// the dispatch-obligation binding.
func TestPP09R3CommittedStateEquivalence(t *testing.T) {
	t.Run("subject-identity-axis", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-1a", 1))
		if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.admissions SET subject_digest='tampered-subject' WHERE tenant=$1 AND turn=$2 AND slot=$3`, "t1", "turn-001", "a1"); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-1b", 2)); err == nil {
			t.Fatal("new admission succeeded while the ledger's committed state disagrees with the independently committed state (subject identity axis)")
		}
	})
	t.Run("request-identity-axis", func(t *testing.T) {
		l := newLab(t)
		ctx := mustCtx(t)
		l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-1c", 1))
		if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.admissions SET request_digest='tampered-request-digest' WHERE tenant=$1 AND turn=$2 AND slot=$3`, "t1", "turn-001", "a1"); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-1d", 2)); err == nil {
			t.Fatal("new admission succeeded while the ledger's committed state disagrees with the independently committed state (request identity axis)")
		}
	})
	t.Run("missing-proven-reference", func(t *testing.T) {
		l := newLab(t)
		members := l.seedCorpus(t)
		ctx := mustCtx(t)
		a2 := members["a2"]
		if _, err := l.ledger.pool.Exec(ctx, `DELETE FROM v2.turn_refs WHERE tenant=$1 AND turn=$2 AND slot=$3 AND ref_key=$4 AND ref_version=$5`, a2.Tenant, a2.Turn, a2.Slot, members["a1"].Key, members["a1"].VersionID); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a3", "req-r3-1e", 9)); err == nil {
			t.Fatal("new admission succeeded while a journal-proven committed reference is missing from the ledger's committed state")
		}
	})
	t.Run("obligation-binding", func(t *testing.T) {
		l := newLab(t)
		members := l.seedCorpus(t)
		ctx := mustCtx(t)
		a1 := members["a1"]
		if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.dispatch_obligations SET grant_digest='tampered-grant-digest' WHERE op_id=$1`, a1.OpID); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a3", "req-r3-1f", 9)); err == nil {
			t.Fatal("new admission succeeded while a dispatch obligation disagrees with the journal-proven commit binding")
		}
	})
}

// R3-B (charter §2 / criteria C1.5 — CRITICAL): native evidence verification
// for a present expected member must establish the expected signed content
// and bindings. The reviewed head classifies a member as verified-present
// from exact-version access and retention mode alone: a version whose signed
// marker binds DIFFERENT coordinates is accepted as evidence.
func TestPP09R3NativeEvidenceBindingNotVerified(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Fixture: a member at t2/turn-050/f1 whose native version carries a
	// correctly-signed marker binding t2/turn-050/f2 (foreign coordinate).
	key := Key(l.deployment, "t2", "turn-050", "f1")
	m := marker{
		Deployment:  l.deployment,
		Tenant:      "t2",
		Turn:        "turn-050",
		Slot:        "f2", // foreign: the admission is at f1
		OpID:        newUUID(),
		RequestID:   "req-r3-2",
		Predecessor: digestHex([]byte(fmt.Sprintf("t2:turn-050:head:%d", 0))),
		Sequence:    1,
	}
	body := l.native.signer.signMarker(m, payload(7))
	versionID, err := l.native.rc.Create(ctx, key, body, time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("fixture write: %v", err)
	}
	row := AdmissionRow{
		Tenant: "t2", Turn: "turn-050", Slot: "f1", OpID: m.OpID,
		RequestID: "req-r3-2", RequestDigest: digestHex(body), SubjectDigest: digestHex([]byte("matter-1")),
		Key: key, VersionID: versionID, PayloadDigest: hexOf(payload(7)),
		Sequence: 1, Epoch: 1, Bytes: int64(len(body)), Fixture: true,
	}
	row.ExpectedHead = 0
	if err := l.ledger.CommitAdmission(ctx, row, nil); err != nil {
		t.Fatalf("fixture admission: %v", err)
	}
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-050")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("dependent operation allowed while an expected member's native evidence does not carry the expected signed coordinates and binding")
	}
}

// R3-C (charter §3 / criteria C2.5 — CRITICAL): a valid signed prefix does
// not establish that the available journal is current and complete. The
// reviewed head accepts a journal rolled back to an authenticated prefix and
// continues admissions from the stale authority.
func TestPP09R3StaleJournalPrefixAccepted(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-3a", 1))
	prefix, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	l.admitOK(t, req("t1", "turn-001", "a2", "req-r3-3b", 2))
	// Roll the authority back to the signed prefix ending after a1's commit.
	if err := os.WriteFile(l.journal.Path(), prefix, 0o600); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if _, err := l.journal.Verify(); err != nil {
		t.Fatalf("fixture: the restored prefix must still verify: %v", err)
	}
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a3", "req-r3-3c", 3)); err == nil {
		t.Fatal("new admission succeeded against an authenticated but stale journal prefix (frontier below the deployment's acknowledged frontier)")
	}
}

// R3-D (charter §3 / criteria C2.6 — CRITICAL): do not automatically
// bootstrap an existing deployment when required authority state is missing.
// The reviewed head recreates empty authority state (fresh chain under the
// same key) and continues admissions as if continuity were established.
func TestPP09R3MissingAuthorityStateBootstraps(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-4a", 1))
	if err := l.journal.Close(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if err := os.Remove(l.journal.Path()); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	// Reopen: the journal auto-recreates empty state under the surviving key.
	// (At the reviewed head this was the 2-arg NewJournal; the signature
	// gained the deployment identity in round 3 — the reopen-after-loss
	// seam and the assertion are unchanged; the RED run at the reviewed
	// head used the 2-arg call, preserved in the round-3 evidence root.)
	j2, err := NewJournal(filepath.Dir(l.journal.Path()), l.deployment, l.metrics)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = j2.Close() })
	svc := NewService(l.ledger, l.native, j2, l.receiver, l.metrics)
	rec := NewReconciler(l.ledger, l.native, l.metrics)
	rec.SetContinuity(j2)
	rec.QuarantineCheck = l.reconciler.QuarantineCheck
	svc.Integrity = rec
	l.receiver.SetAuthority(j2)
	if _, err := svc.Admit(ctx, req("t1", "turn-001", "a2", "req-r3-4b", 2)); err == nil {
		t.Fatal("existing deployment auto-bootstrapped from recreated (empty) authority state")
	}
}

// R3-E (charter §4 / criteria C3.1 — CRITICAL): independently recorded
// pending obligations must remain authoritative before ordinary-domain
// reconciliation. After an interruption between the intent and the native
// write and an ordinary-domain rollback that loses the reservation, the
// reviewed head admits new work while the pending obligation is unaccounted.
func TestPP09R3PendingIntentNotAuthoritativePreRecovery(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	l.service.ArmCrash("after_intent")
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-5a", 1)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption after the intent, got %v", err)
	}
	// Ordinary-domain rollback loses the pending reservation; the journal
	// still records the intent (no commit exists for it).
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if _, err := l.service.Admit(ctx, req("t1", "turn-002", "b1", "req-r3-5b", 2)); err == nil {
		t.Fatal("new admission succeeded while an independently recorded pending intent has no reconciled ledger obligation (pre-reconciliation)")
	}
}

// R3-F (charter §4 / criteria C3.3 — CRITICAL): exact agreement with
// independently recorded intent bindings. The reviewed head's intent barrier
// does not compare the subject identity axis, so a ledger reservation that
// disagrees with the durable intent binding is accepted and staging proceeds.
func TestPP09R3IntentBindingDisagreementAccepted(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	l.service.ArmCrash("after_intent")
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-6a", 1)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption after the intent, got %v", err)
	}
	if _, err := l.ledger.pool.Exec(ctx, `UPDATE v2.reservations SET subject_digest='tampered-subject' WHERE request_id=$1`, "req-r3-6a"); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-6a", 1)); err == nil {
		t.Fatal("staging proceeded although the ledger reservation disagrees with the independently recorded intent binding")
	}
}

// R3-G (charter §5 / criteria C4.2 — CRITICAL): proof-evaluation errors never
// permit a complete export. The reviewed head ignores an integrity-evaluation
// error during export capture and certifies the manifest complete.
func TestPP09R3ExportCompleteOnProofEvaluationError(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// Ordinary-domain compromise after a healthy reconciliation: the
	// governing metadata the proof evaluation requires is removed, so the
	// evaluation errors (it does not merely refuse).
	if _, err := l.ledger.pool.Exec(ctx, `DELETE FROM v2.ledger_meta WHERE deployment=$1`, l.deployment); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	state, _, err := l.reconciler.CaptureExport(ctx, "t1", "turn-001", "snap-r3-7")
	if err != nil {
		t.Fatalf("export capture errored instead of refusing: %v", err)
	}
	if state == "complete" {
		t.Fatal("export certified complete while the proof evaluation errored")
	}
}

// R3-H (charter §5 / criteria C4.4 — CRITICAL): one coherent proof contract
// for every dependent effect. The reviewed head's irreversible shared
// deletion omits the continuity authority entirely: with the journal
// unavailable it still executes the native deletion.
func TestPP09R3DisposalWithoutContinuityAuthority(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	fixture, _ := l.fixtureAdmit(t, "t2", "turn-001", "f1", "req-r3-8", 8)
	// Genuine short synthetic retention expiry: the version is truly
	// deletable after the fixture retention lapses.
	time.Sleep(6500 * time.Millisecond)
	if err := l.ledger.AddPlan(ctx, "t2", fixture.Key, fixture.VersionID, "operator-1"); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if err := l.journal.Unavailable(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	t.Cleanup(func() { _ = l.journal.Restore() })
	if err := l.reconciler.DisposeShared(ctx, "t2", fixture.Key, fixture.VersionID); err == nil {
		t.Fatal("irreversible shared deletion executed while the independent continuity authority was unavailable")
	}
}

// R3-I (charter §3+§5 / criteria C2.4, C4.7 — CRITICAL): a historical
// verified commitment is not, by itself, current authorization for an effect.
// After the journal is rolled back below a previously authorized effect, the
// reviewed receiver still executes a grant whose commitment sits in the
// stale prefix.
func TestPP09R3ReceiverHistoricalCommitmentAfterRegression(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// op1: committed and journaled, interrupted before dispatch.
	l.service.ArmCrash("after_journal")
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-r3-9a", 1)); !IsCrash(err) {
		t.Fatalf("fixture: expected interruption after the journal append, got %v", err)
	}
	commits, err := l.journal.Commits()
	if err != nil {
		t.Fatalf("commits: %v", err)
	}
	var grant Grant
	for _, rec := range commits {
		if rec.Transition != nil && rec.Transition.RequestID == "req-r3-9a" {
			grant = Grant{OpID: rec.OpID, Epoch: 1, JournalSeq: rec.Seq, CommitDigest: rec.LogicalDigest}
		}
	}
	if grant.OpID == "" {
		t.Fatal("fixture: no journaled commit for the interrupted operation")
	}
	// op2: fully delivered at a higher journal sequence (its effect is
	// durably recorded at that sequence).
	l.admitOK(t, req("t1", "turn-001", "a2", "req-r3-9b", 2))
	// Roll the journal back to the signed prefix ending at op1's commit.
	data, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	prefixEnd := -1
	offset := 0
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) == 0 {
			offset += len(line) + 1
			continue
		}
		var rec JournalRecord
		if err := json.Unmarshal(line, &rec); err == nil && rec.Kind == "commit" && rec.OpID == grant.OpID {
			prefixEnd = offset + len(line) + 1
			break
		}
		offset += len(line) + 1
	}
	if prefixEnd <= 0 {
		t.Fatal("fixture: commit record not found in the journal")
	}
	if err := os.WriteFile(l.journal.Path(), data[:prefixEnd], 0o600); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	if _, err := l.journal.Verify(); err != nil {
		t.Fatalf("fixture: the stale prefix must still verify: %v", err)
	}
	if err := l.receiver.Dispatch(grant); err == nil {
		t.Fatal("receiver executed a grant from a regressed authority frontier (below a previously authorized effect)")
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count after regressed-frontier dispatch attempt: %d, want 1", n)
	}
}

// R3-J (charter §2 / criteria C1.3): the terminal/head agreement must hold in
// both directions. The reviewed head's MarkTerminal is a no-op when the
// ledger is already terminal, so an interrupted terminal journal append is
// never completed and the ledger's terminal state stays independently
// unproved.
func TestPP09R3TerminalRecordRepair(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r3-10a", 1))
	ctx := mustCtx(t)
	if err := l.service.MarkTerminal(ctx, "t1", "turn-001"); err != nil {
		t.Fatalf("terminal: %v", err)
	}
	// Simulate an interrupted terminal append: the ledger is terminal, the
	// journal record is lost.
	records, err := l.journal.Records()
	if err != nil {
		t.Fatalf("records: %v", err)
	}
	terminalRecorded := false
	for _, rec := range records {
		if rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Tenant == "t1" && rec.Terminal.Turn == "turn-001" {
			terminalRecorded = true
		}
	}
	if !terminalRecorded {
		t.Fatal("fixture: terminal record not journaled")
	}
	var kept [][]byte
	data, _ := os.ReadFile(l.journal.Path())
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var rec JournalRecord
		if json.Unmarshal(line, &rec) == nil && rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Turn == "turn-001" {
			continue // drop the terminal record
		}
		kept = append(kept, line)
	}
	truncated := []byte{}
	for _, line := range kept {
		truncated = append(truncated, line...)
		truncated = append(truncated, '\n')
	}
	if err := os.WriteFile(l.journal.Path(), truncated, 0o600); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	// Repair-forward: re-marking the terminal turn must re-record the
	// independent proof; refusing to do so leaves the ledger's terminal
	// state independently unproved.
	if err := l.service.MarkTerminal(ctx, "t1", "turn-001"); err != nil {
		t.Fatalf("terminal remark: %v", err)
	}
	records, err = l.journal.Records()
	if err != nil {
		t.Fatalf("records after remark: %v", err)
	}
	for _, rec := range records {
		if rec.Kind == "terminal" && rec.Terminal != nil && rec.Terminal.Turn == "turn-001" {
			return // repaired
		}
	}
	t.Fatal("ledger terminal state remains independently unproved after re-marking (interrupted terminal append never repaired)")
}
