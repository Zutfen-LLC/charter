//go:build pp09proto

// Round-2 correction coverage beyond the RED regressions: the independent
// pre-staging intent mechanism (charter §3), receiver authorization and
// durable effect recording (§4), trust-domain administrative separation
// (§7), and monitoring containment through the real service (§6). These
// are new mechanisms (missing proof at the reviewed head), so they are
// GREEN-only regressions — the RED drivers for the behavioral defects are
// in r2_regression_test.go.

package pp09proto

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestPP09R2IntentBarrierUnverifiedRefusesStaging: an interrupted intent
// append (truncated chain) leaves the barrier unverified — staging refuses
// with zero native writes.
func TestPP09R2IntentBarrierUnverifiedRefusesStaging(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	r := req("t1", "turn-001", "a1", "req-r2-intent-unverified", 1)
	res, err := l.service.reserve(ctx, r)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	key := Key(l.deployment, "t1", "turn-001", "a1")
	// Arm a partial intent append: the record is truncated mid-write, so
	// the chain no longer verifies and the barrier is unverified.
	InjectPartialAppend(res.OpID, 40)
	if _, err := l.service.stage(ctx, res, r); err == nil {
		t.Fatal("staging succeeded with an unverified intent barrier")
	} else if !IsInterrupted(err) && !strings.Contains(err.Error(), "intent barrier") {
		t.Fatalf("unexpected refusal shape: %v", err)
	}
	if refs, verr := l.native.rt.Versions(ctx, key); verr != nil || len(refs) != 0 {
		t.Fatalf("native staging occurred with an unverified intent barrier: %v %+v", verr, refs)
	}
	// The chain is broken: dependent operations refuse until repaired.
	if _, err := l.service.Admit(ctx, req("t1", "turn-002", "b1", "req-r2-b1", 2)); err == nil {
		t.Fatal("admission must refuse with a truncated journal chain")
	}
}

// TestPP09R2IntentBarrierIdempotentByStableIdentity: a retry after an
// interruption between the intent and the native write does NOT write a
// second intent record for the same operation identity; the barrier is
// recognized and the native write proceeds exactly once.
func TestPP09R2IntentBarrierIdempotentByStableIdentity(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Crash after the intent append, before the native write.
	l.service.ArmCrash("after_intent")
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	r := req("t1", "turn-001", "a1", "req-r2-idem", 1)
	if _, err := l.service.Admit(cctx, r); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	intents, _ := l.journal.Intents()
	if len(intents) != 1 {
		t.Fatalf("intents %d, want 1", len(intents))
	}
	// The retry resolves by request identity and completes with exactly
	// one intent record and one native version.
	l.admitOK(t, r)
	intents, _ = l.journal.Intents()
	if len(intents) != 1 {
		t.Fatalf("intent records after retry: %d, want 1 (idempotent barrier)", len(intents))
	}
	if refs, err := l.native.rt.Versions(ctx, Key(l.deployment, "t1", "turn-001", "a1")); err != nil || len(refs) != 1 {
		t.Fatalf("native versions after retry: %v %d", err, len(refs))
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1", n)
	}
}

// TestPP09R2PendingObligationsSurviveOrdinaryRollback: a write-ahead intent
// whose ledger reservation is lost to an ordinary-domain (ledger-only)
// rollback re-establishes the pending obligation on recovery — the
// reservation row and pending capacity accounting are restored, and the
// retry completes by stable identity.
func TestPP09R2PendingObligationsSurviveOrdinaryRollback(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r2-seed", 1))
	ctx := mustCtx(t)
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	// Interrupt after the intent, before the native write: the intent is
	// durable, the reservation is pending in the ledger.
	l.service.ArmCrash("after_intent")
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	r := req("t1", "turn-002", "p1", "req-r2-pending", 2)
	if _, err := l.service.Admit(cctx, r); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	ctx = mustCtx(t)
	used, pending, _ := l.ledger.Capacity(ctx, "t1")
	if pending != 1 {
		t.Fatalf("pending capacity before rollback: %d, want 1", pending)
	}
	// Ordinary-domain rollback: the ledger loses the reservation; the
	// journal intent survives.
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	used, pending, _ = l.ledger.Capacity(ctx, "t1")
	if used != 1 || pending != 0 {
		t.Fatalf("post-rollback accounting: used=%d pending=%d", used, pending)
	}
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.ReestablishedFromIntent) != 1 {
		t.Fatalf("pending obligation not re-established from the intent: %+v", report)
	}
	// The re-established pending obligation conserves the accounting.
	used, pending, _ = l.ledger.Capacity(ctx, "t1")
	if used != 1 || pending != 1 {
		t.Fatalf("post-recovery accounting: used=%d pending=%d, want 1/1", used, pending)
	}
	// The retry by request identity completes; a second recovery pass does
	// not double-count the obligation.
	l.admitOK(t, r)
	if _, err := svc.Recover(ctx); err != nil {
		t.Fatalf("second recover: %v", err)
	}
	used, pending, _ = l.ledger.Capacity(ctx, "t1")
	if used != 2 || pending != 0 {
		t.Fatalf("final accounting: used=%d pending=%d, want 2/0", used, pending)
	}
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects %d, want 2", n)
	}
}

// TestPP09R2ReceiverRestartAndCommitmentVerification exercises the §4
// receiver boundary set: epoch-fence reconstruction from the authority
// across restart, commitment-binding mismatch refusal, effect-log append
// failure (no acknowledgment without durable recording), and refusal from
// unverified journal state (a tampered record).
func TestPP09R2ReceiverRestartAndCommitmentVerification(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// One committed member with a delivered effect.
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r2-d7", 1))
	// A second member committed and journaled but NOT dispatched (crash
	// after the journal append): its grant is unconsumed, so the
	// commitment-binding checks below are distinct from deduplication.
	l.service.ArmCrash("after_journal")
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	b1 := req("t1", "turn-002", "b1", "req-r2-d7-b1", 2)
	if _, err := l.service.Admit(cctx, b1); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	commits, _ := l.journal.Commits()
	if len(commits) != 2 {
		t.Fatalf("commits: %d", len(commits))
	}
	b1Commit := commits[len(commits)-1]
	if b1Commit.OpID == "" || b1Commit.Transition == nil {
		t.Fatalf("b1 commit incomplete: %+v", b1Commit)
	}
	// Ownership transfers to epoch 2 through the journal's governing
	// record; a REOPENED receiver reconstructs the fence from the
	// authority without being told.
	if err := l.service.TransferOwnership(ctx, "owner-b", 2); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	reopened, err := NewReceiver(l.dir+"/receiver", 1, l.metrics)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	reopened.SetAuthority(l.journal)
	if epoch := reopened.Epoch(); epoch != 2 {
		t.Fatalf("restarted receiver fence %d, want 2 (reconstructed from the authority)", epoch)
	}
	// A valid committed grant under the current epoch would be refused as
	// a duplicate (already consumed); a mismatched-binding grant refuses
	// as unverified even with a real, unconsumed operation identity.
	tampered := Grant{OpID: b1Commit.OpID, Epoch: 2, JournalSeq: b1Commit.Seq, CommitDigest: "mismatched-digest"}
	if err := reopened.Dispatch(tampered); !IsUnverifiedCommitment(err) {
		t.Fatalf("mismatched commitment binding: %v", err)
	}
	// Effect-log append failure: no effect acknowledgment without durable
	// recording. The obligation stays pending and recovery retries.
	l.receiver.FailAppends(1)
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (the unrecorded effect is not acknowledged; report %+v)", n, report)
	}
	// The dispatch retry succeeds once recording works again: exactly one
	// effect for b1.
	if _, err := svc.Recover(ctx); err != nil {
		t.Fatalf("recover 2: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects after recovery retry: %d, want 2", n)
	}
	// Unverified journal state never authorizes an effect: tamper with a
	// journal record (a modification by a non-authority writer) and the
	// receiver refuses dispatch of even a correctly-shaped grant.
	journalPath := l.journal.Path()
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedRaw := strings.Replace(string(raw), `"op_id":"`+b1Commit.OpID+`"`, `"op_id":"`+b1Commit.OpID+`x"`, 1)
	if tamperedRaw == string(raw) {
		t.Fatal("fixture invalid: journal tamper target not found")
	}
	if err := os.WriteFile(journalPath, []byte(tamperedRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.journal.Verify(); !IsChainFailure(err) && !IsAuthorityFailure(err) {
		t.Fatalf("tampered journal must fail verification: %v", err)
	}
	third := Grant{OpID: "op-r2-tampered", Epoch: 2, JournalSeq: 1, CommitDigest: "d"}
	if err := l.receiver.Dispatch(third); !IsUnverifiedCommitment(err) {
		t.Fatalf("dispatch from unverified journal state: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects after tamper: %d, want 2 (no effect from unverified state)", n)
	}
}

// TestPP09R2TrustDomainAdministrativeSeparation demonstrates the §7
// bounded administrative and restoration separation: an isolated synthetic
// authority credential in separately controlled storage, detection of
// writes by holders of the OTHER domains' credentials, and restoration-
// domain separation — with the same-host/same-account limitation stated,
// not silently redefined.
func TestPP09R2TrustDomainAdministrativeSeparation(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// (1) Isolated synthetic credential: the authority key exists ONLY in
	// the authority's own storage; it is distinct from the evidence
	// signer's key and from every native credential.
	keyBytes, err := os.ReadFile(filepath.Join(l.dir, "journal", "authority.key"))
	if err != nil {
		t.Fatalf("authority credential: %v", err)
	}
	if len(keyBytes) < 64 {
		t.Fatalf("authority credential malformed: %d bytes", len(keyBytes))
	}
	signerBytes, err := os.ReadFile(filepath.Join(l.dir, "signer", "signing-public.key"))
	if err != nil {
		t.Fatalf("signer key: %v", err)
	}
	if string(keyBytes) == string(signerBytes) {
		t.Fatal("authority credential not distinct from the evidence signer")
	}
	pubHex := l.journal.AuthorityPubHex()
	if len(pubHex) != 64 || strings.EqualFold(pubHex, string(signerBytes)) {
		t.Fatalf("authority public key not isolated: %s vs %s", pubHex, signerBytes)
	}
	// The authority storage is outside the ledger restore domain and the
	// native namespace: journal, ledger and native state are disjoint
	// (the ledger restore and native restore leave the journal
	// byte-identical — C5/F8 prove it; here the storage containment
	// itself is asserted).
	journalBefore, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatal(err)
	}
	journalAfter, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	if string(journalBefore) != string(journalAfter) {
		t.Fatal("ledger rollback modified the authority's separately controlled storage")
	}
	// (2) Administrative-control detection: a record APPENDED by a
	// non-authority writer (no valid authority signature) fails
	// verification, and dependent operations refuse.
	forged := map[string]any{
		"seq": 999, "kind": "commit", "op_id": "op-forged", "epoch": 1,
		"prior_frontier": 0, "chain": fmt.Sprintf("%064d", 0), "time": time.Now().UTC(),
	}
	body, _ := json.Marshal(forged)
	f, err := os.OpenFile(l.journal.Path(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(body, '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, verr := l.journal.Verify(); !IsChainFailure(verr) && !IsAuthorityFailure(verr) {
		t.Fatalf("forged record accepted: %v", verr)
	}
	// Dependent operations refuse (a fail-closed error from the integrity
	// boundary is also a refusal).
	integrity, ierr := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if ierr == nil && integrity.Allowed {
		t.Fatalf("dependent operation allowed over a forged continuity record: %+v", integrity)
	}
	if _, aerr := l.service.Admit(ctx, req("t1", "turn-050", "z1", "req-r2-forged", 50)); aerr == nil {
		t.Fatal("admission allowed over a forged continuity record")
	}
}

// TestPP09R2ContainmentObservedByServiceEffects: dependent synthetic
// effects observe applicable containment through the real service and
// recording receiver (§6): a quarantined scope refuses dispatch, unrelated
// scopes are unaffected, and the refusal persists across a monitor restart.
func TestPP09R2ContainmentObservedByServiceEffects(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// Baseline coverage, then damage a member of t2/turn-001 and classify
	// through one scrub (quarantine).
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	members := map[string]AdmissionRow{}
	for _, a := range mustAdmissions(t, l, "t2") {
		members[a.Slot] = a
	}
	l.native.relay.FailRead(members["c1"].Key, members["c1"].VersionID, -1)
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("scrub: %v", err)
	}
	if !l.monitor.Quarantined("t2/turn-001") {
		t.Fatal("damage did not quarantine")
	}
	// Effects on the quarantined scope refuse at the service boundary:
	// committed membership is allowed, but the effect is not dispatched.
	r := req("t2", "turn-001", "c3", "req-r2-contain", 6)
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	_, err := l.service.Admit(cctx, r)
	cancel()
	if err == nil {
		t.Fatal("dispatch succeeded for a quarantined scope")
	} else if !strings.Contains(err.Error(), "containment") && !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("unexpected refusal shape: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 6 {
		t.Fatalf("effects %d, want 6 (no effect for the contained scope)", n)
	}
	// Unrelated scopes are unaffected by the turn-level closure.
	l.admitOK(t, req("t1", "turn-001", "a3", "req-r2-contain-ok", 3))
	if n, _ := l.receiver.EffectCount(); n != 7 {
		t.Fatalf("effects %d, want 7 (unrelated scope unaffected)", n)
	}
	// The refusal persists across a monitor restart (durable quarantine):
	// the lab's monitor reference and quarantine boundary are swapped to
	// the restarted instance, whose state comes only from the journal.
	restarted := NewMonitor(l.reconciler, l.journal, l.dir+"/operator3/notifications.jsonl", l.metrics)
	l.monitor = restarted
	l.reconciler.QuarantineCheck = restarted.Quarantined
	r2 := req("t2", "turn-001", "c4", "req-r2-contain2", 7)
	cctx2, cancel2 := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel2()
	if _, err := l.service.Admit(cctx2, r2); err == nil {
		t.Fatal("dispatch succeeded for a quarantined scope after monitor restart")
	}
	if n, _ := l.receiver.EffectCount(); n != 7 {
		t.Fatalf("effects %d, want 7 (containment persisted across restart)", n)
	}
}
