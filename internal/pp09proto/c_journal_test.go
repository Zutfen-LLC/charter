//go:build pp09proto

// Group C — independently durable effect continuity. Maps to ADR
// "Recovery, restore and protection" (independent evidence before effect,
// between periodic anchors, restore/readiness) and the authorities table.

package pp09proto

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPP09C1JournalBindingCompleteness(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.admitOK(t, req("t1", "turn-001", "a2", "req-a2", 2))
	commits, err := l.journal.Commits()
	if err != nil {
		t.Fatalf("journal: %v", err)
	}
	if len(commits) != 2 {
		t.Fatalf("commits %d, want 2", len(commits))
	}
	// Round-2 §3: every admission first writes an independently durable
	// write-ahead INTENT record binding the operation, request identity,
	// both reserved identity axes, exact intended coordinates, expected
	// head, epoch, payload digest, bytes, references and the bounded
	// possible physical writes — BEFORE the native write (its journal
	// sequence precedes the commit's).
	intents, err := l.journal.Intents()
	if err != nil {
		t.Fatalf("intents: %v", err)
	}
	if len(intents) != 2 {
		t.Fatalf("intents %d, want 2", len(intents))
	}
	gov, err := l.ledger.GoverningDigest(mustCtx(t))
	if err != nil {
		t.Fatalf("governing digest: %v", err)
	}
	for i, rec := range commits {
		// Round-3: each admission contributes an intent record, an
		// independently durable physical-attempt record and its commit
		// record after the round-3 genesis record (seq 1): intent seq
		// 3i+2, attempt seq 3i+3, commit seq 3i+4.
		if rec.Seq != int64(3*i+4) || rec.PriorFrontier != int64(3*i+3) {
			t.Fatalf("frontier chain broken: %+v", rec)
		}
		if rec.Epoch != 1 || rec.OpID == "" || rec.LogicalDigest == "" || rec.HeadAfter == 0 {
			t.Fatalf("binding incomplete: %+v", rec)
		}
		if rec.Deployment != l.deployment {
			t.Fatalf("commit record not bound to the deployment identity: %+v", rec)
		}
		if rec.GoverningDigest != gov {
			t.Fatalf("governing-state continuity not bound: %+v", rec)
		}
		if rec.Transition == nil || rec.Transition.Key == "" || rec.Transition.VersionID == "" || rec.Transition.RequestID == "" || rec.Transition.PayloadDigest == "" {
			t.Fatalf("recoverable transition data missing: %+v", rec)
		}
		// The logical digest actually covers the transition data.
		td := rec.Transition
		logical := digestOfTransition(td)
		if logical != rec.LogicalDigest {
			t.Fatalf("logical digest mismatch: %s vs %s", logical, rec.LogicalDigest)
		}
		// The intent record binds the same operation identity, exactly.
		in := intents[i]
		if in.Seq != int64(3*i+2) || in.OpID != rec.OpID || in.Intent == nil {
			t.Fatalf("intent record not bound to the commit's operation: %+v vs %+v", in, rec)
		}
		if in.Intent.Key != td.Key || in.Intent.RequestID != td.RequestID || in.Intent.PayloadDigest != td.PayloadDigest || in.Intent.Bytes != td.Bytes {
			t.Fatalf("intent binding incomplete: %+v vs %+v", in.Intent, td)
		}
		if in.Intent.MaxPhysicalWrites != 2 || in.Intent.ExpectedHead != td.Sequence-1 || in.Intent.Epoch != rec.Epoch {
			t.Fatalf("intent bounds incomplete: %+v", in.Intent)
		}
		// Round-3 §4: the physical-attempt record precedes the commit (the
		// durable attempt accounting for the bounded envelope).
		attempts, err := l.journal.Attempts(rec.OpID)
		if err != nil {
			t.Fatalf("attempts: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("physical write attempts for op %s: %d, want 1 (one conditional create)", rec.OpID, attempts)
		}
	}
	// Verified readback: the whole chain (with authority signatures)
	// verifies and reports the frontier.
	frontier, err := l.journal.Verify()
	if err != nil || frontier.Seq != 7 {
		t.Fatalf("verify: %v %+v", err, frontier)
	}
	// Round-3 §3: the genesis initialization record binds the authority
	// identity to the deployment, and the deployment's ledger binding
	// acknowledges the frontier.
	records, err := l.journal.Records()
	if err != nil || len(records) == 0 || records[0].Kind != "init" || records[0].Init == nil || records[0].Init.Deployment != l.deployment {
		t.Fatalf("genesis record missing or misbound: %v %+v", err, records[0])
	}
	binding, err := l.ledger.ContinuityBinding(mustCtx(t))
	if err != nil || !binding.Bound || binding.Frontier != 7 || binding.Pub != l.journal.AuthorityPubHex() {
		t.Fatalf("deployment continuity binding: %+v %v", binding, err)
	}
}

func TestPP09C2VerifiedACKBeforeEffect(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Interrupted journal write: the record is appended durably but the
	// protocol "crashes" before the grant — recovery reconciles from the
	// journal and dispatches exactly once.
	l.service.ArmCrash("after_journal")
	ctx2, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	if _, err := l.service.Admit(ctx2, req("t1", "turn-001", "a2", "req-a2", 2)); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	// No effect was authorized yet for a2.
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1 before recovery", n)
	}
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.JournalStatus != "verified" {
		t.Fatalf("journal status: %s", report.JournalStatus)
	}
	// Exactly one effect for a2 after recovery: no duplicate.
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effect count %d, want 2 after recovery", n)
	}
	// Journal write failure: no effect is authorized.
	// A committed-but-unjournaled reservation cannot authorize effects
	// while the journal record is absent: recovery journals it first,
	// then dispatches.
	l.service.ArmCrash("after_commit")
	ctx3, cancel3 := context.WithTimeout(context.Background(), 60*time.Second)
	if _, err := l.service.Admit(ctx3, req("t1", "turn-001", "a3", "req-a3", 3)); !IsCrash(err) {
		t.Fatalf("interrupt at commit: %v", err)
	}
	cancel3()
	// A committed-but-unjournaled reservation cannot authorize effects
	// while the journal is intact but the record is absent: recovery
	// journals it first, then dispatches.
	svc2 := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	if _, err := svc2.Recover(ctx); err != nil {
		t.Fatalf("recover 2: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 3 {
		t.Fatalf("effect count %d, want 3", n)
	}
}

func TestPP09C4LossOfIndependentAuthority(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Lose the journal: dependent operations refuse.
	if err := l.journal.Unavailable(); err != nil {
		t.Fatalf("unavailable: %v", err)
	}
	t.Cleanup(func() { _ = l.journal.Restore() })
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-a2", 2)); err == nil {
		t.Fatal("admission must refuse without the independent authority")
	} else if !strings.Contains(err.Error(), "independent durability unavailable") && !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("unexpected refusal shape: %v", err)
	}
	if adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", "a2"); adm != nil {
		t.Fatal("membership created without independent durability")
	}
	// An empty journal is NOT a valid substitute for a lost one: the
	// unavailability state is explicit, never "zero frontier".
	if _, err := l.journal.Records(); !IsUnavailable(err) {
		t.Fatalf("journal reads must refuse: %v", err)
	}
	// Round-2 §4: conservative REOPEN/RESTART behavior. A receiver
	// reopened over the same durable effect log while the independent
	// authority is unavailable refuses dispatch at the protected boundary:
	// the exact authorized commitment cannot be verified.
	reopened, err := NewReceiver(l.dir+"/receiver", 1, l.metrics)
	if err != nil {
		t.Fatalf("reopen receiver: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	reopened.SetAuthority(l.journal)
	probe := Grant{OpID: "op-c4-reopen-probe", Epoch: 1, JournalSeq: 2, CommitDigest: "probe"}
	if err := reopened.Dispatch(probe); !IsUnverifiedCommitment(err) {
		t.Fatalf("reopened receiver must refuse without a verifiable authority: %v", err)
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (no effect from unverified grants)", n)
	}
}

func TestPP09C5SeparationOfRestorationDomains(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Snapshot the EMPTY logical state, then commit members: the restore
	// below rolls the ledger back to the pre-commit state while the
	// journal (independent domain) stays current and ahead.
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.admitOK(t, req("t1", "turn-001", "a2", "req-a2", 2))
	journalBefore, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatalf("journal read: %v", err)
	}
	// Roll the ledger back; the journal is byte-identical.
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	journalAfter, err := os.ReadFile(l.journal.Path())
	if err != nil {
		t.Fatalf("journal read 2: %v", err)
	}
	if string(journalBefore) != string(journalAfter) {
		t.Fatal("ledger rollback modified the independent journal")
	}
	// The journal is not reconstructible from the ledger alone: after the
	// rollback the ledger lacks the journaled commits, and the journal's
	// expected membership detects them (see H1).
	commits, _ := l.journal.Commits()
	if len(commits) != 2 {
		t.Fatalf("journal commits %d, want 2", len(commits))
	}
	report, err := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics).Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.MissingMembership) != 2 {
		t.Fatalf("missing expected membership not detected: %+v", report)
	}
	// Operator notification path exists and is independently durable.
	if _, err := os.Stat(filepath.Join(l.dir, "journal")); err != nil {
		t.Fatalf("journal domain: %v", err)
	}
}

func digestOfTransition(td *TransitionData) string {
	b, _ := json.Marshal(td)
	return digestHex(b)
}
