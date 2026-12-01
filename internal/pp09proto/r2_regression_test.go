//go:build pp09proto

// Round-2 correction regressions (maintainer NO-GO on PR #50). Each test
// below was first executed RED at the unchanged reviewed head
// 61292ce (see the round-2 evidence root, red/); the corrected head must be
// GREEN. They are written against the seams that exist at the reviewed head
// so the RED proof is genuine (no post-fix API in the RED driver).

package pp09proto

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// R2-1 (charter §2, CRITICAL): logical reconstruction is not recovery
// readiness. After a coordinated rollback whose native restore point
// predates an independently committed member, repair may reconstruct the
// logical row, but the exact native identity does not survive: new
// same-turn work must refuse at the effect boundary, the delivered effect
// must not be re-dispatched, and the member's evidence loss must be
// observable (not silently claimed as restored).
func TestPP09R2RecoveryReadinessAfterUnrestorableRepair(t *testing.T) {
	lb := startRollbackLab(t)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	for i := 1; i <= 2; i++ {
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: fmt.Sprintf("rb-%d", i), Tenant: "t1", Turn: "turn-001", Slot: fmt.Sprintf("m%d", i), Subject: "matter-1", Payload: payload(30 + i)}); err != nil {
			t.Fatalf("rb admit %d: %v", i, err)
		}
	}
	snap, err := lb.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("ledger snapshot: %v", err)
	}
	lb.snapshot(t)
	// m3 committed and delivered AFTER both snapshots.
	if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rb-3", Tenant: "t1", Turn: "turn-001", Slot: "m3", Subject: "matter-1", Payload: payload(33)}); err != nil {
		t.Fatalf("rb admit 3: %v", err)
	}
	adm3, _ := lb.ledger.Admission(ctx, "t1", "turn-001", "m3")
	if adm3 == nil {
		t.Fatal("m3 membership missing before rollback")
	}
	// Coordinated rollback: PG and native both older; journal current.
	if err := lb.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("ledger restore: %v", err)
	}
	lb.restore(t)
	// The exact native identity for m3 did NOT survive the restore.
	if _, rerr := lb.native.rt.Read(ctx, adm3.Key, adm3.VersionID); rerr == nil {
		t.Fatalf("fixture invalid: m3's native version survived the older native restore")
	}
	svc := NewService(lb.ledger, lb.native, lb.journal, lb.receiver, lb.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.MissingMembership) != 1 {
		t.Fatalf("missing membership: %+v", report)
	}
	if _, err := svc.RepairFromJournal(ctx, report.MissingMembership[0]); err != nil {
		t.Fatalf("forward repair: %v", err)
	}
	adm3b, _ := lb.ledger.Admission(ctx, "t1", "turn-001", "m3")
	if adm3b == nil {
		t.Fatal("forward repair did not reconstruct membership")
	}
	// RED core: dependent new work on the damaged turn must REFUSE.
	if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rb-5", Tenant: "t1", Turn: "turn-001", Slot: "m5", Subject: "matter-1", Payload: payload(35)}); err == nil {
		t.Fatal("new same-turn work succeeded after an unrestorable repair: logical reconstruction was treated as recovery readiness")
	}
	// The delivered effect for m3 is preserved without redispatch, and no
	// new effect was authorized for the refused operation.
	if n, _ := lb.receiver.EffectCount(); n != 3 {
		t.Fatalf("effects after unrestorable repair: %d, want 3", n)
	}
}

// R2-2 (charter §3, CRITICAL): zero native staging when the independent
// intent barrier is unavailable. The reviewed head stages natively before
// any independent durability exists for the intent.
func TestPP09R2ZeroNativeStagingWithoutIntentBarrier(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	r := req("t1", "turn-001", "a1", "req-r2-2", 1)
	res, err := l.service.reserve(ctx, r)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	key := Key(l.deployment, "t1", "turn-001", "a1")
	if err := l.journal.Unavailable(); err != nil {
		t.Fatalf("journal unavailable: %v", err)
	}
	t.Cleanup(func() { _ = l.journal.Restore() })
	_, err = l.service.stage(ctx, res, r)
	if err == nil {
		t.Fatal("staging succeeded while the independent intent barrier was unavailable")
	}
	if refs, verr := l.native.rt.Versions(ctx, key); verr != nil || len(refs) != 0 {
		t.Fatalf("native staging occurred without a verified intent barrier: %v %+v", verr, refs)
	}
}

// R2-3 (charter §4, CRITICAL): the receiver must verify the exact
// operation-bound authorized commitment. A fabricated grant under the
// CURRENT epoch with no journal backing must be refused at the protected
// boundary; the reviewed head accepts it and records an effect.
func TestPP09R2ReceiverVerifiesAuthorizedCommitment(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-r2-3", 1))
	fabricated := Grant{OpID: newUUID(), Epoch: 1, JournalSeq: 99, CommitDigest: "fabricated-commit-digest"}
	if err := l.receiver.Dispatch(fabricated); err == nil {
		t.Fatal("receiver accepted a grant with no verified authorized commitment")
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (no effect from an unverified grant)", n)
	}
}

// R2-4 (charter §5, CRITICAL): decision-scoped integrity must consult the
// independent continuity authority. A journal-proven committed member whose
// ledger row was lost (ledger restored older) must prevent dependent
// successful outcomes — even for a scope whose own ledger rows look
// healthy. The reviewed head derives completeness from current ledger rows
// alone and allows the operation.
func TestPP09R2IntegrityConsultsIndependentExpectedMembership(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	l.admitOK(t, req("t1", "turn-010", "n1", "req-r2-4", 40))
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// The journal still proves the commit; the ledger lost it.
	commits, _ := l.journal.Commits()
	proven := false
	for _, rec := range commits {
		if rec.Transition != nil && rec.Transition.Turn == "turn-010" {
			proven = true
		}
	}
	if !proven {
		t.Fatal("fixture invalid: no journal proof for the lost member")
	}
	// The operated scope's own rows are healthy; the loss is elsewhere.
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("dependent operation allowed while journal-proven expected membership is missing from the ledger")
	}
}

// R2-5 (charter §6, HIGH): a scrub generation that observed incomplete
// expected-set coverage must not be marked complete and must not advance
// the complete-coverage watermark. The reviewed head does both.
func TestPP09R2ScrubWatermarkRequiresCompleteCoverage(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	baseline := l.monitor.lastCompleteValue()
	if baseline.IsZero() {
		t.Fatal("fixture invalid: no baseline complete coverage")
	}
	members := map[string]AdmissionRow{}
	for _, a := range mustAdmissions(t, l, "t2") {
		members[a.Slot] = a
	}
	l.native.relay.FailRead(members["c1"].Key, members["c1"].VersionID, -1)
	result, err := l.monitor.ScrubOnce(ctx)
	if err != nil {
		t.Fatalf("scrub with damage: %v", err)
	}
	if result.Complete {
		t.Fatal("scrub generation with incomplete expected-set coverage was marked complete")
	}
	if after := l.monitor.lastCompleteValue(); !after.Equal(baseline) {
		t.Fatalf("complete-coverage watermark advanced under partial coverage: %v -> %v", baseline, after)
	}
}

// R2-6 (charter §6, HIGH): quarantine state is independently durable. A
// monitor RESTART (a fresh monitor over the same journal and authorities)
// must reconstruct the open quarantine; the reviewed head loses it.
func TestPP09R2MonitorRestartPreservesQuarantine(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	members := map[string]AdmissionRow{}
	for _, a := range mustAdmissions(t, l, "t2") {
		members[a.Slot] = a
	}
	l.native.relay.FailRead(members["c1"].Key, members["c1"].VersionID, -1)
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("scrub: %v", err)
	}
	if !l.monitor.Quarantined("t2/turn-001") {
		t.Fatal("fixture invalid: damage did not quarantine")
	}
	restarted := NewMonitor(l.reconciler, l.journal, l.dir+"/operator2/notifications.jsonl", l.metrics)
	if !restarted.Quarantined("t2/turn-001") {
		t.Fatal("monitor restart lost the durable quarantine state")
	}
	saved := l.reconciler.QuarantineCheck
	l.reconciler.QuarantineCheck = restarted.Quarantined
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-001")
	l.reconciler.QuarantineCheck = saved
	if err != nil || integrity.Allowed {
		t.Fatalf("quarantined scope allowed effects after monitor restart: %v %+v", err, integrity)
	}
}
