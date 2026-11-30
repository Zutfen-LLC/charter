//go:build pp09proto

// Group A — logical membership and uniqueness. Maps to ADR §3 (state
// transitions), the authorities table and inherited gates EQ-02/CA-01/CA-03/
// CA-04. Every case must reach its intended decision; generic errors or
// requests blocked before the decision are not passing evidence.

package pp09proto

import (
	"errors"
	"sync"
	"testing"
)

func TestPP09A1FullAdmissionProtocol(t *testing.T) {
	l := newLab(t)
	res := l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// PostgreSQL is the authoritative logical admission membership.
	adm, err := l.ledger.Admission(ctx, "t1", "turn-001", "a1")
	if err != nil || adm == nil {
		t.Fatalf("membership missing: %v %v", adm, err)
	}
	// Durable binding of both identity axes.
	if adm.RequestID != "req-a1" || adm.OpID != res.Reservation.OpID {
		t.Fatalf("identity axes not bound: %+v", adm)
	}
	if adm.Key != Key(testDeployment, "t1", "turn-001", "a1") || adm.VersionID != res.VersionID {
		t.Fatalf("coordinate/version binding wrong: %+v", adm)
	}
	// Expected-head CAS publication advanced exactly once.
	head, terminal, err := l.ledger.TurnHead(ctx, "t1", "turn-001")
	if err != nil || head != 1 || terminal {
		t.Fatalf("head: %d terminal=%v err=%v", head, terminal, err)
	}
	// Native evidence bound with exact version.
	v, err := l.native.rt.Read(ctx, adm.Key, adm.VersionID)
	if err != nil || v.Mode != "COMPLIANCE" {
		t.Fatalf("native readback: %v %+v", err, v)
	}
	// Journal carries the effect-enabling commitment with full binding.
	rec, ok, err := l.journal.Lookup(adm.OpID)
	if err != nil || !ok {
		t.Fatalf("journal record: %v %v", ok, err)
	}
	if rec.Transition == nil || rec.Transition.VersionID != adm.VersionID || rec.Transition.RequestID != "req-a1" {
		t.Fatalf("journal transition data incomplete: %+v", rec)
	}
	// Synthetic receiver recorded exactly one effect.
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
}

func TestPP09A2StableRetryIdentity(t *testing.T) {
	l := newLab(t)
	first := l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	// Same request ID, same digest: returns the original identity, no new
	// version, journal record or effect.
	second := l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	if second.Reservation.OpID != first.Reservation.OpID {
		t.Fatalf("retry acquired a new operation identity")
	}
	if second.VersionID != first.VersionID {
		t.Fatalf("retry acquired a new native version")
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
	commits, _ := l.journal.Commits()
	if len(commits) != 1 {
		t.Fatalf("journal commits %d, want 1", len(commits))
	}
}

func TestPP09A3ConflictingAdmissionIdentities(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Same coordinate, different request ID: conflict refused.
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-other", 1)); !errors.Is(err, ErrCoordinateHeld) {
		t.Fatalf("coordinate conflict: got %v, want ErrCoordinateHeld", err)
	}
	// Same request ID, different request digest: refused.
	r := req("t1", "turn-001", "a2", "req-a1", 1)
	r.Subject = "matter-2"
	if _, err := l.service.Admit(ctx, r); !errors.Is(err, ErrRequestIdentityConflict) && !errors.Is(err, ErrRequestCoordinateConflict) {
		t.Fatalf("request identity conflict: got %v", err)
	}
	// Same request ID at a second coordinate: refused (EQ-02).
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-a1", 1)); !errors.Is(err, ErrRequestCoordinateConflict) {
		t.Fatalf("request coordinate conflict: got %v, want ErrRequestCoordinateConflict", err)
	}
	// No new membership, journal records or effects were created.
	if commits, _ := l.journal.Commits(); len(commits) != 1 {
		t.Fatalf("journal commits %d, want 1", len(commits))
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
}

func TestPP09A4TransactionalUniqueness(t *testing.T) {
	l := newLab(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			ctx, cancel := l.ctx()
			defer cancel()
			_, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-concurrent-"+string(rune('a'+i)), 1))
			results <- err
		}(i)
	}
	wg.Wait()
	close(start)
	var wins, conflicts int
	for i := 0; i < 2; i++ {
		if err := <-results; err == nil {
			wins++
		} else if errors.Is(err, ErrCoordinateHeld) {
			conflicts++
		} else {
			t.Fatalf("unexpected concurrent outcome: %v", err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("single winner not established: wins=%d conflicts=%d", wins, conflicts)
	}
	ctx := mustCtx(t)
	head, _, _ := l.ledger.TurnHead(ctx, "t1", "turn-001")
	if head != 1 {
		t.Fatalf("head %d, want exactly one advance", head)
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
}

func TestPP09A5ExpectedHeadCAS(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.admitOK(t, req("t1", "turn-001", "a2", "req-a2", 2))
	ctx := mustCtx(t)
	// Forge a stale expected head by reserving on a turn that has since
	// advanced: the commit's CAS must refuse.
	r := req("t1", "turn-001", "a3", "req-a3", 3)
	res, err := l.service.reserve(ctx, r)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	res.ExpectedHead = 0 // stale
	staged, err := l.service.stage(ctx, res, r)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	staged.admission.ExpectedHead = 0
	if err := l.service.commit(ctx, res, staged); !errors.Is(err, ErrStaleHead) {
		t.Fatalf("stale head: got %v, want ErrStaleHead", err)
	}
	// The retry resolves by the SAME operation identity: the reservation's
	// durable expected head is still correct, so the resumed commit
	// publishes exactly once at the right position.
	l.admitOK(t, r)
	head, _, _ := l.ledger.TurnHead(ctx, "t1", "turn-001")
	if head != 3 {
		t.Fatalf("head %d, want 3", head)
	}
	if commits, _ := l.journal.Commits(); len(commits) != 3 {
		t.Fatalf("journal commits %d, want 3", len(commits))
	}
	if n, _ := l.receiver.EffectCount(); n != 3 {
		t.Fatalf("effect count %d, want 3", n)
	}
}

func TestPP09A6NoAppendBeyondTerminalHead(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	if err := l.ledger.MarkTerminal(ctx, "t1", "turn-001"); err != nil {
		t.Fatalf("terminal: %v", err)
	}
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-a2", 2)); !errors.Is(err, ErrTerminal) {
		t.Fatalf("terminal append: got %v, want ErrTerminal", err)
	}
	// No native write happened for the refused admission.
	if refs, err := l.native.rt.Versions(ctx, TurnPrefix(testDeployment, "t1", "turn-001")); err != nil || len(refs) != 1 {
		t.Fatalf("native versions after terminal refusal: %v %d", err, len(refs))
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
}

func TestPP09A7NativeWriteAloneCreatesNoMembership(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Bypass path: an unconditional records-credential write into the v2
	// namespace with no reservation.
	orphanKey := Key(testDeployment, "t1", "turn-009", "z9")
	orphanVersion, err := l.native.PutUnconditional(ctx, orphanKey, []byte("bypass-orphan"))
	if err != nil {
		t.Fatalf("bypass write: %v", err)
	}
	// No logical membership was created.
	if adm, _ := l.ledger.Admission(ctx, "t1", "turn-009", "z9"); adm != nil {
		t.Fatalf("native write created membership: %+v", adm)
	}
	// Expected-set reconciliation reports the accounted orphan.
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-009")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	found := false
	for _, rep := range reports {
		if rep.Key == orphanKey && rep.VersionID == orphanVersion && rep.State == StateOrphan {
			found = true
		}
	}
	if !found {
		t.Fatalf("orphan not accounted: %+v (complete=%v)", reports, complete)
	}
	if complete {
		t.Fatal("turn with an unaccounted orphan reported complete")
	}
}

func TestPP09A8PendingAmbiguousAreExpectedInventory(t *testing.T) {
	l := newLab(t)
	// Interrupt after reserve: the reservation stays pending.
	l.service.ArmCrash("after_reserve")
	ctx, cancel := l.ctx()
	if _, err := l.service.Admit(ctx, req("t1", "turn-004", "p1", "req-p1", 9)); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	ctx = mustCtx(t)
	pending, err := l.ledger.PendingReservations(ctx, "t1")
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending reservations: %v %d", err, len(pending))
	}
	reports, _, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-004")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	classified := false
	for _, rep := range reports {
		if rep.Slot == "p1" && rep.State == StatePending {
			classified = true
		}
		if rep.State == StateVersionAbsent {
			t.Fatalf("pending intent misclassified as absence: %+v", rep)
		}
	}
	if !classified {
		t.Fatalf("pending intent not in expected inventory: %+v", reports)
	}
}

func TestPP09A9CapacityPauseVsUnknownAuthority(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Fill the tenant's admission capacity (32).
	for i := 0; i < 32; i++ {
		if _, err := l.service.Admit(ctx, req("t1", "turn-001", slotName(i), requestName(i), i+1)); err != nil {
			t.Fatalf("seed admission %d: %v", i, err)
		}
	}
	// Capacity pause: a new reservation refuses with the designed state.
	_, err := l.service.Admit(ctx, req("t1", "turn-002", "over", "req-over", 99))
	if !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity refusal: got %v, want ErrCapacity", err)
	}
	// Authorized historical reads remain possible under capacity pause.
	adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", slotName(0))
	if adm == nil {
		t.Fatal("membership missing")
	}
	if _, err := l.native.rt.Read(ctx, adm.Key, adm.VersionID); err != nil {
		t.Fatalf("historical read under capacity pause: %v", err)
	}
	if integrity, ierr := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001"); ierr != nil || !integrity.Allowed {
		t.Fatalf("integrity under capacity pause: %v %+v", ierr, integrity)
	}
	// Unknown authority is a different state: journal unavailability
	// refuses dependent effects even for reads requiring continuity.
	if err := l.journal.Unavailable(); err != nil {
		t.Fatalf("journal unavailable: %v", err)
	}
	t.Cleanup(func() { _ = l.journal.Restore() })
	if _, err := l.journal.Verify(); !IsUnavailable(err) {
		t.Fatalf("journal unavailability: got %v", err)
	}
}

func slotName(i int) string    { return "s" + string(rune('a'+i/26)) + string(rune('a'+i%26)) }
func requestName(i int) string { return "req-cap-" + slotName(i) }
