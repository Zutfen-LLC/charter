//go:build pp09proto

// Group D — fenced publication and effect receiver. Maps to ADR §4
// (dispatch and delivery) and the authorities table; inherited gates
// CA-02/CA-04/LC-01. The receiver enforces the current owner/publication
// epoch and single grant consumption; uncertain acceptance is a durable
// recovery obligation, never permission to resend.

package pp09proto

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPP09D1EpochEnforcement(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Ownership transfer to owner-b / epoch 2 through the journal's
	// governing-state continuity.
	if err := l.service.TransferOwnership(ctx, "owner-b", 2); err != nil {
		t.Fatalf("ownership transfer: %v", err)
	}
	if l.receiver.Epoch() != 2 {
		t.Fatalf("receiver fence did not advance: %d", l.receiver.Epoch())
	}
	// A grant under the stale epoch 1 is refused by the receiver fence.
	stale := Grant{OpID: "op-stale-probe", Epoch: 1, JournalSeq: 1, CommitDigest: "d"}
	if err := l.receiver.Dispatch(stale); !IsStaleEpoch(err) {
		t.Fatalf("stale grant: %v", err)
	}
	// Ledger-side: a forged stale-epoch commit is refused.
	r2 := req("t1", "turn-002", "b1", "req-b1", 4)
	res2, err := l.service.reserve(ctx, r2)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	staged2, err := l.service.stage(ctx, res2, r2)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	staged2.admission.Epoch = 1 // forged stale epoch
	if err := l.service.commit(ctx, res2, staged2); !isStaleEpochErr(err) {
		t.Fatalf("stale-epoch commit: %v", err)
	}
	// Round-2 correction: the refused stale-epoch attempt leaves a charged
	// physical write at the coordinate (an accounted orphan). Effects on
	// that damaged scope refuse at the effect boundary until the debris is
	// resolved — the orphan is reported, never treated as absence or
	// membership.
	if _, err := l.service.Admit(ctx, req("t1", "turn-002", "b2", "req-b2", 5)); err == nil {
		t.Fatal("effects on the scope carrying unresolved stale-epoch debris must refuse")
	}
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-002")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	orphan := false
	for _, rep := range reports {
		if rep.VersionID == staged2.versionID && rep.State == StateOrphan {
			orphan = true
		}
	}
	if !orphan || complete {
		t.Fatalf("stale-epoch debris not accounted as an orphan (complete=%v): %+v", complete, reports)
	}
	// The new owner completes work under the current epoch on an
	// independent scope: the unrelated damage does not veto with positive
	// independence (E1's discipline).
	l.admitOK(t, req("t1", "turn-003", "c1", "req-b1-new-owner", 6))
}

func isStaleEpochErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "stale authority epoch")
}

func TestPP09D2SingleGrantConsumption(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Recover the grant from the receiver's durable log and resubmit it.
	effects, err := l.receiver.Effects()
	if err != nil || len(effects) != 1 {
		t.Fatalf("effects: %v %d", err, len(effects))
	}
	grant := effects[0].Grant
	if err := l.receiver.Dispatch(grant); !IsDuplicate(err) {
		t.Fatalf("duplicate grant must be refused: %v", err)
	}
	// The duplicate attempt was recorded for attribution but did not
	// execute a second effect.
	effects, _ = l.receiver.Effects()
	executed, duplicated := 0, 0
	for _, e := range effects {
		if e.Dup {
			duplicated++
		} else {
			executed++
		}
	}
	if executed != 1 || duplicated != 1 {
		t.Fatalf("executed=%d duplicated=%d, want 1/1", executed, duplicated)
	}
	_ = ctx
}

func TestPP09D3NoDuplicateLogicalPublication(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Interrupt at every later protocol point and recover: exactly one
	// admission row, head advance, journal record and effect per operation.
	for i, point := range []string{"after_stage", "after_readback", "after_commit", "after_journal", "after_grant", "after_dispatch_ack"} {
		r := req("t1", "turn-001", "a1", "req-d3", 1)
		// Each crash point uses its own request; the assertions are that
		// the durable effects grow by exactly one per operation no matter
		// where the interruption happened.
		r.RequestID = "req-d3-" + point
		r.Slot = "s" + string(rune('a'+i))
		l.service.ArmCrash(point)
		ctx2, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		_, err := l.service.Admit(ctx2, r)
		if !IsCrash(err) {
			t.Fatalf("%s: interrupt: %v", point, err)
		}
		cancel()
		// Retry to completion through a fresh service instance.
		svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
		if _, rerr := svc.Recover(ctx); rerr != nil {
			t.Fatalf("%s: recover: %v", point, rerr)
		}
		l.admitOK(t, r)
		adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", r.Slot)
		if adm == nil {
			t.Fatalf("%s: membership missing", point)
		}
		if commits, _ := l.journal.Commits(); len(commits) != i+1 {
			t.Fatalf("%s: journal commits %d, want %d", point, len(commits), i+1)
		}
		if n, _ := l.receiver.EffectCount(); n != i+1 {
			t.Fatalf("%s: effects %d, want %d", point, n, i+1)
		}
	}
	head, _, _ := l.ledger.TurnHead(ctx, "t1", "turn-001")
	if head != 6 {
		t.Fatalf("head %d, want 6", head)
	}
}

func TestPP09D4UncertainAcceptance(t *testing.T) {
	l := newLab(t)
	// The receiver durably records the effect but drops the ACK.
	ctx := mustCtx(t)
	res := l.service.reserveForTest(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.receiver.DropAck(res.OpID, 1)
	out, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-a1", 1))
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	if out.Effect != "uncertain" {
		t.Fatalf("effect state %q, want uncertain", out.Effect)
	}
	// NO immediate resend happened: exactly one effect is recorded.
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (no blind redispatch)", n)
	}
	// The recovery obligation is durably retained.
	obs, err := l.ledger.Obligations(ctx)
	if err != nil || len(obs) != 1 || obs[0].State != obUncertain {
		t.Fatalf("obligations: %v %+v", err, obs)
	}
	if obs[0].OpID != res.OpID {
		t.Fatalf("obligation identity mismatch: %+v", obs[0])
	}
	// Recovery resolves it against the durable receiver log: exactly one
	// effect, obligation resolved, no resend.
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if report.UncertainResolved != 1 {
		t.Fatalf("uncertain resolved %d, want 1", report.UncertainResolved)
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 after resolution", n)
	}
	obs, _ = l.ledger.Obligations(ctx)
	if obs[0].State != obResolved {
		t.Fatalf("obligation state %s, want resolved", obs[0].State)
	}
}

func TestPP09D6ObligationsPreserved(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	res := l.service.reserveForTest(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.receiver.DropAck(res.OpID, 1)
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-a1", 1)); err != nil {
		t.Fatalf("admit: %v", err)
	}
	// The uncertain obligation and its reserved capacity survive a second
	// recovery pass unchanged (neither dropped nor silently settled).
	for i := 0; i < 2; i++ {
		svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
		if _, err := svc.Recover(ctx); err != nil {
			t.Fatalf("recover %d: %v", i, err)
		}
	}
	obs, _ := l.ledger.Obligations(ctx)
	if len(obs) != 1 {
		t.Fatalf("obligations lost: %+v", obs)
	}
	used, pending, _ := l.ledger.Capacity(ctx, "t1")
	if used != 1 || pending != 0 {
		t.Fatalf("capacity accounting after resolution: used=%d pending=%d", used, pending)
	}
}

// reserveForTest runs the reservation only (for arming fault injection on a
// known operation identity).
func (s *Service) reserveForTest(t *testing.T, r AdmitRequest) *ReservationRow {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := s.reserve(ctx, r)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	// The reservation is durable; re-Admit resolves by request identity.
	return res
}
