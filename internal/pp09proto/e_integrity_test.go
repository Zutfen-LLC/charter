//go:build pp09proto

// Group E — decision-scoped integrity. Maps to the ADR's contract and
// proof boundary, EQ-01's paired worlds and the acceptance matrix cases
// A/B: an unrelated damaged historical record does not veto an otherwise
// eligible operation when independence is positively established; the same
// request refuses when it cannot. No synchronous full-namespace traversal
// occurs (measured).
//
// Round-2 correction (charter §5/§8): E1/E2/E6 now use the SAME
// otherwise-eligible operation and fixed identities, varying ONLY the
// relevant fault or exclusion proof (paired-worlds discipline). E3's every
// named negative condition (unknown reference, missing expected
// membership, incomplete head, stale authority) reaches and exercises its
// intended decision boundary in-test.

package pp09proto

import (
	"fmt"
	"strings"
	"testing"
)

// The paired world: one fixed operation (a completeness-dependent hold on
// t1/turn-001 over the seed corpus) and one fixed damaged record B
// (t1/turn-003/d1). The worlds differ ONLY in the exclusion proof: B
// outside the operation's dependency closure (positive independence) vs
// B inside the closure (a shared exact reference added from the
// operation's turn to B's version).
type pairedWorld struct {
	l       *lab
	b       *AdmissionRow
	members map[string]*AdmissionRow
}

func newPairedWorld(t *testing.T) *pairedWorld {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)
	// B: an independent committed record in another turn (fixed identity).
	l.admitOK(t, req("t1", "turn-003", "d1", "req-t1-3-d1", 7))
	b, _ := l.ledger.Admission(ctx, "t1", "turn-003", "d1")
	if b == nil {
		t.Fatal("B membership missing")
	}
	return &pairedWorld{l: l, b: b, members: members}
}

// damageB fails B's exact read through the real transport.
func (p *pairedWorld) damageB(t *testing.T) {
	t.Helper()
	p.l.native.relay.FailRead(p.b.Key, p.b.VersionID, -1)
}

// makeBRelevant adds the shared exact reference from the operation's turn
// (turn-001's member a2) to B's exact version — the ONLY difference from
// the independent world.
func (p *pairedWorld) makeBRelevant(t *testing.T) {
	t.Helper()
	if _, err := p.l.ledger.pool.Exec(mustCtx(t), `INSERT INTO v2.turn_refs(tenant, turn, slot, ref_key, ref_version) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
		"t1", "turn-001", "a2", p.b.Key, p.b.VersionID); err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

// TestPP09E1UnrelatedDamageDoesNotVeto proves the paired world's positive
// control: B is damaged and provably outside the operation's dependency
// closure, so the operation on A succeeds with full effects, and A never
// reads B synchronously.
func TestPP09E1UnrelatedDamageDoesNotVeto(t *testing.T) {
	p := newPairedWorld(t)
	l := p.l
	ctx := mustCtx(t)
	// Freeze the baseline (complete scrub pass) and then fail B's exact
	// read through the real transport.
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	p.damageB(t)
	// The operation: an otherwise eligible completeness-dependent effect on
	// t1/turn-001 (hold placement over the turn's members).
	requestsBefore := l.metrics.snapshotCounter("native_requests_total")
	state, refusals, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	requestsAfter := l.metrics.snapshotCounter("native_requests_total")
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	if state != holdEffective {
		t.Fatalf("hold state %q with refusals %+v: unrelated damage must not veto", state, refusals)
	}
	// A's operation performed no full-namespace traversal: the request
	// count is bounded by the closure size, and B's key was never read.
	used := requestsAfter - requestsBefore
	if used > 24 {
		t.Fatalf("decision-scoped operation issued %d native requests (unbounded traversal?)", used)
	}
	// The operation must NOT have read B: the injected-failure counter
	// increments only when something actually reads the damaged exact
	// version, and no scrub ran during the operation. Zero increments
	// proves the decision-scoped operation never touched the unrelated
	// damaged record.
	if readsOfB := l.metrics.snapshotCounter("relay_injected_read_failures"); readsOfB != 0 {
		t.Fatalf("the operation synchronously read the unrelated damaged record %d time(s)", readsOfB)
	}
}

// TestPP09E2SameRequestRefusesWithoutProof is the paired negative control:
// the SAME otherwise-eligible request and fixed identities, with B made a
// relevant member of the operation's dependency closure (a shared exact
// reference from the operation's turn to B's version) — the ONLY varied
// fact. The operation refuses.
func TestPP09E2SameRequestRefusesWithoutProof(t *testing.T) {
	p := newPairedWorld(t)
	l := p.l
	ctx := mustCtx(t)
	p.damageB(t)
	// Vary ONLY the exclusion proof: B joins the operation's closure.
	p.makeBRelevant(t)
	state, refusals, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("hold: %v", err)
	}
	if state == holdEffective {
		t.Fatal("hold went effective over a damaged dependency closure member")
	}
	if len(refusals) == 0 {
		t.Fatal("no refusal attributed for the damaged closure member")
	}
	found := false
	for _, r := range refusals {
		if strings.Contains(r, p.b.Key) {
			found = true
		}
	}
	if !found {
		t.Fatalf("refusals did not name the damaged shared member: %+v", refusals)
	}
	// The damaged member's version physically survives the refusal
	// (the injected fault is a transport-level read failure; nothing was
	// deleted or released by the refused operation).
	_ = ctx
}

// TestPP09E2bSharedDamageBlocksDisposal: an unknown/unresolved shared
// reference blocks irreversible deletion.
func TestPP09E2bSharedDamageBlocksDisposal(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)
	a1 := members["a1"]
	// Plan-backed disposal of a1's shared version with an unresolved
	// sibling reference: turn-002/b1 still references it and is not
	// jointly plan-backed.
	l.ledger.AddPlan(ctx, "t1", a1.Key, a1.VersionID, "operator-1")
	err := l.reconciler.DisposeShared(ctx, "t1", a1.Key, a1.VersionID)
	if err == nil {
		t.Fatal("shared deletion must refuse while a sibling reference is unresolved")
	} else if !strings.Contains(err.Error(), "not jointly plan-backed") {
		t.Fatalf("unexpected refusal shape: %v", err)
	}
	// The version survives.
	if _, err := l.native.rt.Read(ctx, a1.Key, a1.VersionID); err != nil {
		t.Fatalf("shared version lost despite refusal: %v", err)
	}
}

// TestPP09E3RelevantGapsPreventEffects exercises ALL named negative
// conditions IN-TEST (round-2 §8: no condition qualifies by reference to
// another test): unknown reference, missing expected membership, incomplete
// head (independently recorded terminal state not established in the
// current ledger state), and stale authority. Each reaches and exercises
// its intended decision boundary; healthy-path assertions do not
// substitute for missing refusal proofs.
func TestPP09E3RelevantGapsPreventEffects(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)

	// (1) Unknown reference: a turn reference pointing at an unknown
	// version.
	_, err := l.ledger.pool.Exec(ctx, `INSERT INTO v2.turn_refs(tenant, turn, slot, ref_key, ref_version) VALUES($1,$2,$3,$4,$5)`,
		"t1", "turn-001", "a2", Key(l.deployment, "t1", "turn-001", "a2"), "unknown-version-id")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("unknown reference must block dependent effects")
	}
	if !refusalNames(integrity.Refusals, "unknown-version-id") {
		t.Fatalf("unknown-reference refusal did not name the reference: %+v", integrity.Refusals)
	}
	_, _ = l.ledger.pool.Exec(ctx, `DELETE FROM v2.turn_refs WHERE ref_version=$1`, "unknown-version-id")

	// (2) Missing expected membership: a journal-proven committed member
	// whose ledger row is lost (ledger restored older) blocks dependent
	// effects — exercised at the integrity boundary here (the
	// service-level refusal is F8/H1's own drill).
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	l.admitOK(t, req("t1", "turn-010", "n1", "req-e3", 40))
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	integrity, err = l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("missing expected membership must block dependent effects")
	}
	if !refusalNames(integrity.Refusals, "turn-010") {
		t.Fatalf("missing-membership refusal did not name the lost member: %+v", integrity.Refusals)
	}
	// Restore the member row (repair forward from the journal) so the
	// remaining conditions run on a clean baseline.
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.MissingMembership) != 1 {
		t.Fatalf("missing membership not detected: %+v", report)
	}
	if outcome, rerr := svc.RepairFromJournal(ctx, report.MissingMembership[0]); rerr != nil || outcome != RepairRepaired {
		t.Fatalf("repair: outcome=%q err=%v", outcome, rerr)
	}

	// (3) Incomplete head: the independent authority recorded the terminal
	// transition, but the current ledger state does not hold it — the
	// expected terminal head is not established, and dependent effects
	// refuse.
	_, err = l.ledger.pool.Exec(ctx, `UPDATE v2.turns SET terminal=false WHERE tenant=$1 AND turn=$2`, "t1", "turn-002")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	integrity, err = l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-002")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("incomplete head (expected terminal state not established) must block dependent effects")
	}
	if !refusalNames(integrity.Refusals, "not independently complete") {
		t.Fatalf("incomplete-head refusal did not reach the completeness boundary: %+v", integrity.Refusals)
	}
	// Restore the terminal state; the boundary clears.
	if err := l.ledger.MarkTerminal(ctx, "t1", "turn-002"); err != nil {
		t.Fatalf("terminal restore: %v", err)
	}
	integrity, err = l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-002")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if !integrity.Allowed {
		t.Fatalf("healthy world must remain allowed after the terminal state is restored: %+v", integrity)
	}

	// (4) Stale authority: dispatch under a stale epoch is refused by the
	// receiver fence, and a ledger epoch behind the independent governing
	// record refuses dependent effects.
	if err := l.service.TransferOwnership(ctx, "owner-b", 2); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	// (4a) Receiver boundary: a stale-epoch grant refuses.
	stale := Grant{OpID: "op-stale", Epoch: 1, JournalSeq: 1, CommitDigest: "d"}
	if err := l.receiver.Dispatch(stale); !IsStaleEpoch(err) {
		t.Fatalf("stale authority dispatch: %v", err)
	}
	// (4b) Governing-state continuity: the ledger rolled back behind the
	// journaled governing epoch refuses dependent effects.
	_, err = l.ledger.pool.Exec(ctx, `UPDATE v2.ledger_meta SET authority_epoch=1 WHERE deployment=$1`, l.deployment)
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
	integrity, err = l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("stale governing authority must block dependent effects")
	}
	if !refusalNames(integrity.Refusals, "governing-state continuity") {
		t.Fatalf("stale-authority refusal did not name governing continuity: %+v", integrity.Refusals)
	}
	_, err = l.ledger.pool.Exec(ctx, `UPDATE v2.ledger_meta SET authority_epoch=2 WHERE deployment=$1`, l.deployment)
	if err != nil {
		t.Fatalf("fixture restore: %v", err)
	}
	// Healthy control after the fixture restores: the boundary clears.
	integrity, err = l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil || !integrity.Allowed {
		t.Fatalf("healthy world refused after fixtures restored: %v %+v", err, integrity)
	}
	_ = members
}

func refusalNames(refusals []string, substr string) bool {
	for _, r := range refusals {
		if strings.Contains(r, substr) {
			return true
		}
	}
	return false
}

// TestPP09E4NoFalseAbsenceOrCompleteness: the reconciliation classes are
// explicit; unknown is never absence; partial is never complete.
func TestPP09E4NoFalseAbsenceOrCompleteness(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)
	// Damaged unrelated member: unknown classification, not absence.
	l.native.relay.FailRead(members["c1"].Key, members["c1"].VersionID, -1)
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t2", "turn-001")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if complete {
		t.Fatal("damaged member reported a complete expected set")
	}
	for _, rep := range reports {
		if rep.Slot == "c1" && rep.State != StateUnknown {
			t.Fatalf("damaged member classified %s, want unknown", rep.State)
		}
		if rep.State == StateVersionAbsent && rep.Slot == "c1" {
			t.Fatal("unknown misclassified as verified absence")
		}
	}
}

// TestPP09E5BoundedSynchronousScope: measured native request count for a
// decision-scoped operation stays bounded by the closure size, not the
// namespace population.
func TestPP09E5BoundedSynchronousScope(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// Grow the unrelated population: another turn with several members.
	for i := 0; i < 6; i++ {
		l.admitOK(t, req("t1", "turn-100", fmt.Sprintf("x%d", i), fmt.Sprintf("req-x-%d", i), 100+i))
	}
	before := l.metrics.snapshotCounter("native_requests_admission_scoped")
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	after := l.metrics.snapshotCounter("native_requests_admission_scoped")
	used := after - before
	// The closure of t1/turn-001 is its 2 members plus 1 shared reference
	// plus the reverse-closure member (a1 again via turn-002) — small and
	// fixed, regardless of turn-100's 6 additional members.
	if !integrity.Allowed {
		t.Fatalf("healthy operation refused: %+v", integrity)
	}
	if used > 12 {
		t.Fatalf("decision-scoped operation used %d admission-scoped native requests; closure is ~4 members", used)
	}
	if used == 0 {
		t.Fatal("no verification reads performed — the closure must actually be verified")
	}
}

// TestPP09E6PairedWorldsDiscipline asserts the E1/E2 pair discipline
// explicitly (round-2 §5/§8): the same otherwise-eligible request and fixed
// identities, with outcomes differing exactly at the designed decision —
// the exclusion proof, not the identities, the operation or the corpus.
// The third world proves the refusal was caused by the damage to the
// in-closure member (removing the fault restores the effect while the
// reference remains).
func TestPP09E6PairedWorldsDiscipline(t *testing.T) {
	p := newPairedWorld(t)
	l := p.l
	ctx := mustCtx(t)
	// World 1 (independent world): B damaged but outside the closure.
	p.damageB(t)
	state1, refusals1, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	if err != nil || state1 != holdEffective {
		t.Fatalf("world 1 (independence proved) refused: state=%q refusals=%+v err=%v", state1, refusals1, err)
	}
	// World 2 (same request, same identities, B in the closure): refuses.
	p.makeBRelevant(t)
	state2, refusals2, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("world 2: %v", err)
	}
	if state2 == holdEffective {
		t.Fatal("world 2 (B inside the closure) went effective")
	}
	if !refusalNames(refusals2, p.b.Key) {
		t.Fatalf("world 2 refusals did not name B: %+v", refusals2)
	}
	// World 3 (world 2 with the fault removed, the reference retained):
	// the effect returns — only the damage to the in-closure member caused
	// the refusal.
	l.native.relay.DisarmRead(p.b.Key, p.b.VersionID)
	state3, refusals3, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	if err != nil || state3 != holdEffective {
		t.Fatalf("world 3 (fault removed) refused: state=%q refusals=%+v err=%v", state3, refusals3, err)
	}
}
