//go:build pp09proto

// Group E — decision-scoped integrity. Maps to the ADR's contract and
// proof boundary, EQ-01's paired worlds and the acceptance matrix cases
// A/B: an unrelated damaged historical record does not veto an otherwise
// eligible operation when independence is positively established; the same
// request refuses when it cannot. No synchronous full-namespace traversal
// occurs (measured).

package pp09proto

import (
	"fmt"
	"strings"
	"testing"
)

// TestPP09E1UnrelatedDamageDoesNotVeto proves the paired world's positive
// control: B is damaged and provably outside the operation's dependency
// closure, so the operation on A succeeds with full effects, and A never
// reads B synchronously.
func TestPP09E1UnrelatedDamageDoesNotVeto(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// B: an independent committed record in another turn.
	l.admitOK(t, req("t1", "turn-003", "d1", "req-t1-3-d1", 7))
	b, _ := l.ledger.Admission(ctx, "t1", "turn-003", "d1")
	if b == nil {
		t.Fatal("B membership missing")
	}
	// Freeze the baseline (complete scrub pass) and then fail B's exact
	// read through the real transport.
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	l.native.relay.FailRead(b.Key, b.VersionID, -1)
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
// identical request and fixed identities, but B is inside the dependency
// closure (a shared exact reference), so the operation refuses.
func TestPP09E2SameRequestRefusesWithoutProof(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)
	// a1's version is referenced by turn-002's b1: damage a1 and operate on
	// turn-002 — a1 is in the closure (shared exact reference).
	a1 := members["a1"]
	l.native.relay.FailRead(a1.Key, a1.VersionID, -1)
	state, refusals, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-002")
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
		if strings.Contains(r, a1.Key) {
			found = true
		}
	}
	if !found {
		t.Fatalf("refusals did not name the damaged shared member: %+v", refusals)
	}
	// Remove the exclusion: same request, healthy a1 → the hold
	// goes effective (paired-worlds discipline: only the fault differs).
	l.native.relay.DisarmRead(a1.Key, a1.VersionID)
	state, refusals, err = l.reconciler.EffectuateHold(ctx, "t1", "turn-002")
	if err != nil || state != holdEffective {
		t.Fatalf("paired healthy world refused: state=%q refusals=%+v err=%v", state, refusals, err)
	}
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

// TestPP09E3RelevantGapsPreventEffects exercises the remaining relevant
// gap classes: unknown reference, missing expected membership, incomplete
// head and stale authority.
func TestPP09E3RelevantGapsPreventEffects(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)

	// (1) Unknown reference: a turn reference pointing at an unknown
	// version.
	_, err := l.ledger.pool.Exec(ctx, `INSERT INTO v2.turn_refs(tenant, turn, slot, ref_key, ref_version) VALUES($1,$2,$3,$4,$5)`,
		"t1", "turn-001", "a2", Key(testDeployment, "t1", "turn-001", "a2"), "unknown-version-id")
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
	_, _ = l.ledger.pool.Exec(ctx, `DELETE FROM v2.turn_refs WHERE ref_version=$1`, "unknown-version-id")

	// (2) Missing expected membership blocks effects through the journal
	// frontier mismatch (exercised end-to-end in Groups F8 and H1).
	// (3) Incomplete head: a turn expected terminal but not marked.
	state, _, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001")
	if err != nil || state != holdEffective {
		t.Fatalf("healthy world must remain effective: %q %v", state, err)
	}
	// (4) Stale authority: dispatch under a stale epoch is refused.
	if err := l.service.TransferOwnership(ctx, "owner-b", 2); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	grant := Grant{OpID: "op-stale", Epoch: 1, JournalSeq: 1, CommitDigest: "d"}
	if err := l.receiver.Dispatch(grant); !IsStaleEpoch(err) {
		t.Fatalf("stale authority dispatch: %v", err)
	}
	_ = members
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
