//go:build pp09proto

// Group H — residual v1 fully-unlisted historical population limitation.
// Maps to the #46 closeout limitation, the ADR's expected-set
// reconciliation and the charter's §5: the prototype detects omission of
// an independently committed v2 member, distinguishes detectable missing
// expected membership, legitimate plan-backed removal, unknown/unresolved
// membership and historical v1 populations lost before independent
// authority existed. No membership is synthesized, no completeness is
// certified from repeated listings, and v2 is not claimed to repair v1.

package pp09proto

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestPP09H1DetectableMissingExpectedMembership: an independently
// committed v2 member whose logical row is lost is detected by
// journal-vs-ledger reconciliation: refusal and incident, never a silent
// absence.
func TestPP09H1DetectableMissingExpectedMembership(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// A pre-loss logical snapshot.
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	// Commit a new member (journal record written).
	l.admitOK(t, req("t1", "turn-010", "n1", "req-h1", 40))
	// The logical row is lost (PostgreSQL restored to the pre-loss state);
	// the journal stays current.
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// Detection: new work refuses with the missing-membership state.
	_, err = l.service.Admit(ctx, req("t1", "turn-011", "n2", "req-h1-2", 41))
	if !errors.Is(err, ErrStaleAuthority) {
		t.Fatalf("missing expected membership: %v", err)
	}
	report, err := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics).Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if len(report.MissingMembership) != 1 {
		t.Fatalf("missing membership not detected: %+v", report)
	}
	// Never a silent absence: the membership row is gone and the journal
	// PROVES the member — the reconciliation classifies it as
	// missing expected membership (the independent authority's proof), the
	// surviving physical version is explicitly accounted as an orphan, and
	// neither is classified as present or pending membership.
	reports, _, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-010")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	missing := false
	for _, rep := range reports {
		if rep.Slot == "n1" {
			if rep.State != StateMissingMembership {
				t.Fatalf("lost member classified %s, want %s (journal-proven missing membership)", rep.State, StateMissingMembership)
			}
			missing = true
		}
		if rep.State == StatePresent || rep.State == StatePending {
			t.Fatalf("unexpected membership classification after loss: %+v", rep)
		}
	}
	if !missing {
		t.Fatalf("lost member not reported as missing expected membership: %+v", reports)
	}
	// The journal still proves the member: its transition data is intact.
	rec, ok, _ := l.journal.Lookup(report.MissingMembership[0])
	if !ok || rec.Transition == nil || rec.Transition.Slot != "n1" {
		t.Fatalf("journal proof of the missing member absent: %+v", rec)
	}
	// Repair is forward from the journal, never synthesized. The exact
	// native identity survived the ledger-only loss (the native state was
	// not rolled back), so the repair outcome is verified readiness.
	outcome, err := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics).RepairFromJournal(ctx, report.MissingMembership[0])
	if err != nil || outcome != RepairRepaired {
		t.Fatalf("repair: outcome=%q err=%v", outcome, err)
	}
	adm, _ := l.ledger.Admission(ctx, "t1", "turn-010", "n1")
	if adm == nil || adm.VersionID != rec.Transition.VersionID {
		t.Fatalf("repaired membership wrong: %+v vs %+v", adm, rec.Transition)
	}
	// The effect for the repaired member was already delivered before the
	// loss: no re-dispatch, no duplicate (6 seed effects + the member's
	// original effect = 7).
	if n, _ := l.receiver.EffectCount(); n != 7 {
		t.Fatalf("effects %d, want 7 (the lost member's effect not re-dispatched)", n)
	}
}

// TestPP09H2PlanBackedRemovalIsLegitimateGap: an exact (key, version)
// plan row makes the corresponding verified physical absence a
// legitimate, attributable gap with no incident.
func TestPP09H2PlanBackedRemovalIsLegitimateGap(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	fixture, _ := l.fixtureAdmit(t, "t2", "turn-003", "f1", "req-h2", 7)
	l.ledger.AddPlan(ctx, "t2", fixture.Key, fixture.VersionID, "operator-1")
	// Before expiry the disposal is refused (native retention control).
	if err := l.reconciler.DisposeShared(ctx, "t2", fixture.Key, fixture.VersionID); err == nil {
		t.Fatal("disposal must be refused while retention is active")
	}
	// After expiry the disposal executes: verified physical absence with a
	// plan row = legitimate gap.
	waitForRetentionExpiry(t)
	if err := l.reconciler.DisposeShared(ctx, "t2", fixture.Key, fixture.VersionID); err != nil {
		t.Fatalf("authorized disposal: %v", err)
	}
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t2", "turn-003")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	found := false
	for _, rep := range reports {
		if rep.Slot == "f1" {
			found = true
			if rep.State != StatePlanBacked {
				t.Fatalf("plan-backed loss classified %s", rep.State)
			}
		}
	}
	if !found {
		t.Fatalf("fixture member missing from reconciliation: %+v", reports)
	}
	if !complete {
		t.Fatalf("plan-backed gap must not make the expected set incomplete: %+v", reports)
	}
	// No incident: the monitor's scrub does not quarantine a plan-backed
	// gap.
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("scrub: %v", err)
	}
	if l.monitor.Quarantined("t2/turn-003") {
		t.Fatal("plan-backed gap quarantined as an incident")
	}
	// Completeness-dependent effects remain available for the population.
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-001"); err != nil || !integrity.Allowed {
		t.Fatalf("unaffected population refused: %v %+v", err, integrity)
	}
}

// TestPP09H3UnknownUnresolvedMembership: pending intents are expected
// inventory; unplanned loss refuses completeness-dependent effects.
func TestPP09H3UnknownUnresolvedMembership(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// Pending intent: expected inventory, never a miss.
	l.service.ArmCrash("after_reserve")
	cctx, cancel := l.ctx()
	if _, err := l.service.Admit(cctx, req("t1", "turn-004", "p1", "req-h3", 42)); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	reports, _, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-004")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	pending := false
	for _, rep := range reports {
		if rep.Slot == "p1" && rep.State == StatePending {
			pending = true
		}
		if rep.State == StateVersionAbsent {
			t.Fatalf("pending intent classified as absence: %+v", rep)
		}
	}
	if !pending {
		t.Fatalf("pending intent not expected inventory: %+v", reports)
	}
	// Unplanned loss: a short-retention fixture deleted WITHOUT a plan.
	fixture, _ := l.fixtureAdmit(t, "t2", "turn-005", "f2", "req-h3-f2", 8)
	waitForRetentionExpiry(t)
	if err := l.native.rc.DeleteVersion(ctx, fixture.Key, fixture.VersionID); err != nil {
		t.Fatalf("unplanned deletion: %v", err)
	}
	// Reconcile: the member's physical state is a listing-level absence.
	// The turn's expected set is not complete and effects refuse.
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-005"); err != nil || integrity.Allowed {
		t.Fatalf("unplanned loss allowed effects: %v %+v", err, integrity)
	}
}

func waitForRetentionExpiry(t *testing.T) {
	t.Helper()
	// The fixture retention is 6 seconds (harness); wait past it.
	time.Sleep(9 * time.Second)
}

// TestPP09H4HistoricalV1PopulationWithoutAuthority: a v1-shaped
// population with no journal/expected record is explicitly unverifiable;
// no membership is synthesized and no completeness is claimed from
// repeated listings.
func TestPP09H4HistoricalV1PopulationWithoutAuthority(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// A v1-shaped namespace population written before any independent
	// expected-membership authority existed (fixture administration).
	const v1Prefix = "v1-legacy/tenant/old/"
	var keys []string
	for i := 0; i < 3; i++ {
		key := v1Prefix + "admission-" + string(rune('a'+i))
		if _, err := l.native.rc.Create(ctx, key, []byte("v1-historical-"+string(rune('a'+i))), time.Now().Add(6*time.Second)); err != nil {
			t.Fatalf("v1 fixture write: %v", err)
		}
		keys = append(keys, key)
	}
	// One population member is lost before assessment (short retention
	// expiry + deletion): the population was never complete under any
	// authority's record.
	time.Sleep(8 * time.Second)
	refs, err := l.native.rc.Versions(ctx, v1Prefix)
	if err != nil {
		t.Fatalf("v1 listing: %v", err)
	}
	var surviving string
	for _, ref := range refs {
		if !ref.DeleteMarker {
			surviving = ref.VersionID
			if err := l.native.rc.DeleteVersion(ctx, ref.Key, ref.VersionID); err != nil {
				t.Fatalf("v1 loss: %v", err)
			}
		}
	}
	_ = surviving
	// Assessment: explicitly unverifiable, never complete.
	assess, err := l.reconciler.AssessHistoricalPopulation(ctx, v1Prefix)
	if err != nil {
		t.Fatalf("assessment: %v", err)
	}
	if assess.Classification != "unverifiable_historical_population" {
		t.Fatalf("classification %s", assess.Classification)
	}
	if !strings.Contains(assess.Limitation, "compatibility-activation gate") {
		t.Fatalf("limitation record incomplete: %s", assess.Limitation)
	}
	// A repeated listing gives the same classification: no completeness
	// claim, no synthesized membership.
	assess2, err := l.reconciler.AssessHistoricalPopulation(ctx, v1Prefix)
	if err != nil || assess2.Classification != "unverifiable_historical_population" {
		t.Fatalf("repeated assessment: %v %+v", err, assess2)
	}
	if assess2.Observed > 0 || assess.Observed > 0 {
		t.Fatalf("historical population unexpectedly observable after loss: %+v %+v", assess, assess2)
	}
	// No membership was synthesized for the v1 population.
	for _, a := range mustAdmissions(t, l, "t1") {
		if strings.HasPrefix(a.Key, "v1-legacy/") {
			t.Fatalf("v1 membership synthesized: %+v", a)
		}
	}
	// The v2 expected-membership authority does not repair v1: the v2
	// population is unaffected and complete on its own.
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-001"); err != nil || !integrity.Allowed {
		t.Fatalf("v2 population affected by v1 limitation: %v %+v", err, integrity)
	}
	_ = keys
}
