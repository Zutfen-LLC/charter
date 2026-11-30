//go:build pp09proto

// Group G — monitoring and incident handling. Uses the ADR's synthetic
// test budgets (prototype measurements, not production SLOs): complete
// seeded-corpus verification within 60 s; durable incident and quarantine
// within 5 s of classification; operator notification within 10 s
// thereafter; stalled or truncated scrub detection within 60 s of last
// complete coverage.

package pp09proto

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPP09G1SeededCorpusVerificationBudget(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	start := time.Now()
	result, err := l.monitor.ScrubOnce(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("scrub: %v", err)
	}
	if !result.Complete {
		t.Fatalf("scrub generation incomplete: %+v", result)
	}
	if result.Verified < 6 {
		t.Fatalf("verified members %d, want >= 6", result.Verified)
	}
	if elapsed > 60*time.Second {
		t.Fatalf("seeded-corpus verification took %v, budget 60s", elapsed)
	}
	t.Logf("G1: complete scrub generation over %d members in %v", result.Verified, elapsed.Round(time.Millisecond))
}

func TestPP09G2G3IncidentQuarantineNotificationBudgets(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// Baseline complete coverage, then damage an unrelated member AFTER
	// its last successful scrub.
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	members := map[string]AdmissionRow{}
	for _, a := range mustAdmissions(t, l, "t1") {
		members[a.Slot] = a
	}
	b1 := members["b1"]
	l.native.relay.FailRead(b1.Key, b1.VersionID, -1)
	// Run the monitor at a fast interval: detection, incident, quarantine
	// and notification.
	l.monitor.Start(500 * time.Millisecond)
	t.Cleanup(l.monitor.Stop)
	deadline := time.Now().Add(30 * time.Second)
	quarantined := false
	for time.Now().Before(deadline) {
		if l.monitor.Quarantined("t1/turn-002") {
			quarantined = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !quarantined {
		t.Fatal("incident did not quarantine the damaged dependency closure within 30s")
	}
	// Budgets (measured): incident durable within 5s of classification.
	if samples := l.metrics.samplesOf("incident_durable_ms"); len(samples) == 0 {
		t.Fatal("no incident durability measurement recorded")
	} else if samples[0] > 5000 {
		t.Fatalf("incident durable after %vms, budget 5000ms", samples[0])
	}
	// Operator notification within 10s after the incident receipt.
	if samples := l.metrics.samplesOf("notification_ms"); len(samples) == 0 {
		t.Fatal("no notification measurement recorded")
	} else if samples[0] > 10000 {
		t.Fatalf("notification after %vms, budget 10000ms", samples[0])
	}
	// The incident receipt is independently durable (journal domain).
	records, _ := l.journal.Records()
	found := false
	for _, rec := range records {
		if rec.Kind == "incident" && rec.Incident != nil && rec.Incident.Quarantined {
			found = true
			if rec.Incident.Scope == "" || rec.Incident.FirstDetected.IsZero() || len(rec.Incident.Obligations) == 0 {
				t.Fatalf("incident receipt not attributable: %+v", rec.Incident)
			}
		}
	}
	if !found {
		t.Fatal("no durable incident receipt in the journal domain")
	}
	// Containment boundary: operations on the quarantined scope refuse.
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t1", "turn-002"); err != nil || integrity.Allowed {
		t.Fatalf("quarantined scope allowed effects: %v %+v", err, integrity)
	}
	// Unrelated scopes are unaffected by the turn-level closure.
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-001"); err != nil || !integrity.Allowed {
		t.Fatalf("unrelated scope refused: %v %+v", err, integrity)
	}
}

func TestPP09G4StalledScrubDetectionBudget(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	l.monitor.Start(300 * time.Millisecond)
	// Wait for at least one complete coverage.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if !l.monitor.lastCompleteValue().IsZero() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	lastComplete := l.monitor.lastCompleteValue()
	if lastComplete.IsZero() {
		t.Fatal("no complete coverage before the stall")
	}
	_ = ctx
	// Halt the scrubber; the watchdog must detect the stall within 60s of
	// the last complete coverage.
	l.monitor.Stop()
	detected := time.Time{}
	deadline = time.Now().Add(75 * time.Second)
	for time.Now().Before(deadline) {
		records, _ := l.journal.Records()
		for _, rec := range records {
			if rec.Kind == "incident" && rec.Incident != nil && rec.Incident.Class == "stalled_scrub" {
				detected = rec.Incident.FirstDetected
			}
		}
		if !detected.IsZero() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if detected.IsZero() {
		t.Fatal("stalled scrub not detected within the budget window")
	}
	latency := detected.Sub(lastComplete)
	if latency > 60*time.Second {
		t.Fatalf("stall detection latency %v exceeds the 60s budget", latency)
	}
	t.Logf("G4: stalled scrub detected %v after last complete coverage", latency.Round(time.Millisecond))
}

func TestPP09G5IncidentCustodyAndClearance(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("baseline scrub: %v", err)
	}
	// Damage a member and classify synchronously through one scrub.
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
	// The incident receipt is independently durable: it lives in the
	// journal domain and survives an ordinary PostgreSQL rollback.
	snap, err := l.ledger.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if err := l.ledger.Restore(ctx, snap); err != nil {
		t.Fatalf("restore: %v", err)
	}
	before := countIncidents(t, l)
	if before == 0 {
		t.Fatal("no incident receipt to survive the rollback")
	}
	// A healthy re-read does NOT clear the incident (no automatic
	// clearance by one healthy read): disarm the fault and scrub.
	l.native.relay.DisarmRead(members["c1"].Key, members["c1"].VersionID)
	if _, err := l.monitor.ScrubOnce(ctx); err != nil {
		t.Fatalf("healthy scrub: %v", err)
	}
	if !l.monitor.Quarantined("t2/turn-001") {
		t.Fatal("healthy read auto-cleared the incident")
	}
	// Unauthorized clearance (no reason) is refused.
	if err := l.monitor.Clear(ctx, "t2/turn-001", "operator-1", ""); err == nil {
		t.Fatal("clearance without a durable reason must be refused")
	}
	// Authorized clearance after verified repair succeeds.
	if err := l.monitor.Clear(ctx, "t2/turn-001", "operator-1", "damage repaired: transport fault disarmed, member verified present"); err != nil {
		t.Fatalf("authorized clearance: %v", err)
	}
	if l.monitor.Quarantined("t2/turn-001") {
		t.Fatal("quarantine persisted after authorized clearance")
	}
	// The clearance is durably recorded.
	if countIncidents(t, l) <= before {
		t.Fatal("clearance receipt not recorded")
	}
}

func TestPP09G6UnestablishableMonitoringAuthority(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// The expected-set scope source fails: containment broadens to the
	// deployment and affected operations refuse.
	l.monitor.SetScopeSource(func(context.Context) ([]string, error) {
		return nil, context.DeadlineExceeded
	})
	if _, err := l.monitor.ScrubOnce(ctx); err == nil {
		t.Fatal("scrub must fail with an unavailable scope source")
	}
	if !l.monitor.Quarantined("deployment") {
		t.Fatal("containment did not broaden to the deployment")
	}
	// Every tenant scope is contained by the deployment-level quarantine.
	for _, scope := range []string{"t1/turn-001", "t2/turn-001"} {
		if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, scope[:strings.IndexByte(scope, '/')], scope[strings.IndexByte(scope, '/')+1:]); err != nil || integrity.Allowed {
			t.Fatalf("scope %s allowed under deployment quarantine: %v %+v", scope, err, integrity)
		}
	}
	// Clearing requires an operator.
	if err := l.monitor.Clear(ctx, "deployment", "", "reason"); err == nil {
		t.Fatal("clearance without an operator must be refused")
	}
}

func TestPP09G7NoSynchronousReadabilityGate(t *testing.T) {
	l := newLab(t)
	l.seedCorpus(t)
	ctx := mustCtx(t)
	// The monitor is NOT running: healthy-path operations must not block
	// on monitor health or perform unrelated reads to prove it.
	if state, refusals, err := l.reconciler.EffectuateHold(ctx, "t1", "turn-001"); err != nil || state != holdEffective {
		t.Fatalf("operation without a running monitor: %q %v %+v", state, err, refusals)
	}
	// No scrub ever ran: zero background coverage, yet the operation
	// succeeded — unrelated historical readability is not a synchronous
	// prerequisite.
	if n := l.metrics.snapshotCounter("scrub_generations"); n != 0 {
		t.Fatalf("scrub generations %d, want 0", n)
	}
}

func countIncidents(t *testing.T, l *lab) int {
	t.Helper()
	records, err := l.journal.Records()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, rec := range records {
		if rec.Kind == "incident" {
			n++
		}
	}
	return n
}

func mustAdmissions(t *testing.T, l *lab, tenant string) []AdmissionRow {
	t.Helper()
	adms, err := l.ledger.Admissions(mustCtx(t), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return adms
}
