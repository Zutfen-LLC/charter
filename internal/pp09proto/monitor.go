//go:build pp09proto

package pp09proto

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Monitor is the minimum prototype monitoring mechanism: an attributable,
// checkpointed scrub across the expected set with an independent watchdog,
// independently durable incident receipts (journal domain, surviving
// ordinary PostgreSQL rollback), quarantine containment and an operator
// notification sink. The ADR's synthetic test budgets apply (60 s full
// verification, 5 s incident+quarantine after classification, 10 s
// notification, 60 s stalled-scrub detection); they are prototype
// measurements, not production SLOs.
//
// Round-2 §6: attempted, completed and independently complete verification
// generations are SEPARATE. A generation is independently complete only
// when the expected-set scope was independently established (ledger turns
// UNION the journal's proven expected scopes) and every in-scope scope
// reconciled complete; invalid, omitted and unresolved expected scopes are
// accounted, never silently skipped. The complete-coverage watermark
// advances ONLY for independently complete generations. Quarantine state is
// reconstructed from the journal's durable incident records on
// construction, so a monitor restart preserves containment, and clearance
// requires verified repair (the scope verified in a complete generation
// AFTER the incident) plus an authorized operator and durable reason.
type Monitor struct {
	rec           *Reconciler
	journal       Continuity
	notifications string
	metrics       *Metrics

	stallBudget time.Duration

	mu              sync.Mutex
	generation      int64 // attempted generations
	completeGen     int64 // last independently complete generation
	lastComplete    time.Time
	running         bool
	stop            chan struct{}
	done            chan struct{}
	watchdogStop    chan struct{}
	watchdogDone    chan struct{}
	watchdogRunning bool
	stalledReported bool
	quarantine      map[string]string // scope -> incident ID
	scopeSource     func(ctx context.Context) ([]string, error)
	lastVerified    map[string]time.Time // scope -> last verified in an independently complete generation

	notifyMu sync.Mutex
}

// NewMonitor wires the monitor and reconstructs independently durable
// quarantine state from the journal's incident records (a restart must not
// lose containment). ScopeSource defaults to the ledger's turn listing
// UNION the journal's proven expected scopes.
func NewMonitor(rec *Reconciler, j Continuity, notificationsPath string, m *Metrics) *Monitor {
	mon := &Monitor{
		rec:           rec,
		journal:       j,
		notifications: notificationsPath,
		metrics:       m,
		stallBudget:   60 * time.Second,
		quarantine:    map[string]string{},
		lastVerified:  map[string]time.Time{},
		stop:          make(chan struct{}),
		done:          make(chan struct{}),
		watchdogStop:  make(chan struct{}),
		watchdogDone:  make(chan struct{}),
	}
	mon.scopeSource = mon.expectedScope
	mon.reconstructQuarantine()
	return mon
}

// reconstructQuarantine rebuilds open quarantines from the journal's
// incident records: a quarantined receipt opens containment for its scope;
// a later cleared receipt for the same scope closes it (journal order is
// the authoritative sequence).
func (m *Monitor) reconstructQuarantine() {
	if m.journal == nil {
		return
	}
	records, err := m.journal.Records()
	if err != nil {
		// The authority is unavailable: monitoring will fail closed on the
		// next scrub (scope derivation includes the journal); no silent
		// reconstruction is attempted.
		return
	}
	for _, rec := range records {
		if rec.Kind != "incident" || rec.Incident == nil || rec.Incident.Scope == "" {
			continue
		}
		if rec.Incident.Quarantined {
			m.quarantine[rec.Incident.Scope] = rec.Incident.ID
		} else {
			delete(m.quarantine, rec.Incident.Scope)
		}
	}
}

// SetStallBudget configures the stalled-scrub detection budget.
func (m *Monitor) SetStallBudget(d time.Duration) { m.stallBudget = d }

// SetScopeSource overrides the expected-set scope source (fault injection).
func (m *Monitor) SetScopeSource(f func(ctx context.Context) ([]string, error)) {
	m.mu.Lock()
	m.scopeSource = f
	m.mu.Unlock()
}

// expectedScope derives the in-scope expected scopes from BOTH authorities:
// the ledger's turns and the independent journal's proven expected
// membership and terminal records (round-2 §6: omitted journal-proven
// scopes are accounted, never silently skipped; an unreadable journal
// means the expected set cannot be established).
func (m *Monitor) expectedScope(ctx context.Context) ([]string, error) {
	scopes := map[string]bool{}
	rows, err := m.rec.ledger.pool.Query(ctx, `SELECT DISTINCT tenant || '/' || turn FROM v2.turns ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		scopes[s] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if m.journal == nil {
		return nil, errors.New("monitoring: continuity authority not wired")
	}
	journalScopes, err := m.journal.ExpectedScopes()
	if err != nil {
		return nil, fmt.Errorf("monitoring: expected scope unavailable from the independent authority: %w", err)
	}
	for _, s := range journalScopes {
		scopes[s] = true
	}
	out := make([]string, 0, len(scopes))
	for s := range scopes {
		out = append(out, s)
	}
	sortStrings(out)
	return out, nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// ScrubResult is one scrub generation. Complete reports INDEPENDENT
// completeness: the expected-set scope was independently established and
// every in-scope expected scope reconciled complete. An attempted
// generation that observed incomplete or unverified coverage returns
// Complete=false and never advances the complete-coverage watermark.
type ScrubResult struct {
	Generation int64
	Started    time.Time
	Completed  time.Time
	Verified   int
	Faults     []MemberReport
	Scopes     []string
	Complete   bool
	// AttemptedScopes counts scopes the generation actually attempted.
	AttemptedScopes int
	// InvalidScopes, MissingExpectedScopes and UnresolvedScopes account for
	// scopes that could not be covered (round-2 §6).
	InvalidScopes         []string
	MissingExpectedScopes []string
	UnresolvedScopes      []string
}

// ScrubOnce performs one complete verification generation across every
// in-scope expected turn: expected-to-physical and physical-to-expected,
// 100% of in-scope expected admission/head/content/native protection,
// pending/ambiguous intents, plan/gap identities and orphan inventory.
func (m *Monitor) ScrubOnce(ctx context.Context) (*ScrubResult, error) {
	m.mu.Lock()
	m.generation++
	gen := m.generation
	scopeFn := m.scopeSource
	m.mu.Unlock()
	start := time.Now()
	result := &ScrubResult{Generation: gen, Started: start, Complete: false}
	scopes, err := scopeFn(ctx)
	if err != nil {
		// Monitoring authority cannot be established: broaden containment
		// to the deployment and fail closed.
		m.classifyAndQuarantine(ctx, "deployment", "monitoring_scope_unavailable", nil,
			fmt.Sprintf("expected-set scope source unavailable: %v", err), start)
		return result, err
	}
	result.Scopes = scopes
	// Journal-proven scopes omitted by a custom scope source are accounted
	// as missing expected coverage, never silently skipped; an unreadable
	// journal means the expected set cannot be established at all.
	journalScopes, jerr := m.journal.ExpectedScopes()
	if jerr != nil {
		m.classifyAndQuarantine(ctx, "deployment", "monitoring_authority_unavailable", nil,
			fmt.Sprintf("expected scope unavailable from the independent authority: %v", jerr), start)
		return result, jerr
	}
	inScopes := map[string]bool{}
	for _, s := range scopes {
		inScopes[s] = true
	}
	for _, s := range journalScopes {
		if !inScopes[s] {
			result.MissingExpectedScopes = append(result.MissingExpectedScopes, s)
		}
	}
	scopeComplete := map[string]bool{}
	for _, scope := range scopes {
		tenant, turn, ok := splitScope(scope)
		if !ok {
			// An invalid expected scope is accounted, never skipped.
			result.InvalidScopes = append(result.InvalidScopes, scope)
			continue
		}
		result.AttemptedScopes++
		reports, complete, err := m.rec.ReconcileTurn(ctx, tenant, turn)
		if err != nil {
			m.classifyAndQuarantine(ctx, scope, "scrub_error", nil,
				fmt.Sprintf("scrub of %s failed: %v", scope, err), start)
			result.UnresolvedScopes = append(result.UnresolvedScopes, scope)
			continue
		}
		scopeComplete[scope] = complete
		for _, rep := range reports {
			if rep.State == StatePresent {
				result.Verified++
			} else if rep.State != StatePending {
				result.Faults = append(result.Faults, rep)
			}
		}
		if !complete {
			// Truncated or partial coverage is not complete: report it.
			m.classifyAndQuarantine(ctx, scope, "incomplete_expected_set", reports, "expected set not complete", start)
		}
	}
	result.Completed = time.Now()
	// Independently complete: every attempted scope complete, no invalid,
	// missing or unresolved scopes, and every scope the journal proves was
	// covered.
	result.Complete = result.AttemptedScopes == len(result.Scopes) &&
		len(result.InvalidScopes) == 0 && len(result.MissingExpectedScopes) == 0 &&
		len(result.UnresolvedScopes) == 0
	if result.Complete {
		for _, complete := range scopeComplete {
			if !complete {
				result.Complete = false
				break
			}
		}
	}
	m.metrics.observe("scrub_generation_ms", result.Completed.Sub(start))
	m.metrics.add("scrub_generations", 1)
	// The complete-coverage watermark advances ONLY for independently
	// complete generations (round-2 §6).
	if result.Complete {
		m.mu.Lock()
		m.lastComplete = result.Completed
		m.completeGen = gen
		for scope := range scopeComplete {
			m.lastVerified[scope] = result.Completed
		}
		m.mu.Unlock()
		m.metrics.add("scrub_independently_complete", 1)
	}
	return result, nil
}

func splitScope(scope string) (tenant, turn string, ok bool) {
	for i := 0; i < len(scope); i++ {
		if scope[i] == '/' {
			return scope[:i], scope[i+1:], true
		}
	}
	return "", "", false
}

// Start runs the scrub loop and the independent watchdog.
func (m *Monitor) Start(interval time.Duration) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.mu.Unlock()
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-ticker.C:
				_, _ = m.ScrubOnce(context.Background())
			}
		}
	}()
	m.mu.Lock()
	m.watchdogRunning = true
	m.mu.Unlock()
	go m.watchdog()
}

// Stop halts the scrub loop. The watchdog keeps running: a halted
// scrubber must still be detected as a stall.
func (m *Monitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	close(m.stop)
	m.running = false
	m.mu.Unlock()
	select {
	case <-m.done:
	case <-time.After(5 * time.Second):
	}
}

// StopWatchdog halts the independent watchdog (final shutdown only).
func (m *Monitor) StopWatchdog() {
	m.mu.Lock()
	if !m.watchdogRunning {
		m.mu.Unlock()
		return
	}
	close(m.watchdogStop)
	m.watchdogRunning = false
	m.mu.Unlock()
	select {
	case <-m.watchdogDone:
	case <-time.After(5 * time.Second):
	}
}

// watchdog independently detects stalled or truncated scrubs: no complete
// coverage within the stall budget of the last INDEPENDENTLY COMPLETE
// coverage.
func (m *Monitor) watchdog() {
	const poll = 250 * time.Millisecond
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		select {
		case <-m.watchdogStop:
			return
		case <-tick.C:
			m.mu.Lock()
			last := m.lastComplete
			reported := m.stalledReported
			budget := m.stallBudget
			running := m.running
			m.mu.Unlock()
			// Fire one poll before the budget so detection lands within
			// the budget of the last complete coverage.
			if !last.IsZero() && !reported && time.Since(last) > budget-poll {
				m.mu.Lock()
				m.stalledReported = true
				m.mu.Unlock()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				m.classifyAndQuarantine(ctx, "deployment", "stalled_scrub", nil,
					fmt.Sprintf("no complete scrub coverage for %v since %s (scrubber running: %v)", time.Since(last).Round(time.Millisecond), last.UTC().Format(time.RFC3339Nano), running), time.Now())
				cancel()
			}
		}
	}
}

// classifyAndQuarantine records the incident receipt in the journal domain
// (independently durable), quarantines the smallest proved dependency
// closure, and notifies the operator. Latencies are measured from
// classification.
func (m *Monitor) classifyAndQuarantine(ctx context.Context, scope, class string, reports []MemberReport, detail string, classified time.Time) {
	var coords []string
	for _, rep := range reports {
		if rep.State != StatePresent && rep.State != StatePending {
			coords = append(coords, fmt.Sprintf("%s/%s:%s@%s", rep.Tenant, rep.Turn, rep.Slot, rep.VersionID))
		}
	}
	if coords == nil {
		coords = []string{}
	}
	receipt := &IncidentReceipt{
		ID:            fmt.Sprintf("inc-%d-%s", time.Now().UnixNano(), class),
		Class:         class,
		Scope:         scope,
		Generation:    m.generationValue(),
		Coordinates:   coords,
		LastVerified:  m.lastCompleteValue(),
		FirstDetected: classified.UTC(),
		Deadlines:     "incident+quarantine<=5s;notify<=10s;stall<=60s (synthetic budgets)",
		Obligations:   []string{"freeze affected deletion/release", "preserve suspect material", "operator clearance required"},
		Quarantined:   true,
	}
	rec, err := m.journal.Append(JournalRecord{Kind: "incident", Epoch: 1, Incident: receipt})
	if err != nil {
		m.metrics.add("incident_receipt_failures", 1)
	} else if aerr := advanceFrontierBound(ctx, m.rec.ledger, m.journal, rec); aerr != nil {
		// Best-effort: the incident receipt is already independently
		// durable; a failed advance only weakens future staleness
		// detection (counted, never silently ignored).
		m.metrics.add("continuity_frontier_advance_failures", 1)
	}
	incidentDurable := time.Now()
	m.metrics.observe("incident_durable_ms", incidentDurable.Sub(classified))
	m.mu.Lock()
	m.quarantine[scope] = receipt.ID
	m.mu.Unlock()
	m.metrics.add("incidents", 1)
	m.metrics.add("incidents_"+class, 1)
	// Operator notification within the budget thereafter.
	notif := map[string]any{
		"incident":   receipt.ID,
		"class":      class,
		"scope":      scope,
		"detail":     detail,
		"notifiedAt": time.Now().UTC().Format(time.RFC3339Nano),
	}
	body, _ := json.Marshal(notif)
	m.notifyMu.Lock()
	if err := appendFileSync(m.notifications, body); err != nil {
		m.metrics.add("notification_failures", 1)
	}
	m.notifyMu.Unlock()
	notified := time.Now()
	m.metrics.observe("notification_ms", notified.Sub(incidentDurable))
}

func appendFileSync(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(body, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func (m *Monitor) generationValue() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generation
}

func (m *Monitor) lastCompleteValue() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastComplete
}

// Quarantined reports whether a scope is under containment (operation
// refusal boundary).
func (m *Monitor) Quarantined(scope string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.quarantine[scope]; ok {
		return true
	}
	if _, ok := m.quarantine["deployment"]; ok {
		return true
	}
	// Turn-level quarantine contains the tenant only through explicit
	// tenant scope; record groups are the smallest closure.
	tenant, _, ok := splitScope(scope)
	if ok {
		if _, ok := m.quarantine[tenant]; ok {
			return true
		}
	}
	return false
}

// Clear authorizes incident clearance: only after VERIFIED REPAIR (the
// scope verified in an independently complete generation AFTER the
// incident's first detection), with an operator identity and durable
// reason. Timeout, new signature or one healthy read never clears.
func (m *Monitor) Clear(ctx context.Context, scope, operator, reason string) error {
	if operator == "" || reason == "" {
		return errors.New("clearance requires an authorized operator and a durable reason")
	}
	m.mu.Lock()
	id, ok := m.quarantine[scope]
	delete(m.quarantine, scope)
	verified := m.lastVerified[scope]
	m.stalledReported = false
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("no incident quarantining scope %s", scope)
	}
	// Verified repair: the scope must have been verified complete in an
	// independently complete generation after the incident was detected.
	if incident, detected := m.incidentDetected(ctx, id); detected {
		if verified.IsZero() || !verified.After(incident.FirstDetected) {
			m.mu.Lock()
			m.quarantine[scope] = id
			m.mu.Unlock()
			return fmt.Errorf("clearance refused for %s: verified repair not established (last verified %v, incident detected %v)", scope, verified, incident.FirstDetected)
		}
	}
	receipt := &IncidentReceipt{
		ID:            id,
		Class:         "cleared",
		Scope:         scope,
		ClearedBy:     operator,
		ClearedReason: reason,
		Quarantined:   false,
	}
	rec, err := m.journal.Append(JournalRecord{Kind: "incident", Epoch: 1, Incident: receipt})
	if err != nil {
		return err
	}
	if aerr := advanceFrontierBound(ctx, m.rec.ledger, m.journal, rec); aerr != nil {
		m.metrics.add("continuity_frontier_advance_failures", 1)
	}
	m.metrics.add("incidents_cleared", 1)
	return nil
}

// incidentDetected loads the durable receipt for an incident ID from the
// journal (the authority for incident custody).
func (m *Monitor) incidentDetected(ctx context.Context, id string) (IncidentReceipt, bool) {
	if m.journal == nil {
		return IncidentReceipt{}, false
	}
	records, err := m.journal.Records()
	if err != nil {
		return IncidentReceipt{}, false
	}
	for _, rec := range records {
		if rec.Kind == "incident" && rec.Incident != nil && rec.Incident.ID == id {
			return *rec.Incident, true
		}
	}
	return IncidentReceipt{}, false
}

// Notifications returns the recorded operator notifications.
func (m *Monitor) Notifications() ([]map[string]any, error) {
	data, err := os.ReadFile(m.notifications)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []map[string]any
	for _, line := range splitLines(data) {
		if len(line) == 0 {
			continue
		}
		var n map[string]any
		if err := json.Unmarshal(line, &n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}
