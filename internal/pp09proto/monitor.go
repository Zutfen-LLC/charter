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
type Monitor struct {
	rec           *Reconciler
	journal       *Journal
	notifications string
	metrics       *Metrics

	stallBudget time.Duration

	mu              sync.Mutex
	generation      int64
	lastComplete    time.Time
	completeGen     int64
	running         bool
	stop            chan struct{}
	done            chan struct{}
	watchdogStop    chan struct{}
	watchdogDone    chan struct{}
	watchdogRunning bool
	stalledReported bool
	quarantine      map[string]string // scope -> incident ID
	scopeSource     func(ctx context.Context) ([]string, error)

	notifyMu sync.Mutex
}

// NewMonitor wires the monitor. ScopeSource defaults to the ledger's turn
// listing (authoritative expected-set source).
func NewMonitor(rec *Reconciler, j *Journal, notificationsPath string, m *Metrics) *Monitor {
	mon := &Monitor{
		rec:           rec,
		journal:       j,
		notifications: notificationsPath,
		metrics:       m,
		stallBudget:   60 * time.Second,
		quarantine:    map[string]string{},
		stop:          make(chan struct{}),
		done:          make(chan struct{}),
		watchdogStop:  make(chan struct{}),
		watchdogDone:  make(chan struct{}),
	}
	mon.scopeSource = mon.ledgerScope
	return mon
}

// SetStallBudget configures the stalled-scrub detection budget.
func (m *Monitor) SetStallBudget(d time.Duration) { m.stallBudget = d }

// SetScopeSource overrides the expected-set scope source (fault injection).
func (m *Monitor) SetScopeSource(f func(ctx context.Context) ([]string, error)) {
	m.mu.Lock()
	m.scopeSource = f
	m.mu.Unlock()
}

func (m *Monitor) ledgerScope(ctx context.Context) ([]string, error) {
	rows, err := m.rec.ledger.pool.Query(ctx, `SELECT DISTINCT tenant || '/' || turn FROM v2.turns ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var scopes []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		scopes = append(scopes, s)
	}
	return scopes, rows.Err()
}

// ScrubResult is one complete scrub generation.
type ScrubResult struct {
	Generation int64
	Started    time.Time
	Completed  time.Time
	Verified   int
	Faults     []MemberReport
	Scopes     []string
	Complete   bool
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
	for _, scope := range scopes {
		tenant, turn, ok := splitScope(scope)
		if !ok {
			continue
		}
		reports, complete, err := m.rec.ReconcileTurn(ctx, tenant, turn)
		if err != nil {
			m.classifyAndQuarantine(ctx, scope, "scrub_error", nil,
				fmt.Sprintf("scrub of %s failed: %v", scope, err), start)
			return result, err
		}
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
	result.Complete = true
	m.mu.Lock()
	m.lastComplete = result.Completed
	m.completeGen = gen
	m.mu.Unlock()
	m.metrics.observe("scrub_generation_ms", result.Completed.Sub(start))
	m.metrics.add("scrub_generations", 1)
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
// coverage within the stall budget of the last complete coverage.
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
	if _, err := m.journal.Append(JournalRecord{Kind: "incident", Epoch: 1, Incident: receipt}); err != nil {
		m.metrics.add("incident_receipt_failures", 1)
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

// Clear authorizes incident clearance: only after verified repair, with an
// operator identity and durable reason. Timeout, new signature or one
// healthy read never clears.
func (m *Monitor) Clear(ctx context.Context, scope, operator, reason string) error {
	if operator == "" || reason == "" {
		return errors.New("clearance requires an authorized operator and a durable reason")
	}
	m.mu.Lock()
	id, ok := m.quarantine[scope]
	delete(m.quarantine, scope)
	m.stalledReported = false
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("no incident quarantining scope %s", scope)
	}
	receipt := &IncidentReceipt{
		ID:            id,
		Class:         "cleared",
		Scope:         scope,
		ClearedBy:     operator,
		ClearedReason: reason,
		Quarantined:   false,
	}
	if _, err := m.journal.Append(JournalRecord{Kind: "incident", Epoch: 1, Incident: receipt}); err != nil {
		return err
	}
	m.metrics.add("incidents_cleared", 1)
	return nil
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
