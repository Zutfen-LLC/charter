//go:build pp09proto

package pp09proto

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Metrics is the bounded measurement collector for the prototype. Observed
// measurements are reported separately from any projection; nothing here is
// a production SLO.
type Metrics struct {
	mu      sync.Mutex
	counts  map[string]int64
	samples map[string][]float64
	labels  map[string]string
}

// NewMetrics returns an empty collector.
func NewMetrics() *Metrics {
	return &Metrics{counts: map[string]int64{}, samples: map[string][]float64{}, labels: map[string]string{}}
}

// add increments a counter.
func (m *Metrics) add(name string, n int64) {
	m.mu.Lock()
	m.counts[name] += n
	m.mu.Unlock()
}

// set assigns a label value (string measurements).
func (m *Metrics) set(name, value string) {
	m.mu.Lock()
	m.labels[name] = value
	m.mu.Unlock()
}

// observe records a duration in milliseconds.
func (m *Metrics) observe(name string, d time.Duration) {
	m.observeRaw(name, float64(d.Microseconds())/1000.0)
}

// observeRaw records a numeric sample.
func (m *Metrics) observeRaw(name string, v float64) {
	m.mu.Lock()
	if len(m.samples[name]) < 4096 {
		m.samples[name] = append(m.samples[name], v)
	}
	m.mu.Unlock()
}

// samplesOf returns a copy of one sample series.
func (m *Metrics) samplesOf(name string) []float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]float64(nil), m.samples[name]...)
}

// snapshotCounter returns the current value of a counter.
func (m *Metrics) snapshotCounter(name string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.counts[name]
}

// snapshot returns a deep copy of the current measurements.
func (m *Metrics) snapshot() (counts map[string]int64, samples map[string][]float64, labels map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	counts, samples, labels = map[string]int64{}, map[string][]float64{}, map[string]string{}
	for k, v := range m.counts {
		counts[k] = v
	}
	for k, v := range m.samples {
		samples[k] = append([]float64(nil), v...)
	}
	for k, v := range m.labels {
		labels[k] = v
	}
	return
}

// writeJSON persists the current measurements as JSON at path.
func (m *Metrics) writeJSON(path string) error {
	counts, samples, labels := m.snapshot()
	type out struct {
		Counts  map[string]int64     `json:"counts"`
		Samples map[string][]float64 `json:"samples_ms"`
		Labels  map[string]string    `json:"labels"`
	}
	b, err := json.MarshalIndent(out{counts, samples, labels}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
