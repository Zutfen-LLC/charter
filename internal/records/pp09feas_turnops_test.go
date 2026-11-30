//go:build pp04bench && pp09feas

// PP09 feasibility: count, on the REAL Recorder/records/PostgreSQL/native
// SeaweedFS stack, how many tenant-wide admission censuses (whole-tenant
// Versions scans, the operation corrected R1 turns into a bounded census) one
// complete synthetic turn performs, and which backend entry point issues each.
// Small history only; the legacy exhaustive path is the code under test here.
package records_test

import (
	"context"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPP09TurnCensusCount(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	fx := b.tenant("ops", 2, 1)
	var mu sync.Mutex
	byCaller := map[string]int{}
	tenantWide, turnLevel, exact := 0, 0, 0
	b.cs.failVersions = func(prefix string) error {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(prefix, fx.id+"/"):
			tenantWide++
			pcs := make([]uintptr, 24)
			n := runtime.Callers(2, pcs)
			fr := runtime.CallersFrames(pcs[:n])
			who := ""
			for {
				f, more := fr.Next()
				if i := strings.Index(f.Function, "(*RetentionBackend)."); i >= 0 && who == "" {
					who = f.Function[i+len("(*RetentionBackend)."):]
				}
				if strings.Contains(f.Function, "records.") || strings.Contains(f.Function, "(*Recorder)") {
					who += " <- " + f.Function[strings.LastIndex(f.Function, "/")+1:]
					break
				}
				if !more {
					break
				}
			}
			byCaller[who]++
		case strings.HasSuffix(prefix, "/"):
			turnLevel++
		default:
			exact++
		}
		return nil
	}
	ctx := context.Background()
	const k = 6
	var walls []time.Duration
	s0 := b.cs.c.snap()
	for i := 0; i < k; i++ {
		r, _ := b.request(fx, i)
		t0 := time.Now()
		res, err := b.process(ctx, r)
		walls = append(walls, time.Since(t0))
		if err != nil || len(res.Output) == 0 {
			t.Fatalf("turn %d: %v", i, err)
		}
	}
	d := b.cs.c.snap().sub(s0)
	keys := make([]string, 0, len(byCaller))
	for c := range byCaller {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	callers := map[string]float64{}
	for _, c := range keys {
		callers[c] = float64(byCaller[c]) / k
	}
	b.emit(map[string]any{"scenario": "pp09_turn_census_count", "history_turns": 0, "turns": k, "tenant_wide_scans_per_turn": float64(tenantWide) / k, "turn_level_scans_per_turn": float64(turnLevel) / k,
		"exact_key_lists_per_turn": float64(exact) / k, "tenant_scan_callers_per_turn": callers, "reads_per_turn": float64(d["reads"]) / k, "puts_per_turn": float64(d["puts"]) / k,
		"list_calls_per_turn": float64(d["list_calls"]) / k, "wall_p50_ms": pct(walls, .5), "wall_p95_ms": pct(walls, .95)})
}
