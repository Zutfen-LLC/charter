//go:build pp09feas

package evidence

import (
	"context"
	"errors"
	"math"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// ---- statistics (future measurements) -------------------------------------
//
// Convention: nearest-rank, value at ceil(p*n) (1-based) of the sorted sample;
// this never understates an upper-tail observation, unlike the historical
// floor(p*(n-1)) used by the first PP09 run (see docs/pp09-native-feasibility.md
// §12; the historical JSONL is preserved unchanged). Every record keeps its
// individual observations so any other estimator can be recomputed. Tail
// grades: p95 needs n>=20 and p99 n>=100 to be distinguishable from the max;
// smaller samples are descriptive only and are labelled so.

func nearestRank(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return math.NaN()
	}
	k := int(math.Ceil(p * float64(len(sorted))))
	if k < 1 {
		k = 1
	}
	if k > len(sorted) {
		k = len(sorted)
	}
	return sorted[k-1]
}

func obsMs(d []time.Duration) []float64 {
	out := make([]float64, len(d))
	for i, x := range d {
		out[i] = float64(x) / 1e6
	}
	return out
}

func pcts(d []time.Duration) map[string]any {
	if len(d) == 0 {
		return nil
	}
	o := obsMs(d)
	s := append([]float64(nil), o...)
	sort.Float64s(s)
	grade := "descriptive-only (n<20: p95/p99 are not tail estimates)"
	switch {
	case len(s) >= 100:
		grade = "p99-estimable (n>=100)"
	case len(s) >= 20:
		grade = "p95-estimable (n>=20); p99 descriptive"
	}
	return map[string]any{"n": len(s), "convention": "nearest-rank ceil(p*n)", "tail_grade": grade,
		"min_ms": s[0], "p50_ms": nearestRank(s, .5), "p95_ms": nearestRank(s, .95), "p99_ms": nearestRank(s, .99), "max_ms": s[len(s)-1], "obs_ms": o}
}

// ---- explicit deadline arms ------------------------------------------------

// PP09_DEADLINE (a Go duration, e.g. 5s) bounds every measured operation from
// its arrival. Unset means an uncapped DIAGNOSTIC measurement, labelled as such.
func opDeadline() time.Duration {
	d, _ := time.ParseDuration(os.Getenv("PP09_DEADLINE"))
	return d
}
func deadlineLabel() string {
	if d := opDeadline(); d > 0 {
		return "bounded:" + d.String()
	}
	return "uncapped-diagnostic"
}
func opCtx(parent context.Context) (context.Context, context.CancelFunc) {
	if d := opDeadline(); d > 0 {
		return context.WithTimeout(parent, d)
	}
	return context.WithCancel(parent)
}

// needNative fails (not skips) when a native campaign was explicitly requested.
func needNative(t *testing.T) {
	t.Helper()
	if os.Getenv("PP09_PRIV") != "" {
		return
	}
	if os.Getenv("PP09_REQUIRE_NATIVE") == "1" {
		t.Fatal("PP09_REQUIRE_NATIVE=1 but PP09_PRIV is not set in this process environment: refusing to skip")
	}
	t.Skip("PP09_PRIV not set (native phases not requested)")
}

// ---- attempt accounting and conservative timeout classification ------------

// classifyOp decides an operation's outcome from state captured BEFORE the
// operation context is cancelled. The production transport (s3transport clean)
// reduces SDK errors, including context deadline expiry, to a generic error, so
// errors.Is(err, context.DeadlineExceeded) alone misses real timeouts. Rule: if
// the operation context's deadline had expired when the call returned (ctxErr),
// or the error itself carries deadline identity, the outcome is "timeout" even
// when err is nil (a late success cannot count as a within-deadline success,
// matching lockedWrite withholding success after ctx expiry) or generic.
// Conservative consequence: a genuinely unrelated failure that happens to
// return after the deadline is also classed as a timeout. Parent cancellation
// is not a deadline; a non-nil cancellation error stays an "error".
func classifyOp(ctxErr, err error) string {
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case err != nil:
		return "error"
	}
	return "ok"
}

type attempt struct {
	Outcome string // ok | timeout | error
	Dur     time.Duration
}

type attemptObservation struct {
	Outcome   string  `json:"outcome"`
	ElapsedMS float64 `json:"elapsed_ms"`
}

func outcomesOf(a []attempt) map[string]int {
	m := map[string]int{}
	for _, x := range a {
		m[x.Outcome]++
	}
	return m
}

// measureAttempts runs fn up to n times, each under opCtx (PP09_DEADLINE) and
// records EVERY attempt with its elapsed time. Timeouts are recorded and the
// cell continues; an unrelated error is recorded and ends the cell, returned as
// fatal only after the attempt is in the returned slice so the caller can emit
// the cell before failing.
func measureAttempts(parent context.Context, n int, fn func(context.Context) error) ([]attempt, error) {
	var out []attempt
	for i := 0; i < n; i++ {
		ctx, cancel := opCtx(parent)
		t0 := time.Now()
		err := fn(ctx)
		ctxErr := ctx.Err() // captured before cancel() overwrites it with context.Canceled
		d := time.Since(t0)
		cancel()
		o := classifyOp(ctxErr, err)
		out = append(out, attempt{o, d})
		if o == "error" {
			return out, err
		}
	}
	return out, nil
}

// ---- contention model --------------------------------------------------------

// ctxMutex is a context-aware exclusive lock: waiting consumes the caller's
// deadline, as the production reference fence and Fence.lease waits do.
type ctxMutex struct{ ch chan struct{} }

func newCtxMutex() *ctxMutex { return &ctxMutex{ch: make(chan struct{}, 1)} }
func (m *ctxMutex) lock(ctx context.Context) error {
	select {
	case m.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (m *ctxMutex) unlock() { <-m.ch }

type contOp struct {
	Wait, Svc, Total time.Duration
	Outcome          string // ok | timeout_waiting_for_lock | timeout_in_service | error
}
type contResult struct {
	Ops         []contOp
	Wall        time.Duration
	Held        map[string]time.Duration // measured time each lock was actually held
	MaxInFlight int64
}

// runContention: each submitter issues perSub operations serially against the
// lock named by lockOf(sub). deadline>0 starts at arrival (before lock wait).
// Every attempt is recorded, including failures.
func runContention(submitters, perSub int, lockOf func(int) string, op func(context.Context, int) error, deadline time.Duration) contResult {
	var mu sync.Mutex
	locks := map[string]*ctxMutex{}
	get := func(n string) *ctxMutex {
		mu.Lock()
		defer mu.Unlock()
		if locks[n] == nil {
			locks[n] = newCtxMutex()
		}
		return locks[n]
	}
	res := contResult{Held: map[string]time.Duration{}}
	var inflight, maxIn atomic.Int64
	t0 := time.Now()
	var wg sync.WaitGroup
	for s := 0; s < submitters; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			name := lockOf(s)
			for k := 0; k < perSub; k++ {
				arrive := time.Now()
				n := inflight.Add(1)
				for {
					m := maxIn.Load()
					if n <= m || maxIn.CompareAndSwap(m, n) {
						break
					}
				}
				ctx, cancel := context.Background(), context.CancelFunc(func() {})
				if deadline > 0 {
					ctx, cancel = context.WithTimeout(ctx, deadline)
				}
				o := contOp{Outcome: "ok"}
				lk := get(name)
				if err := lk.lock(ctx); err != nil {
					o.Outcome = "timeout_waiting_for_lock"
					o.Wait = time.Since(arrive)
				} else {
					got := time.Now()
					o.Wait = got.Sub(arrive)
					err = op(ctx, s)
					done := time.Now()
					ctxErr := ctx.Err() // before cancel(): see classifyOp
					lk.unlock()
					o.Svc = done.Sub(got)
					switch classifyOp(ctxErr, err) {
					case "timeout":
						o.Outcome = "timeout_in_service"
					case "error":
						o.Outcome = "error"
					}
					mu.Lock()
					res.Held[name] += o.Svc
					mu.Unlock()
				}
				cancel()
				o.Total = time.Since(arrive)
				inflight.Add(-1)
				mu.Lock()
				res.Ops = append(res.Ops, o)
				mu.Unlock()
			}
		}(s)
	}
	wg.Wait()
	res.Wall, res.MaxInFlight = time.Since(t0), maxIn.Load()
	return res
}

// record summarises ALL attempts (failures included) and the ok-only subset,
// with outcome counts and measured per-lock occupancy (held time / wall time).
func (r contResult) record() map[string]any {
	var w, sv, tot, okTot []time.Duration
	counts := map[string]int{}
	log := make([]attemptObservation, 0, len(r.Ops))
	for _, o := range r.Ops {
		counts[o.Outcome]++
		log = append(log, attemptObservation{o.Outcome, ms(o.Total)})
		w, tot = append(w, o.Wait), append(tot, o.Total)
		if o.Outcome != "timeout_waiting_for_lock" {
			sv = append(sv, o.Svc)
		}
		if o.Outcome == "ok" {
			okTot = append(okTot, o.Total)
		}
	}
	occ := map[string]float64{}
	var maxOcc float64
	for k, h := range r.Held {
		occ[k] = float64(h) / float64(r.Wall)
		maxOcc = math.Max(maxOcc, occ[k])
	}
	return map[string]any{"attempts": len(r.Ops), "outcomes": counts, "attempt_log": log, "wall_ms": float64(r.Wall) / 1e6,
		"service_all_started": pcts(sv), "lock_wait_all": pcts(w), "arrival_to_end_all_attempts": pcts(tot), "arrival_to_response_ok_only": pcts(okTot),
		"lock_occupancy_fraction": occ, "max_lock_occupancy_fraction": maxOcc, "max_in_flight_incl_queued": r.MaxInFlight}
}

// ---- cheap deterministic tests ------------------------------------------------

func TestPP09NearestRankPercentiles(t *testing.T) {
	ms := func(n ...int) []time.Duration {
		var d []time.Duration
		for _, x := range n {
			d = append(d, time.Duration(x)*time.Millisecond)
		}
		return d
	}
	// n=6 (as in the historical ladder): floor(p*(n-1)) would give index 4 (p95) i.e. the 5th value.
	p := pcts(ms(10, 20, 30, 40, 50, 1000))
	if p["p50_ms"].(float64) != 30 || p["p95_ms"].(float64) != 1000 || p["max_ms"].(float64) != 1000 || p["n"].(int) != 6 {
		t.Fatalf("small sample: %v", p)
	}
	if g := p["tail_grade"].(string); g[:11] != "descriptive" {
		t.Fatalf("grade %q", g)
	}
	var d []time.Duration
	for i := 1; i <= 100; i++ {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	p = pcts(d)
	if p["p50_ms"].(float64) != 50 || p["p95_ms"].(float64) != 95 || p["p99_ms"].(float64) != 99 || p["max_ms"].(float64) != 100 {
		t.Fatalf("n=100: %v", p)
	}
	if p["tail_grade"].(string) != "p99-estimable (n>=100)" || len(p["obs_ms"].([]float64)) != 100 {
		t.Fatalf("grade/obs: %v", p["tail_grade"])
	}
	if p = pcts(ms(7)); p["p50_ms"].(float64) != 7 || p["p99_ms"].(float64) != 7 {
		t.Fatalf("n=1: %v", p)
	}
	if pcts(nil) != nil {
		t.Fatal("empty sample must yield nil")
	}
	if nearestRank([]float64{1, 2, 3, 4}, 0.5) != 2 || nearestRank([]float64{1, 2, 3, 4}, 0.75) != 3 || nearestRank([]float64{1, 2, 3, 4}, 0.01) != 1 {
		t.Fatal("nearest-rank boundary")
	}
}

// A blocked store must surface the caller's deadline through the census and
// exact reads, never as a partial success or absence.
func TestPP09DeadlinePropagatesThroughR1(t *testing.T) {
	ctx := context.Background()
	b, mem, _, _ := recoveryFixture(t, false, true)
	s := &blockingStore{scStore: &scStore{retainedMemory: mem}, block: "read"}
	b.store = s
	c, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	es, _, err := b.r1Read(c, s, "tenant", "turn", r1Opts{Workers: 2, Limits: censusLimits{PageSize: 10, MaxPages: 10, MaxRefs: 100}})
	if len(es) != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > time.Second {
		t.Fatalf("read block: entries=%d err=%v after %v", len(es), err, time.Since(t0))
	}
	s.block = "list"
	c2, cancel2 := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel2()
	if es, _, err := b.r1Read(c2, s, "tenant", "turn", r1Opts{Workers: 2, Limits: censusLimits{PageSize: 10, MaxPages: 10, MaxRefs: 100}}); len(es) != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("list block: entries=%d err=%v", len(es), err)
	}
}

type blockingStore struct {
	*scStore
	block string
}

func (b *blockingStore) Read(ctx context.Context, k, id string) (v3 s3transport.Version, err error) {
	if b.block == "read" {
		<-ctx.Done()
		return s3transport.Version{}, ctx.Err()
	}
	return b.scStore.Read(ctx, k, id)
}
func (b *blockingStore) Page(ctx context.Context, p, km, vm string, max int) (listPage, error) {
	if b.block == "list" {
		<-ctx.Done()
		return listPage{}, ctx.Err()
	}
	return b.scStore.Page(ctx, p, km, vm, max)
}

// Waiting for the (modelled) lock consumes the deadline; timeouts are recorded
// as outcomes and measured occupancy is real, not a constant.
func TestPP09ContentionRecordsTimeoutsAndOccupancy(t *testing.T) {
	op := func(ctx context.Context, _ int) error {
		select {
		case <-time.After(30 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	res := runContention(4, 1, func(int) string { return "one-tenant" }, op, 70*time.Millisecond)
	counts := map[string]int{}
	for _, o := range res.Ops {
		counts[o.Outcome]++
	}
	if len(res.Ops) != 4 || counts["ok"] < 1 || counts["timeout_waiting_for_lock"]+counts["timeout_in_service"] < 1 || counts["ok"]+counts["timeout_waiting_for_lock"]+counts["timeout_in_service"] != 4 {
		t.Fatalf("outcomes not recorded for every attempt: %v", counts)
	}
	rec := res.record()
	if rec["attempts"].(int) != 4 || rec["max_lock_occupancy_fraction"].(float64) <= 0.3 || rec["max_lock_occupancy_fraction"].(float64) > 1.0001 {
		t.Fatalf("occupancy not measured: %v", rec["max_lock_occupancy_fraction"])
	}
	// uncapped diagnostic: nothing may time out
	res = runContention(3, 1, func(int) string { return "x" }, op, 0)
	for _, o := range res.Ops {
		if o.Outcome != "ok" {
			t.Fatalf("uncapped arm produced %s", o.Outcome)
		}
	}
	// different locks do not serialise each other
	res = runContention(3, 1, func(i int) string { return string(rune('a' + i)) }, op, 0)
	if res.Wall > 80*time.Millisecond {
		t.Fatalf("independent locks serialised: %v", res.Wall)
	}
}
