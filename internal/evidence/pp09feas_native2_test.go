//go:build pp09feas

package evidence

import (
	"context"
	"fmt"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// r1Recover models Stage A startup recovery at R1: per tenant one admission
// census with exact verification, one bounded events/ traversal grouped by
// turn (orphan/malformed slot discovery), then chain verification per turn with
// bounded workers. Read-only. Not a replacement for the existing recovery
// classification, which is not re-implemented here.
func (b *RetentionBackend) r1Recover(ctx context.Context, pg pager, tenants []string, o r1Opts) (turns int, err error) {
	for _, tenant := range tenants {
		var st r1Stats
		adm, err := b.r1Admissions(ctx, pg, tenant, o, &st)
		if err != nil {
			return turns, err
		}
		byTurn := map[string]retainedEntry{}
		for _, a := range adm {
			if _, dup := byTurn[a.commit.Turn]; dup {
				return turns, ErrConflict
			}
			byTurn[a.commit.Turn] = a
		}
		root := b.prefix + tenant + "/events/"
		refs, _, err := census(ctx, pg, root, o.Limits)
		if err != nil {
			return turns, err
		}
		slots := map[string][]s3Ref{}
		for _, r := range refs {
			p := strings.Split(strings.TrimPrefix(r.Key, root), "/")
			if len(p) != 2 {
				return turns, ErrConflict
			}
			if _, ok := byTurn[p[0]]; !ok {
				return turns, ErrConflict // orphan slot-turn root
			}
			slots[p[0]] = append(slots[p[0]], r)
		}
		list := make([]retainedEntry, 0, len(byTurn))
		for _, a := range byTurn {
			list = append(list, a)
		}
		var next atomic.Int64
		var wg sync.WaitGroup
		var mu sync.Mutex
		var first error
		w := o.Workers
		if w < 1 {
			w = 1
		}
		for i := 0; i < w; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					n := int(next.Add(1)) - 1
					if n >= len(list) {
						return
					}
					a := list[n]
					if _, err := b.turnFrom(ctx, a, slots[a.commit.Turn]); err != nil {
						mu.Lock()
						if first == nil {
							first = err
						}
						mu.Unlock()
						return
					}
				}
			}()
		}
		wg.Wait()
		if first != nil {
			return turns, first
		}
		turns += len(list)
	}
	return turns, nil
}

func cpuMsSelf() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec*1000+int64(ru.Utime.Usec)/1000) + float64(ru.Stime.Sec*1000+int64(ru.Stime.Usec)/1000)
}

func weedCPU() (ticks, rssKB int64) {
	raw, _ := os.ReadFile(os.Getenv("PP09_PRIV") + "/weed.pid")
	var pid int
	fmt.Sscan(string(raw), &pid)
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, 0
	}
	s := string(st)
	f := strings.Fields(s[strings.LastIndex(s, ")")+2:])
	var u, k, rss int64
	fmt.Sscan(f[11], &u)
	fmt.Sscan(f[12], &k)
	fmt.Sscan(f[21], &rss)
	return u + k, rss * 4
}

// TestPP09NativePhases runs optional measurement phases (PP09_PHASE=a,b,...).
func TestPP09NativePhases(t *testing.T) {
	if os.Getenv("PP09_PRIV") == "" {
		t.Skip("PP09_PRIV not set")
	}
	e := newNenv(t)
	ctx := context.Background()
	phases := map[string]bool{}
	for _, p := range strings.Split(os.Getenv("PP09_PHASE"), ",") {
		phases[p] = true
	}
	lim := censusLimits{PageSize: 1000, MaxPages: 1000, MaxRefs: 80000}
	hot := "hot"
	xt := []string{"c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7"}

	if phases["tenants"] { // 8 tenants x 500 complete turns = 4,000 deployment-wide, cross-tenant case
		for _, tn := range xt {
			d := e.seedRange(t, tn, "t", 0, 500, true, 16)
			e.emit(map[string]any{"kind": "seed", "tenant": tn, "to": 500, "fixture": "complete", "wall_ms": ms(d)})
		}
	}
	if phases["mid"] { // threshold-locating tiers in separate tenants
		for _, n := range []int{1500, 2500} {
			tn := fmt.Sprintf("m%d", n)
			d := e.seedRange(t, tn, "t", 0, n, true, 16)
			e.emit(map[string]any{"kind": "seed", "tenant": tn, "to": n, "fixture": "complete", "wall_ms": ms(d)})
			for _, w := range []int{8, 16} {
				var walls []time.Duration
				for r := 0; r < 6; r++ {
					ents, st, err := e.b.r1Read(ctx, e.pg, tn, fmt.Sprintf("t%06d", n/2), r1Opts{Workers: w, Limits: lim})
					if err != nil || len(ents) != 2 {
						t.Fatal(err)
					}
					walls = append(walls, st.TotalDur)
				}
				e.emit(map[string]any{"kind": "r1", "tenant": tn, "tier": n, "turns": n, "workers": w, "reps": 6, "total": pcts(walls), "fixture": "complete(4 refs/turn)", "phase": "mid"})
			}
		}
	}
	if phases["filler"] { // physical-version filler under data/objects/: not signed, never read by R1
		n := envInt("PP09_FILLER", 90000)
		until := time.Now().Add(48 * time.Hour)
		t0 := time.Now()
		var next atomic.Int64
		var wg sync.WaitGroup
		for w := 0; w < 32; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(next.Add(1)) - 1
					if i >= n {
						return
					}
					if _, err := e.m.Create(ctx, fmt.Sprintf("%s%s/data/objects/filler-%07d", e.b.prefix, hot, i), []byte("filler"), until); err != nil {
						t.Errorf("filler %d: %v", i, err)
						return
					}
				}
			}()
		}
		wg.Wait()
		e.emit(map[string]any{"kind": "seed", "tenant": hot, "fixture": "physical-version filler (unsigned, data/objects/)", "refs": n, "wall_ms": ms(time.Since(t0))})
	}
	if phases["highwater"] { // >100,000 total tenant refs: R1 unaffected, legacy oracle refused by its own cap
		all, _, err := census(ctx, e.pg, e.b.prefix+hot+"/", censusLimits{PageSize: 1000, MaxPages: 1000, MaxRefs: 400000})
		e.emit(map[string]any{"kind": "highwater_census", "tenant_refs": len(all), "err": fmt.Sprint(err)})
		_, oerr := e.b.readTurn(ctx, hot, "t002000")
		var walls []time.Duration
		for r := 0; r < 6; r++ {
			ents, st, err := e.b.r1Read(ctx, e.pg, hot, "t002000", r1Opts{Workers: 8, Limits: lim})
			if err != nil || len(ents) != 2 {
				t.Fatal(err)
			}
			walls = append(walls, st.TotalDur)
		}
		e.emit(map[string]any{"kind": "highwater", "tenant_refs": len(all), "oracle_legacy_err": fmt.Sprint(oerr), "r1_total": pcts(walls), "workers": 8})
	}
	if phases["admonly"] { // signed admission-only lower bound for the census
		have := envInt("PP09_ADMHAVE", 0)
		for _, n := range []int{4000, 8000, 10000} {
			if n > have {
				d := e.seedRange(t, "adm", "t", have, n, false, 16)
				e.emit(map[string]any{"kind": "seed", "tenant": "adm", "from": have, "to": n, "fixture": "admission-only (signed seed-0 marker, event body NOT materialised)", "wall_ms": ms(d)})
				have = n
			}
			for _, w := range []int{1, 8, 16} {
				var walls []time.Duration
				var pg int
				for r := 0; r < 4; r++ {
					var st r1Stats
					t0 := time.Now()
					adm, err := e.b.r1Admissions(ctx, e.pg, "adm", r1Opts{Workers: w, Limits: censusLimits{PageSize: 1000, MaxPages: 1000, MaxRefs: 80000}}, &st)
					if err != nil || len(adm) != n {
						t.Fatalf("adm-only census n=%d got %d err=%v", n, len(adm), err)
					}
					walls = append(walls, time.Since(t0))
					pg = st.Census.Pages
				}
				e.emit(map[string]any{"kind": "adm_only", "admissions": n, "workers": w, "total": pcts(walls), "census_pages": pg, "fixture": "admission-only"})
			}
		}
	}
	if phases["attrib"] { // where does census time go? client CPU vs weed CPU vs wall, and pure verify CPU
		var raw []byte
		refs, _, _ := census(ctx, e.pg, e.b.prefix+hot+"/admissions", lim)
		for _, r := range refs {
			v, err := e.m.Read(ctx, r.Key, r.VersionID)
			if err == nil {
				raw = v.Data
				break
			}
		}
		t0 := time.Now()
		const N = 4000
		for i := 0; i < N; i++ {
			if _, err := decodeSignedCandidate(raw, e.b.trustedKey); err != nil {
				t.Fatal(err)
			}
		}
		pure := time.Since(t0)
		c0, w0 := cpuMsSelf(), int64(0)
		w0, _ = weedCPU()
		t1 := time.Now()
		for r := 0; r < 4; r++ {
			if _, _, err := e.b.r1Read(ctx, e.pg, hot, "t002000", r1Opts{Workers: 8, Limits: lim}); err != nil {
				t.Fatal(err)
			}
		}
		wall := time.Since(t1)
		w1, rss := weedCPU()
		e.emit(map[string]any{"kind": "attrib", "tier": 4000, "pure_signature_decode_us_per_marker": float64(pure.Microseconds()) / N, "pure_verify_cpu_ms_per_4000": ms(pure),
			"wall_ms_per_op": ms(wall) / 4, "client_cpu_ms_per_op": (cpuMsSelf() - c0) / 4, "weed_cpu_ms_per_op": float64(w1-w0) * 10 / 4, "weed_rss_kb": rss, "vcpus": 4})
	}
	if phases["recovery"] {
		for _, set := range []struct {
			name    string
			tenants []string
		}{{"hot(1x4000)", []string{hot}}, {"c0-c7(8x500)", xt}} {
			for _, w := range []int{1, 8} {
				t0 := time.Now()
				n, err := e.b.r1Recover(ctx, e.pg, set.tenants, r1Opts{Workers: w, Limits: lim})
				e.emit(map[string]any{"kind": "r1_recovery", "set": set.name, "workers": w, "turns_verified": n, "err": fmt.Sprint(err), "wall_ms": ms(time.Since(t0))})
			}
		}
		t0 := time.Now()
		st, err := e.b.discoverRecovery(ctx, time.Time{}, nil)
		e.emit(map[string]any{"kind": "legacy_discoverRecovery", "states": len(st), "err": fmt.Sprint(err), "wall_ms": ms(time.Since(t0)), "note": "whole-deployment Versions, capped at 100k refs; includes listing of everything in the bucket"})
	}
	if phases["contention"] {
		type op struct{ wait, svc, total time.Duration }
		run := func(label string, submitters, perSub int, tenantOf func(i int) string, turnOf func(tn string) string, lockPerTenant bool) {
			locks := map[string]*sync.Mutex{}
			for _, tn := range append([]string{hot}, xt...) {
				locks[tn] = &sync.Mutex{}
			}
			var mu sync.Mutex
			var ops []op
			var fails atomic.Int64
			var depthMax atomic.Int64
			var waiting atomic.Int64
			t0 := time.Now()
			var wg sync.WaitGroup
			for s := 0; s < submitters; s++ {
				wg.Add(1)
				go func(s int) {
					defer wg.Done()
					tn := tenantOf(s)
					for k := 0; k < perSub; k++ {
						arrive := time.Now()
						n := waiting.Add(1)
						for {
							m := depthMax.Load()
							if n <= m || depthMax.CompareAndSwap(m, n) {
								break
							}
						}
						locks[tn].Lock() // model of the per-tenant protection lock: held for the whole census+verify
						got := time.Now()
						cctx, cancel := context.WithTimeout(ctx, 5*time.Second) // existing evidence-operation bound
						ents, _, err := e.b.r1Read(cctx, e.pg, tn, turnOf(tn), r1Opts{Workers: 8, Limits: lim})
						cancel()
						done := time.Now()
						locks[tn].Unlock()
						waiting.Add(-1)
						if err != nil || len(ents) != 2 {
							fails.Add(1)
						}
						mu.Lock()
						ops = append(ops, op{got.Sub(arrive), done.Sub(got), done.Sub(arrive)})
						mu.Unlock()
					}
				}(s)
			}
			wg.Wait()
			wall := time.Since(t0)
			var w, sv, tot []time.Duration
			for _, o := range ops {
				w, sv, tot = append(w, o.wait), append(sv, o.svc), append(tot, o.total)
			}
			e.emit(map[string]any{"kind": "contention", "label": label, "submitters": submitters, "ops": len(ops), "failures_5s_or_error": fails.Load(), "wall_ms": ms(wall), "achieved_ops_per_s": float64(len(ops)) / wall.Seconds(),
				"service": pcts(sv), "lock_wait": pcts(w), "arrival_to_response": pcts(tot), "max_in_flight_incl_queued": depthMax.Load(), "lock_occupancy_fraction_per_tenant": 0})
		}
		for _, s := range []int{1, 4, 8} {
			run(fmt.Sprintf("same-tenant hot(4000) x%d", s), s, 3, func(int) string { return hot }, func(string) string { return "t002000" }, true)
		}
		for _, s := range []int{4, 8} {
			run(fmt.Sprintf("cross-tenant 8x500 spread, %d submitters", s), s, 3, func(i int) string { return xt[i%8] }, func(string) string { return "t000250" }, true)
		}
	}
	t.Log("phases done")
}

type s3Ref = s3transport.Ref
