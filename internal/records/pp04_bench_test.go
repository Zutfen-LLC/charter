//go:build pp04bench

// PP04 retained-storage scalability harness (investigation tooling, issue #27).
//
// NOT part of normal CI: it needs the pp04bench build tag. It drives the REAL
// RetentionBackend, Recorder and records Service over either the in-memory
// fenceMem transport (deterministic call accounting) or a pinned native
// SeaweedFS over loopback. Synthetic data only. Results are appended to
// $PP04_OUT as JSON lines. See docs/pp04-retained-storage-investigation.md.
package records_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ---------------------------------------------------------------- transport

type pp04Inner interface {
	Bucket() string
	Create(context.Context, string, []byte, time.Time) (string, error)
	Read(context.Context, string, string) (s3transport.Version, error)
	Versions(context.Context, string) ([]s3transport.Ref, error)
	records.RecordsStorage
}

// nativeInner: the serving (runtime) credential for evidence I/O, a separate
// records-scoped credential for legal hold / delete / head, as in production.
type nativeInner struct{ rt, adm *s3transport.Client }

func (n nativeInner) Bucket() string { return n.rt.Bucket() }
func (n nativeInner) Create(c context.Context, k string, b []byte, u time.Time) (string, error) {
	return n.rt.Create(c, k, b, u)
}
func (n nativeInner) Read(c context.Context, k, v string) (s3transport.Version, error) {
	return n.rt.Read(c, k, v)
}
func (n nativeInner) Versions(c context.Context, p string) ([]s3transport.Ref, error) {
	return n.rt.Versions(c, p)
}
func (n nativeInner) LegalHold(c context.Context, k, v string) (string, error) {
	return n.adm.LegalHold(c, k, v)
}
func (n nativeInner) SetLegalHold(c context.Context, k, v string, on bool) error {
	return n.adm.SetLegalHold(c, k, v, on)
}
func (n nativeInner) DeleteVersion(c context.Context, k, v string) error {
	return n.adm.DeleteVersion(c, k, v)
}
func (n nativeInner) Head(c context.Context, k, v string) error { return n.adm.Head(c, k, v) }

type counters struct {
	lists, nsLists, listRefs, reads, readBytes, creates, createBytes atomic.Int64
	listNs, readNs, createNs                                         atomic.Int64
	other                                                            atomic.Int64
}
type snap map[string]int64

func (c *counters) snap() snap {
	return snap{"list_calls": c.lists.Load(), "namespace_scans": c.nsLists.Load(), "list_refs": c.listRefs.Load(), "reads": c.reads.Load(), "read_bytes": c.readBytes.Load(),
		"puts": c.creates.Load(), "put_bytes": c.createBytes.Load(), "list_ms": c.listNs.Load() / 1e6, "read_ms": c.readNs.Load() / 1e6,
		"put_ms": c.createNs.Load() / 1e6, "other_calls": c.other.Load()}
}
func (a snap) sub(b snap) snap {
	o := snap{}
	for k, v := range a {
		o[k] = v - b[k]
	}
	return o
}

// countStore wraps any inner transport; optional fault hooks do not alter the
// production code under test, only what the transport observes.
type countStore struct {
	in pp04Inner
	c  counters
	// fault hooks (nil in benchmarks)
	failVersions func(prefix string) error
	failRead     func(key, id string) error
}

func (s *countStore) Bucket() string { return s.in.Bucket() }
func (s *countStore) Create(ctx context.Context, k string, b []byte, u time.Time) (string, error) {
	t := time.Now()
	id, err := s.in.Create(ctx, k, b, u)
	s.c.creates.Add(1)
	s.c.createBytes.Add(int64(len(b)))
	s.c.createNs.Add(int64(time.Since(t)))
	return id, err
}
func (s *countStore) Read(ctx context.Context, k, id string) (s3transport.Version, error) {
	if s.failRead != nil {
		if err := s.failRead(k, id); err != nil {
			return s3transport.Version{}, err
		}
	}
	t := time.Now()
	v, err := s.in.Read(ctx, k, id)
	s.c.reads.Add(1)
	s.c.readBytes.Add(int64(len(v.Data)))
	s.c.readNs.Add(int64(time.Since(t)))
	return v, err
}
func (s *countStore) Versions(ctx context.Context, p string) ([]s3transport.Ref, error) {
	if s.failVersions != nil {
		if err := s.failVersions(p); err != nil {
			return nil, err
		}
	}
	t := time.Now()
	r, err := s.in.Versions(ctx, p)
	s.c.lists.Add(1)
	if strings.HasSuffix(p, "/") {
		s.c.nsLists.Add(1) // prefix scan of a namespace (tenant/deployment/turn), not an exact-key list
	}
	s.c.listRefs.Add(int64(len(r)))
	s.c.listNs.Add(int64(time.Since(t)))
	return r, err
}
func (s *countStore) LegalHold(c context.Context, k, v string) (string, error) {
	s.c.other.Add(1)
	return s.in.LegalHold(c, k, v)
}
func (s *countStore) SetLegalHold(c context.Context, k, v string, on bool) error {
	s.c.other.Add(1)
	return s.in.SetLegalHold(c, k, v, on)
}
func (s *countStore) DeleteVersion(c context.Context, k, v string) error {
	s.c.other.Add(1)
	return s.in.DeleteVersion(c, k, v)
}
func (s *countStore) Head(c context.Context, k, v string) error {
	s.c.other.Add(1)
	return s.in.Head(c, k, v)
}

// ------------------------------------------------------------------ fixture

type tenantFx struct {
	id, name  string
	users     []string
	projects  []string
	matters   []string
	reqs      []evidence.Request
	turnIDs   []string
	logicalMu sync.Mutex
}

type bench struct {
	t     *testing.T
	pool  *pgxpool.Pool
	st    *store.Store
	svc   *records.Service
	be    *evidence.RetentionBackend
	rec   *evidence.Recorder
	cs    *countStore
	out   *os.File
	mode  string
	pay   string
	dep   string
	seq   atomic.Int64
	carol string
	pg    string
	pubK  ed25519.PublicKey
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func newBench(t *testing.T, inner pp04Inner, retainFor time.Duration, minRetention time.Time) *bench {
	t.Helper()
	ctx := context.Background()
	pool := testdb.New(t)
	st := &store.Store{DB: pool}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := (evidence.PG{DB: pool}).AcquireFence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fence.Release)
	cs := &countStore{in: inner}
	dep := "pp04" + strconv.FormatInt(time.Now().UnixNano()%1e9, 36)
	be, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: cs, Deployment: dep, Bucket: cs.Bucket(), TrustedCommitKey: pub,
		Signer: priv, Fence: fence, RetainFor: retainFor, MinimumRetention: minRetention})
	if err != nil {
		t.Fatal(err)
	}
	outPath := envOr("PP04_OUT", os.DevNull)
	f, err := os.OpenFile(outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	b := &bench{pubK: pub, t: t, pool: pool, st: st, be: be, cs: cs, out: f, mode: envOr("PP04_STORE", "fake"), pay: envOr("PP04_PAYLOAD", "small"), dep: dep}
	b.svc = &records.Service{Store: &records.Store{DB: pool}, Backend: be, Storage: cs, Retained: true, Logf: func(string, ...any) {}}
	// Production wiring (cmd/charter/main.go) leaves EvidenceTimeout at its
	// default; PP04_EVIDENCE_TIMEOUT exists only to measure what recovery and
	// writes WOULD cost if that bound were raised (a labelled what-if).
	var evTimeout time.Duration
	if v := os.Getenv("PP04_EVIDENCE_TIMEOUT"); v != "" {
		evTimeout, _ = time.ParseDuration(v)
	}
	b.rec = &evidence.Recorder{Fence: fence, Backend: be, Lifecycle: b.svc, EvidenceTimeout: evTimeout, Logf: func(string, ...any) {},
		Policy: func(context.Context, evidence.Request) (evidence.Decision, error) {
			return evidence.Decision{Allow: true, PolicyVersion: "policy", ReserveUnits: 3, Destination: evidence.Destination{Provider: "mock", EndpointID: "local", ModelID: "model"}}, nil
		}}
	return b
}

func (b *bench) must(s string, err error) string {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
	return s
}

func (b *bench) tenant(name string, users, projects int) *tenantFx {
	ctx := context.Background()
	fx := &tenantFx{name: name}
	fx.id = b.must(b.st.CreateTenant(ctx, issuer, "tid-"+name, name))
	for p := 0; p < projects; p++ {
		pid := b.must(b.st.CreateProject(ctx, fx.id, fmt.Sprintf("P%d", p)))
		var matter string
		if err := b.pool.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, pid).Scan(&matter); err != nil {
			b.t.Fatal(err)
		}
		fx.projects, fx.matters = append(fx.projects, pid), append(fx.matters, matter)
	}
	for u := 0; u < users; u++ {
		uid := b.must(b.st.CreateUser(ctx, fx.id, fmt.Sprintf("sub-%s-%d", name, u), fmt.Sprintf("u%d", u)))
		fx.users = append(fx.users, uid)
		for _, pid := range fx.projects {
			if err := b.st.SeedMember(ctx, fx.id, pid, uid); err != nil {
				b.t.Fatal(err)
			}
		}
	}
	return fx
}

// payload sizes: small = ~1 KB in / 1 KB out / 1 source of 1 KB;
// moderate = 16 KB in / 24 KB out / 3 sources of 32 KB (shared per project,
// so cross-turn content deduplication is exercised).
func (b *bench) request(fx *tenantFx, i int) (evidence.Request, int) {
	p, u := i%len(fx.projects), (i/len(fx.projects))%len(fx.users)
	in, outN, srcN, srcs := 512, 1024, 1024, 1
	if b.pay == "moderate" {
		in, outN, srcN, srcs = 16384, 24576, 32768, 3
	}
	fill := func(n int, tag string) []byte {
		x := []byte(strings.Repeat(tag+"|", n/len(tag)+2))
		return x[:n]
	}
	var sources []evidence.Source
	logical := in + outN
	for s := 0; s < srcs; s++ {
		tag := fmt.Sprintf("shared-p%d-s%d", p, s)
		if os.Getenv("PP04_SHARE_ACROSS_PROJECTS") == "1" {
			tag = fmt.Sprintf("shared-all-s%d", s) // identical bytes in every project: cross-matter shared versions
		}
		sources = append(sources, evidence.Source{ID: fmt.Sprintf("src-%d", s), Version: 1, Bytes: fill(srcN, tag)})
		logical += srcN
	}
	n := b.seq.Add(1)
	r := evidence.Request{TenantID: fx.id, ProjectID: fx.projects[p], MatterID: fx.matters[p], CustodianID: fx.users[u],
		IdempotencyKey: fmt.Sprintf("k-%d", n), RequestID: fmt.Sprintf("r-%d", n),
		Input: fill(in, fmt.Sprintf("input-%d", n)), Sources: sources}
	return r, logical + outN - outN // logical bytes submitted (+output counted by caller)
}

func (b *bench) outputFor(r evidence.Request) []byte {
	n := 1024
	if b.pay == "moderate" {
		n = 24576
	}
	x := []byte(strings.Repeat("out-"+r.IdempotencyKey+"|", n/8+2))
	return x[:n]
}

func (b *bench) process(ctx context.Context, r evidence.Request) (evidence.Result, error) {
	out := b.outputFor(r)
	call := func(context.Context, []byte) (evidence.ModelOutcome, error) {
		return evidence.ModelOutcome{Accepted: true, Complete: true, Output: out}, nil
	}
	return b.rec.Process(ctx, r, call, func(context.Context) error { return nil })
}

// ------------------------------------------------------------------ output

func (b *bench) emit(rec map[string]any) {
	rec["store"], rec["payload"], rec["ts"] = b.mode, b.pay, time.Now().UTC().Format(time.RFC3339)
	rec["evidence_timeout"] = envOr("PP04_EVIDENCE_TIMEOUT", "default(5s)")
	raw, _ := json.Marshal(rec)
	_, _ = b.out.Write(append(raw, '\n'))
	b.t.Log(string(raw))
}

func pct(ds []time.Duration, p float64) float64 {
	if len(ds) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := int(float64(len(s)-1)*p + 0.5)
	return float64(s[i].Microseconds()) / 1000
}

func cpuMs() float64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec*1000+int64(ru.Utime.Usec)/1000) + float64(ru.Stime.Sec*1000+int64(ru.Stime.Usec)/1000)
}

// procCPU sums utime+stime (clock ticks) of processes whose comm has the prefix.
func procCPU(prefix string) (ticks, rssKB int64) {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err != nil || !strings.HasPrefix(strings.TrimSpace(string(comm)), prefix) {
			continue
		}
		st, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(st)
		f := strings.Fields(s[strings.LastIndex(s, ")")+2:])
		if len(f) > 21 {
			u, _ := strconv.ParseInt(f[11], 10, 64)
			k, _ := strconv.ParseInt(f[12], 10, 64)
			rss, _ := strconv.ParseInt(f[21], 10, 64)
			ticks += u + k
			rssKB += rss * 4
		}
	}
	return
}

// op times fn k times and emits one aggregate record with call-count deltas.
func (b *bench) op(name string, n int, k int, fn func(i int) error, extra map[string]any) {
	b.t.Helper()
	var ds []time.Duration
	errs := 0
	var firstErr string
	before := b.cs.c.snap()
	c0 := cpuMs()
	pg0, _ := procCPU("postgres")
	wd0, _ := procCPU("weed")
	for i := 0; i < k; i++ {
		t := time.Now()
		if err := fn(i); err != nil {
			errs++
			if firstErr == "" {
				firstErr = err.Error()
			}
		}
		ds = append(ds, time.Since(t))
	}
	d := b.cs.c.snap().sub(before)
	pg1, rss := procCPU("postgres")
	wd1, wrss := procCPU("weed")
	rec := map[string]any{"scenario": name, "history_turns": n, "samples": k, "p50_ms": pct(ds, .5), "p95_ms": pct(ds, .95), "max_ms": pct(ds, 1), "errors": errs,
		"per_op": map[string]float64{}, "client_cpu_ms_per_op": (cpuMs() - c0) / float64(k),
		"pg_cpu_ticks": pg1 - pg0, "weed_cpu_ticks": wd1 - wd0, "pg_rss_kb": rss, "weed_rss_kb": wrss}
	for key, v := range d {
		rec["per_op"].(map[string]float64)[key] = float64(v) / float64(k)
	}
	if firstErr != "" {
		rec["first_error"] = firstErr
	}
	for k2, v := range extra {
		rec[k2] = v
	}
	b.emit(rec)
}

// grow admits+completes turns until fx has `to` turns, recording per-window
// latency and call counts (the marginal cost of one more turn at that history).
func (b *bench) grow(fx *tenantFx, to int, window int) {
	for len(fx.reqs) < to {
		start := len(fx.reqs)
		var ds []time.Duration
		before := b.cs.c.snap()
		for len(fx.reqs) < to && len(fx.reqs)-start < window {
			r, _ := b.request(fx, len(fx.reqs))
			t := time.Now()
			res, err := b.process(context.Background(), r)
			ds = append(ds, time.Since(t))
			if err != nil || len(res.Output) == 0 {
				b.t.Fatalf("seed turn %d failed: %v", len(fx.reqs), err)
			}
			fx.reqs, fx.turnIDs = append(fx.reqs, r), append(fx.turnIDs, res.TurnID)
		}
		d := b.cs.c.snap().sub(before)
		rec := map[string]any{"scenario": "turn_admit_complete", "tenant_history_start": start, "tenant_history_end": len(fx.reqs), "samples": len(ds),
			"p50_ms": pct(ds, .5), "p95_ms": pct(ds, .95), "per_op": map[string]float64{}}
		for k, v := range d {
			rec["per_op"].(map[string]float64)[k] = float64(v) / float64(len(ds))
		}
		b.emit(rec)
	}
}

// checkpoint measures every read-side / lifecycle primitive at the current
// history of fx without growing it materially.
func (b *bench) checkpoint(fx *tenantFx, doHold bool) {
	ctx := context.Background()
	n := len(fx.reqs)
	old, newest := fx.turnIDs[0], fx.turnIDs[n-1]
	pick := func(i int) string {
		if i%2 == 0 {
			return old
		}
		return newest
	}
	b.op("replay_identical", n, 5, func(i int) error {
		r := fx.reqs[0]
		if i%2 == 1 {
			r = fx.reqs[n-1]
		}
		res, err := b.rec.Process(ctx, r, func(context.Context, []byte) (evidence.ModelOutcome, error) {
			return evidence.ModelOutcome{}, fmt.Errorf("replay must not dispatch")
		}, func(context.Context) error { return nil })
		if err == nil && !res.Replayed {
			return fmt.Errorf("not a replay")
		}
		return err
	}, nil)
	b.op("load_turn", n, 5, func(i int) error { _, err := b.be.Load(ctx, fx.id, pick(i)); return err }, nil)
	b.op("verify_turn", n, 5, func(i int) error {
		es, err := b.be.Load(ctx, fx.id, pick(i))
		if err != nil {
			return err
		}
		return b.be.VerifyRetainedTurn(ctx, fx.id, pick(i), es)
	}, nil)
	b.op("export_load_objects", n, 3, func(i int) error {
		es, err := b.be.Load(ctx, fx.id, pick(i))
		if err != nil {
			return err
		}
		_, err = b.be.LoadRetainedObjects(ctx, fx.id, pick(i), es)
		return err
	}, nil)
	b.op("inventory_tenant", n, 3, func(int) error { _, err := b.be.InventoryTurns(ctx, fx.id); return err }, nil)
	b.op("turn_version_refs_strict", n, 3, func(i int) error { _, err := b.be.TurnVersionRefs(ctx, fx.id, pick(i)); return err }, nil)
	b.op("turn_disposal_refs", n, 3, func(i int) error { _, err := b.be.TurnDisposalRefs(ctx, fx.id, pick(i)); return err }, nil)
	b.op("turn_namespace_refs", n, 3, func(i int) error { _, err := b.be.TurnNamespaceRefs(ctx, fx.id, pick(i)); return err }, nil)
	b.op("startup_recovery", n, 1, func(int) error {
		c, err := b.rec.Recover(ctx, time.Time{})
		if c != 0 {
			return fmt.Errorf("recovered %d unexpected open turns", c)
		}
		return err
	}, nil)
	if doHold {
		carol := b.carolPrincipal(fx)
		perMatter := n / len(fx.matters)
		var holdID string
		b.op("hold_place_matter", n, 1, func(int) error {
			h, err := b.svc.Place(ctx, carol, records.Scope{MatterID: fx.matters[0]}, "pp04 bench hold", fmt.Sprintf("hold-%d", n))
			if err != nil {
				return err
			}
			holdID = h.ID
			return nil
		}, map[string]any{"matter_turns": perMatter})
		b.op("hold_release_matter", n, 1, func(int) error {
			_, err := b.svc.Release(ctx, carol, holdID, "pp04 bench release")
			return err
		}, map[string]any{"matter_turns": perMatter})
	}
}

func (b *bench) carolPrincipal(fx *tenantFx) store.Principal {
	if b.carol == "" {
		ctx := context.Background()
		id := b.must(b.st.CreateUser(ctx, fx.id, "sub-carol-"+fx.id, "carol"))
		if err := b.st.SeedRole(ctx, fx.id, id, store.RoleRecordsOfficer); err != nil {
			b.t.Fatal(err)
		}
		b.carol = id
	}
	p, err := b.st.Resolve(context.Background(), issuer, "tid-"+fx.name, "sub-carol-"+fx.id)
	if err != nil {
		b.t.Fatal(err)
	}
	return p
}

// concurrent runs c clients, each processing `per` new turns, round-robin over
// the given tenants, and records wall throughput and latency distribution.
func (b *bench) concurrent(name string, fxs []*tenantFx, c, per int) {
	var mu sync.Mutex
	var ds []time.Duration
	errs := 0
	var wg sync.WaitGroup
	before := b.cs.c.snap()
	stop := make(chan struct{})
	var lockWaiters, samples atomic.Int64
	go func() { // sample PostgreSQL lock waiters while the load runs
		for {
			select {
			case <-stop:
				return
			case <-time.After(25 * time.Millisecond):
				var n int64
				if err := b.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database()`).Scan(&n); err == nil {
					lockWaiters.Add(n)
					samples.Add(1)
				}
			}
		}
	}()
	start := time.Now()
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			fx := fxs[w%len(fxs)]
			for i := 0; i < per; i++ {
				fx.logicalMu.Lock()
				r, _ := b.request(fx, len(fx.reqs)+w*1000+i)
				fx.logicalMu.Unlock()
				t := time.Now()
				res, err := b.process(context.Background(), r)
				d := time.Since(t)
				mu.Lock()
				ds = append(ds, d)
				if err != nil || len(res.Output) == 0 {
					errs++
				} else {
					fx.logicalMu.Lock()
					fx.reqs, fx.turnIDs = append(fx.reqs, r), append(fx.turnIDs, res.TurnID)
					fx.logicalMu.Unlock()
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	wall := time.Since(start)
	close(stop)
	d := b.cs.c.snap().sub(before)
	rec := map[string]any{"scenario": name, "clients": c, "tenants": len(fxs), "turns": c * per, "wall_s": wall.Seconds(), "turns_per_s": float64(c*per) / wall.Seconds(),
		"p50_ms": pct(ds, .5), "p95_ms": pct(ds, .95), "errors": errs, "pg_lock_waiter_avg": float64(lockWaiters.Load()) / float64(max(samples.Load(), 1)),
		"history_after": len(fxs[0].reqs), "totals": d}
	b.emit(rec)
}

// ------------------------------------------------------------------- setup

func newInner(t *testing.T) (pp04Inner, time.Duration, time.Time) {
	t.Helper()
	if envOr("PP04_STORE", "fake") != "native" {
		return newFenceMem(), time.Hour, time.Now().Add(-time.Minute)
	}
	mk := func(ak, sk string) *s3transport.Client {
		c, err := s3transport.New(s3transport.Config{Endpoint: os.Getenv("PP04_S3_ENDPOINT"), Region: "us-east-1", Bucket: os.Getenv("PP04_S3_BUCKET"),
			AccessKeyID: ak, SecretAccessKey: sk, UseBucketDefault: true})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return nativeInner{rt: mk(os.Getenv("PP04_S3_RT_ACCESS"), os.Getenv("PP04_S3_RT_SECRET")), adm: mk(os.Getenv("PP04_S3_ADM_ACCESS"), os.Getenv("PP04_S3_ADM_SECRET"))},
		time.Hour, time.Now().Add(time.Hour)
}

func tiers() []int {
	var out []int
	for _, s := range strings.Split(envOr("PP04_TIERS", "10,100"), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
			out = append(out, n)
		}
	}
	return out
}

// TestPP04HistoryScaling grows ONE tenant through the requested tiers and
// measures marginal turn cost plus every read-side/lifecycle primitive.
func TestPP04HistoryScaling(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	fx := b.tenant("hist", 4, 2)
	holdMax, _ := strconv.Atoi(envOr("PP04_HOLD_MAX", "100"))
	for _, n := range tiers() {
		b.grow(fx, n, max(n/10, 5))
		b.checkpoint(fx, n <= holdMax)
	}
}

// TestPP04Concurrency measures 1/4/16 concurrent clients at a fixed modest
// history, one tenant versus one tenant per client.
func TestPP04Concurrency(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	base, _ := strconv.Atoi(envOr("PP04_CONC_HISTORY", "100"))
	per, _ := strconv.Atoi(envOr("PP04_CONC_TURNS", "8"))
	shared := b.tenant("conc", 16, 2)
	b.grow(shared, base, base)
	for _, c := range []int{1, 4, 16} {
		b.concurrent("concurrent_same_tenant", []*tenantFx{shared}, c, per)
	}
	var many []*tenantFx
	for i := 0; i < 16; i++ {
		fx := b.tenant(fmt.Sprintf("ind%d", i), 2, 1)
		b.grow(fx, 10, 10)
		many = append(many, fx)
	}
	for _, c := range []int{1, 4, 16} {
		b.concurrent("concurrent_independent_tenants", many, c, per)
	}
	// Concurrent readers do not take the writer fence.
	ctx := context.Background()
	for _, c := range []int{1, 4, 16} {
		var wg sync.WaitGroup
		var mu sync.Mutex
		var ds []time.Duration
		start := time.Now()
		for w := 0; w < c; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < per; i++ {
					t0 := time.Now()
					es, err := b.be.Load(ctx, shared.id, shared.turnIDs[i%len(shared.turnIDs)])
					if err == nil {
						err = b.be.VerifyRetainedTurn(ctx, shared.id, shared.turnIDs[i%len(shared.turnIDs)], es)
					}
					mu.Lock()
					ds = append(ds, time.Since(t0))
					mu.Unlock()
					if err != nil {
						t.Error(err)
					}
				}
			}()
		}
		wg.Wait()
		b.emit(map[string]any{"scenario": "concurrent_readers_verify", "clients": c, "history": len(shared.reqs), "p50_ms": pct(ds, .5), "p95_ms": pct(ds, .95), "reads_per_s": float64(c*per) / time.Since(start).Seconds()})
	}
}

// TestPP04DeploymentRecovery spreads D turns over many small tenants and
// measures startup recovery (deployment-wide) against the same D in one tenant.
func TestPP04DeploymentRecovery(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	per, _ := strconv.Atoi(envOr("PP04_TENANT_TURNS", "25"))
	var fxs []*tenantFx
	total := 0
	for _, d := range tiers() {
		for total < d {
			fx := b.tenant(fmt.Sprintf("dep%d", len(fxs)), 2, 1)
			b.grow(fx, per, per)
			fxs = append(fxs, fx)
			total += per
		}
		b.op("startup_recovery_multitenant", total, 1, func(int) error {
			_, err := b.rec.Recover(context.Background(), time.Time{})
			return err
		}, map[string]any{"tenants": len(fxs), "turns_per_tenant": per})
		fx := fxs[len(fxs)-1]
		b.op("append_cost_in_small_tenant", total, 1, func(int) error {
			r, _ := b.request(fx, len(fx.reqs))
			_, err := b.process(context.Background(), r)
			return err
		}, map[string]any{"tenant_history": len(fx.reqs)})
	}
}

// ------------------------------------------------------ ceiling / failures

// fill PUTs n synthetic content-addressed object versions under the tenant's
// data/objects/ namespace (ignored by serving reads, counted by every
// listing): the same kind of version growth real turns produce.
func (b *bench) fill(tenant string, from, n, workers int) (errs int64) {
	var wg sync.WaitGroup
	var next atomic.Int64
	next.Store(int64(from))
	var bad atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= from+n {
					return
				}
				d := evidence.SHA256([]byte(fmt.Sprintf("pp04-filler-%d", i)))
				key := "charter/v1/" + b.dep + "/" + tenant + "/data/objects/" + d
				if _, err := b.cs.in.Create(context.Background(), key, []byte(fmt.Sprintf("pp04-filler-%d", i)), time.Now().Add(time.Hour)); err != nil {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	return bad.Load()
}

func (b *bench) listLen(prefix string) (int, time.Duration, error) {
	t := time.Now()
	r, err := b.cs.in.Versions(context.Background(), prefix)
	return len(r), time.Since(t), err
}

// TestPP04ListingCeiling grows one tenant's version namespace with filler
// versions to and past the transport's listing ceiling, and records what
// serving, appending, admission and startup recovery do at each point.
func TestPP04ListingCeiling(t *testing.T) {
	if envOr("PP04_STORE", "fake") != "native" {
		t.Skip("ceiling test targets the real transport")
	}
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	ctx := context.Background()
	a, o := b.tenant("ceila", 2, 1), b.tenant("ceilb", 2, 1)
	b.grow(a, 5, 5)
	b.grow(o, 5, 5)
	prefA := "charter/v1/" + b.dep + "/" + a.id + "/"
	filled := 0
	for _, target := range []int{5000, 25000, 60000, 99000} {
		cur, _, err := b.listLen(prefA)
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		bad := b.fill(a.id, filled, target-cur, 32)
		filled += target - cur
		cur, lat, err := b.listLen(prefA)
		b.emit(map[string]any{"scenario": "ceiling_fill", "tenant_refs": cur, "fill_s": time.Since(t0).Seconds(), "fill_errors": bad, "list_ms": float64(lat.Microseconds()) / 1000, "list_err": fmt.Sprint(err)})
		b.op("ceiling_load_turn", cur, 3, func(int) error { _, err := b.be.Load(ctx, a.id, a.turnIDs[0]); return err }, map[string]any{"tenant_refs": cur})
		b.op("ceiling_new_turn", cur, 1, func(int) error {
			r, _ := b.request(a, len(a.reqs))
			res, err := b.process(ctx, r)
			if err == nil {
				a.reqs, a.turnIDs = append(a.reqs, r), append(a.turnIDs, res.TurnID)
			}
			return err
		}, map[string]any{"tenant_refs": cur})
		b.op("ceiling_startup_recovery", cur, 1, func(int) error { _, err := b.rec.Recover(ctx, time.Time{}); return err }, map[string]any{"deployment_refs_approx": cur})
	}
	// Cross the ceiling (100,000 references).
	cur, _, _ := b.listLen(prefA)
	b.fill(a.id, filled, 100100-cur, 32)
	cur, lat, lerr := b.listLen(prefA)
	b.emit(map[string]any{"scenario": "ceiling_crossed_listing", "tenant_refs_listed_ok": cur, "list_ms": float64(lat.Microseconds()) / 1000, "list_err": fmt.Sprint(lerr)})
	var calls atomic.Int32
	r, _ := b.request(a, len(a.reqs))
	res, perr := b.rec.Process(ctx, r, func(context.Context, []byte) (evidence.ModelOutcome, error) {
		calls.Add(1)
		return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("x")}, nil
	}, func(context.Context) error { return nil })
	_, lerr2 := b.be.Load(ctx, a.id, a.turnIDs[0])
	_, ierr := b.be.InventoryTurns(ctx, a.id)
	rn, rerr := b.rec.Recover(ctx, time.Time{})
	// A different tenant still serves while the ceilinged tenant does not.
	ro, _ := b.request(o, len(o.reqs))
	ores, oerr := b.process(ctx, ro)
	b.emit(map[string]any{"scenario": "ceiling_crossed_behavior",
		"new_turn_err": fmt.Sprint(perr), "new_turn_output_bytes": len(res.Output), "model_calls": calls.Load(),
		"load_err": fmt.Sprint(lerr2), "inventory_err": fmt.Sprint(ierr), "recover_n": rn, "recover_err": fmt.Sprint(rerr),
		"other_tenant_ok": oerr == nil && len(ores.Output) > 0, "other_tenant_err": fmt.Sprint(oerr)})
}

// TestPP04FailClosed injects transport faults (fake store) and records that
// every failure is explicit: no output, no dispatch, no truncated acceptance.
func TestPP04FailClosed(t *testing.T) {
	m := newFenceMem()
	b := newBench(t, m, time.Hour, time.Now().Add(-time.Minute))
	ctx := context.Background()
	fx := b.tenant("fc", 2, 1)
	b.grow(fx, 20, 20)
	tp := "charter/v1/" + b.dep + "/" + fx.id + "/"
	rec := func(name string, kv map[string]any) { kv["scenario"] = name; b.emit(kv) }

	// 1. Storage listing timeout after admission, before dispatch.
	var calls atomic.Int32
	call := func(context.Context, []byte) (evidence.ModelOutcome, error) {
		calls.Add(1)
		return evidence.ModelOutcome{Accepted: true, Complete: true, Output: []byte("out")}, nil
	}
	b.cs.failVersions = func(p string) error {
		if p == tp {
			return fmt.Errorf("injected listing timeout")
		}
		return nil
	}
	r, _ := b.request(fx, 99)
	res, err := b.rec.Process(ctx, r, call, func(context.Context) error { return nil })
	b.cs.failVersions = nil
	rec("fault_list_timeout_during_turn", map[string]any{"err": fmt.Sprint(err), "output_bytes": len(res.Output), "model_calls": calls.Load()})
	n, rerr := b.rec.Recover(ctx, time.Time{})
	known := map[string]bool{}
	for _, id := range fx.turnIDs {
		known[id] = true
	}
	ids, _ := b.be.InventoryTurns(ctx, fx.id)
	var es []evidence.Event
	var lerr error
	for _, id := range ids {
		if !known[id.TurnID] {
			es, lerr = b.be.Load(ctx, fx.id, id.TurnID)
		}
	}
	last := ""
	if len(es) > 0 {
		last, _ = es[len(es)-1]["type"].(string)
	}
	rec("fault_then_recovery", map[string]any{"recovered_open": n, "recover_err": fmt.Sprint(rerr), "load_err": fmt.Sprint(lerr), "events_on_interrupted_turn": len(es), "last_event": last, "model_calls_after": calls.Load()})

	// 2. A listed exact version has vanished (event data object absent).
	var dataKey string
	m.mu.Lock()
	for k := range m.objects {
		if strings.HasPrefix(k, tp+"data/events/"+fx.turnIDs[3]+"/") {
			dataKey = k
		}
	}
	m.mu.Unlock()
	m.mu.Lock()
	for id := range m.objects[dataKey] {
		m.deleted[dataKey+"|"+id] = true
	}
	m.mu.Unlock()
	_, lerr = b.be.Load(ctx, fx.id, fx.turnIDs[3])
	verr := b.be.VerifyRetainedTurn(ctx, fx.id, fx.turnIDs[3], nil)
	_, rerr = b.rec.Recover(ctx, time.Time{})
	_, perr := b.rec.Process(ctx, fx.reqs[3], func(context.Context, []byte) (evidence.ModelOutcome, error) {
		calls.Add(1)
		return evidence.ModelOutcome{}, nil
	}, func(context.Context) error { return nil })
	rec("fault_missing_exact_version", map[string]any{"load_err": fmt.Sprint(lerr), "verify_err": fmt.Sprint(verr), "recover_err": fmt.Sprint(rerr), "replay_err": fmt.Sprint(perr), "model_calls_after": calls.Load()})

	// 3. Transport silently omits the highest event slot of a turn from the
	// LISTING (a transport that lies, not one that errors). Documents the
	// trust placed in listing completeness; the real client rejects malformed
	// pages, but a complete-looking short listing is indistinguishable.
	tid := fx.turnIDs[5]
	top := tp + "events/" + tid + "/"
	b.cs.failVersions = nil
	full, _ := b.be.Load(ctx, fx.id, tid)
	short := &dropStore{pp04Inner: m, drop: top + strconv.Itoa(len(full)-1)}
	view, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: short, Deployment: b.dep, Bucket: m.Bucket(), TrustedCommitKey: b.pub(), MinimumRetention: time.Now().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	es, serr := view.Load(ctx, fx.id, tid)
	rec("transport_lies_omits_last_slot", map[string]any{"true_events": len(full), "returned_events": len(es), "err": fmt.Sprint(serr)})
}

type dropStore struct {
	pp04Inner
	drop string
}

func (d *dropStore) Versions(ctx context.Context, p string) ([]s3transport.Ref, error) {
	r, err := d.pp04Inner.Versions(ctx, p)
	out := r[:0:0]
	for _, x := range r {
		if x.Key != d.drop {
			out = append(out, x)
		}
	}
	return out, err
}

// TestPP04DispositionAndHoldRace measures disposition cost (fake storage) and
// concurrent hold placement versus new admissions.
func TestPP04DispositionAndHoldRace(t *testing.T) {
	pay := envOr("PP04_PAYLOAD", "moderate")
	t.Setenv("PP04_PAYLOAD", pay)
	m := newFenceMem()
	b := newBench(t, m, time.Hour, time.Now().Add(-time.Minute))
	ctx := context.Background()
	fx := b.tenant("disp", 3, 2)
	n, _ := strconv.Atoi(envOr("PP04_DISP_TURNS", "60"))
	b.grow(fx, n, n)
	carol := b.carolPrincipal(fx)
	erin := b.must(b.st.CreateUser(ctx, fx.id, "sub-erin-"+fx.id, "erin"))
	if err := b.st.SeedRole(ctx, fx.id, erin, store.RoleRecordsOfficer); err != nil {
		t.Fatal(err)
	}
	erinP, err := b.st.Resolve(ctx, issuer, "tid-"+fx.name, "sub-erin-"+fx.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.svc.Store.SetPolicy(ctx, carol, 1, 0); err != nil {
		t.Fatal(err)
	}
	// Hold matter 0 (half the turns); the other matter is disposable.
	b.op("disp_hold_place", n, 1, func(int) error {
		_, err := b.svc.Place(ctx, carol, records.Scope{MatterID: fx.matters[0]}, "bench", "disp-hold")
		return err
	}, nil)
	time.Sleep(1300 * time.Millisecond)
	marked := 0
	b.op("disp_sweep", n, 1, func(int) error { var err error; marked, err = b.svc.Sweep(ctx, carol); return err }, nil)
	b.emit(map[string]any{"scenario": "disp_sweep_marked", "marked": marked})
	items, err := b.svc.Store.Items(ctx, carol)
	if err != nil {
		t.Fatal(err)
	}
	before := 0
	m.mu.Lock()
	for _, vs := range m.objects {
		before += len(vs)
	}
	m.mu.Unlock()
	disposed, held := 0, 0
	var ds []time.Duration
	c0 := b.cs.c.snap()
	for _, it := range items {
		if it.State != records.ItemDisposalPending {
			held++
			continue
		}
		t0 := time.Now()
		out, err := b.svc.Store.BeginPurge(ctx, erinP, it.TurnID, func(c context.Context, _ pgx.Tx, turnID string) (bool, error) {
			return b.svc.VersionPresent(c, fx.id, turnID), nil
		})
		if err != nil || out != "purging" {
			continue
		}
		if _, _, err := b.svc.FinishPurge(ctx, nil, it.TurnID); err == nil {
			disposed++
		}
		ds = append(ds, time.Since(t0))
	}
	after := 0
	m.mu.Lock()
	for k, vs := range m.objects {
		for id := range vs {
			if !m.deleted[k+"|"+id] {
				after++
			}
		}
	}
	m.mu.Unlock()
	d := b.cs.c.snap().sub(c0)
	b.emit(map[string]any{"scenario": "disp_purge_unheld_turns", "history_turns": n, "disposed": disposed, "not_disposed_or_held": held, "versions_before": before, "versions_after": after,
		"p50_ms": pct(ds, .5), "p95_ms": pct(ds, .95), "per_turn": map[string]float64{"list_calls": float64(d["list_calls"]) / float64(max(len(ds), 1)), "reads": float64(d["reads"]) / float64(max(len(ds), 1)), "other_calls": float64(d["other_calls"]) / float64(max(len(ds), 1))}})
}

// TestPP04HoldRace: concurrent new admissions during hold placement.
func TestPP04HoldRace(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	ctx := context.Background()
	fx := b.tenant("race", 3, 1)
	b.grow(fx, 40, 40)
	carol := b.carolPrincipal(fx)
	var wg sync.WaitGroup
	var placeErr error
	var placeD time.Duration
	var mu sync.Mutex
	var ds []time.Duration
	errs := 0
	t0 := time.Now()
	wg.Add(1)
	go func() {
		defer wg.Done()
		s := time.Now()
		_, placeErr = b.svc.Place(ctx, carol, records.Scope{MatterID: fx.matters[0]}, "race", "race-hold")
		placeD = time.Since(s)
	}()
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				r, _ := b.request(fx, 1000+w*10+i)
				s := time.Now()
				res, err := b.process(ctx, r)
				mu.Lock()
				ds = append(ds, time.Since(s))
				if err != nil || len(res.Output) == 0 {
					errs++
				} else {
					fx.reqs, fx.turnIDs = append(fx.reqs, r), append(fx.turnIDs, res.TurnID)
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	// Every turn of the matter must now be fully protected, including those
	// admitted while the hold was being placed.
	unprotected, checked := 0, 0
	for _, id := range fx.turnIDs {
		refs, err := b.be.TurnVersionRefs(ctx, fx.id, id)
		if err != nil {
			unprotected++
			continue
		}
		for _, r := range refs {
			s, err := b.cs.in.LegalHold(ctx, r.Key, r.Version)
			checked++
			if err != nil || s != "ON" {
				unprotected++
			}
		}
	}
	b.emit(map[string]any{"scenario": "hold_race_place_vs_admit", "history": len(fx.reqs), "place_err": fmt.Sprint(placeErr), "place_ms": float64(placeD.Milliseconds()),
		"admissions": len(ds), "admission_errors": errs, "admission_p50_ms": pct(ds, .5), "admission_p95_ms": pct(ds, .95),
		"versions_checked": checked, "versions_unprotected_in_matter0_or_unrelated": unprotected, "wall_s": time.Since(t0).Seconds()})
}

func (b *bench) pub() ed25519.PublicKey { return b.pubK }

// TestPP04ExportReadback measures the exact-version export read-back path
// (which never lists) next to the scan-based reference resolution that feeds
// the export snapshot.
func TestPP04ExportReadback(t *testing.T) {
	in, rf, min := newInner(t)
	b := newBench(t, in, rf, min)
	ctx := context.Background()
	fx := b.tenant("exp", 4, 2)
	for _, n := range tiers() {
		b.grow(fx, n, max(n/5, 5))
		pick := func(i int) int {
			if i%2 == 0 {
				return 0
			}
			return len(fx.turnIDs) - 1
		}
		b.op("export_snapshot_refs_per_turn", n, 4, func(i int) error { _, err := b.be.TurnDisposalRefs(ctx, fx.id, fx.turnIDs[pick(i)]); return err }, nil)
		b.op("export_readback_exact_per_turn", n, 4, func(i int) error {
			j := pick(i)
			refs, err := b.be.TurnDisposalRefs(ctx, fx.id, fx.turnIDs[j])
			if err != nil {
				return err
			}
			before := b.cs.c.snap()
			_, err = b.be.LoadExportReadback(ctx, fx.id, fx.reqs[j].ProjectID, fx.turnIDs[j], refs)
			_ = before
			return err
		}, map[string]any{"note": "includes the TurnDisposalRefs call used to obtain refs"})
	}
}

// TestPP04PurgeBlocksCapture measures how long a disposal's shared-reference
// scan (which runs while holding the tenant protection lock) delays new
// captures in the SAME tenant versus a DIFFERENT tenant. Fake storage only:
// native COMPLIANCE retention refuses the deletes a purge ends with.
func TestPP04PurgeBlocksCapture(t *testing.T) {
	m := newFenceMem()
	b := newBench(t, m, time.Hour, time.Now().Add(-time.Minute))
	ctx := context.Background()
	n, _ := strconv.Atoi(envOr("PP04_DISP_TURNS", "60"))
	fx := b.tenant("pb", 3, 2)
	other := b.tenant("pbother", 2, 1)
	b.grow(fx, n, n)
	b.grow(other, 5, 5)
	carol := b.carolPrincipal(fx)
	erin := b.must(b.st.CreateUser(ctx, fx.id, "sub-erin-"+fx.id, "erin"))
	if err := b.st.SeedRole(ctx, fx.id, erin, store.RoleRecordsOfficer); err != nil {
		t.Fatal(err)
	}
	erinP, err := b.st.Resolve(ctx, issuer, "tid-"+fx.name, "sub-erin-"+fx.id)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.svc.Store.SetPolicy(ctx, carol, 1, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1300 * time.Millisecond)
	if _, err := b.svc.Sweep(ctx, carol); err != nil {
		t.Fatal(err)
	}
	items, err := b.svc.Store.Items(ctx, carol)
	if err != nil {
		t.Fatal(err)
	}
	var victim string
	for _, it := range items {
		if it.State == records.ItemDisposalPending {
			victim = it.TurnID
			break
		}
	}
	if victim == "" {
		t.Fatal("no disposable turn")
	}
	failures := []string{}
	timed := func(f *tenantFx, i int) float64 {
		r, _ := b.request(f, 5000+i)
		s := time.Now()
		if res, err := b.process(ctx, r); err != nil || len(res.Output) == 0 {
			failures = append(failures, fmt.Sprintf("capture %d: %v (output bytes %d)", i, err, len(res.Output)))
		}
		return float64(time.Since(s).Microseconds()) / 1000
	}
	base := []float64{timed(fx, 1), timed(fx, 2), timed(other, 3)}
	if out, err := b.svc.Store.BeginPurge(ctx, erinP, victim, func(c context.Context, _ pgx.Tx, turnID string) (bool, error) {
		return b.svc.VersionPresent(c, fx.id, turnID), nil
	}); err != nil || out != "purging" {
		t.Fatalf("begin purge: %v %s", err, out)
	}
	done := make(chan float64, 1)
	go func() {
		s := time.Now()
		_, _, _ = b.svc.FinishPurge(ctx, nil, victim)
		done <- float64(time.Since(s).Microseconds()) / 1000
	}()
	time.Sleep(150 * time.Millisecond) // let the purge take the protection lock
	same := timed(fx, 10)
	diff := timed(other, 11)
	purge := <-done
	b.emit(map[string]any{"scenario": "purge_blocks_capture", "history_turns": n, "baseline_capture_ms": base, "purge_ms": purge,
		"same_tenant_capture_during_purge_ms": same, "other_tenant_capture_during_purge_ms": diff, "capture_failures": failures})
}
