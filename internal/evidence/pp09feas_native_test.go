//go:build pp09feas

package evidence

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// ---- native pager (raw ListObjectVersions) --------------------------------

type nativePager struct {
	api    *s3.Client
	bucket string
	m      *meter
}

func (n *nativePager) Page(ctx context.Context, prefix, keyM, verM string, max int) (listPage, error) {
	in := &s3.ListObjectVersionsInput{Bucket: aws.String(n.bucket), Prefix: aws.String(prefix), MaxKeys: aws.Int32(int32(max))}
	if keyM != "" {
		in.KeyMarker, in.VersionIdMarker = aws.String(keyM), aws.String(verM)
	}
	t := time.Now()
	out, err := n.api.ListObjectVersions(ctx, in)
	n.m.listNs.Add(int64(time.Since(t)))
	n.m.pages.Add(1)
	if err != nil {
		return listPage{}, err
	}
	var p listPage
	for _, v := range out.Versions {
		if v.Key == nil || v.VersionId == nil {
			return listPage{}, &s3transport.Error{Kind: "malformed listing"}
		}
		p.Refs = append(p.Refs, s3transport.Ref{Key: *v.Key, VersionID: *v.VersionId})
	}
	for _, v := range out.DeleteMarkers {
		if v.Key == nil || v.VersionId == nil {
			return listPage{}, &s3transport.Error{Kind: "malformed listing"}
		}
		p.Refs = append(p.Refs, s3transport.Ref{Key: *v.Key, VersionID: *v.VersionId, DeleteMarker: true})
	}
	sort.SliceStable(p.Refs, func(i, j int) bool { return p.Refs[i].Key < p.Refs[j].Key })
	p.Truncated, p.NextKey, p.NextVer = out.IsTruncated, out.NextKeyMarker, out.NextVersionIdMarker
	n.m.refs.Add(int64(len(p.Refs)))
	return p, nil
}

// meter counts requests/bytes at the transport boundary.
type meter struct {
	in                                          *s3transport.Client
	pages, refs, listNs                         atomic.Int64
	reads, readBytes, readNs, creates, legacyLs atomic.Int64
	lat                                         sync.Mutex
	readLat                                     []time.Duration
}

func (m *meter) Bucket() string { return m.in.Bucket() }
func (m *meter) Create(c context.Context, k string, d []byte, u time.Time) (string, error) {
	m.creates.Add(1)
	return m.in.Create(c, k, d, u)
}
func (m *meter) Read(c context.Context, k, id string) (s3transport.Version, error) {
	t := time.Now()
	v, err := m.in.Read(c, k, id)
	d := time.Since(t)
	m.reads.Add(1)
	m.readBytes.Add(int64(len(v.Data)))
	m.readNs.Add(int64(d))
	m.lat.Lock()
	m.readLat = append(m.readLat, d)
	m.lat.Unlock()
	return v, err
}
func (m *meter) Versions(c context.Context, p string) ([]s3transport.Ref, error) {
	m.legacyLs.Add(1)
	r, err := m.in.Versions(c, p)
	m.refs.Add(int64(len(r)))
	return r, err
}

type snap struct{ pages, refs, reads, bytes, creates, legacy int64 }

func (m *meter) snap() snap {
	return snap{m.pages.Load(), m.refs.Load(), m.reads.Load(), m.readBytes.Load(), m.creates.Load(), m.legacyLs.Load()}
}
func (a snap) sub(b snap) snap {
	return snap{a.pages - b.pages, a.refs - b.refs, a.reads - b.reads, a.bytes - b.bytes, a.creates - b.creates, a.legacy - b.legacy}
}

// ---- environment ---------------------------------------------------------

type nenv struct {
	b   *RetentionBackend
	m   *meter
	pg  *nativePager
	out *os.File
	mu  sync.Mutex
}

func readCred(t *testing.T, role string) (string, string) {
	raw, err := os.ReadFile(os.Getenv("PP09_PRIV") + "/" + role + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct{ Access, Secret string }
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c.Access, c.Secret
}

func newNenv(t *testing.T) *nenv {
	ak, sk := readCred(t, "runtime")
	cl, err := s3transport.New(s3transport.Config{Endpoint: "http://127.0.0.1:7481", Region: "us-east-1", Bucket: "charter-pp09-protected", AccessKeyID: ak, SecretAccessKey: sk, UseBucketDefault: true})
	if err != nil {
		t.Fatal(err)
	}
	m := &meter{in: cl}
	b, err := NewRetentionBackend(RetentionOptions{Store: m, Deployment: "pp09", Bucket: "charter-pp09-protected", TrustedCommitKey: pp09Signer().Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	api := s3.NewFromConfig(aws.Config{Region: "us-east-1", Credentials: credentials.NewStaticCredentialsProvider(ak, sk, "")}, func(o *s3.Options) {
		o.BaseEndpoint = aws.String("http://127.0.0.1:7481")
		o.UsePathStyle = true
	})
	f, err := os.OpenFile(os.Getenv("PP09_OUT"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	return &nenv{b: b, m: m, pg: &nativePager{api: api, bucket: "charter-pp09-protected", m: m}, out: f}
}

func (e *nenv) emit(rec map[string]any) {
	rec["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, _ := json.Marshal(rec)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.out.Write(append(raw, '\n'))
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		n, _ := strconv.Atoi(v)
		return n
	}
	return d
}

func vmHWMkB() int {
	raw, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "VmHWM:") {
			f := strings.Fields(l)
			n, _ := strconv.Atoi(f[1])
			return n
		}
	}
	return 0
}

// sampler tracks peak heap-in-use and goroutines while fn runs.
func sample(fn func()) (peakHeap uint64, peakG int) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > peakHeap {
				peakHeap = ms.HeapInuse
			}
			if g := runtime.NumGoroutine(); g > peakG {
				peakG = g
			}
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	fn()
	close(stop)
	<-done
	return
}

// seedRange writes complete (or admission-only) turns [from,to) in parallel.
func (e *nenv) seedRange(t *testing.T, tenant, prefix string, from, to int, complete bool, workers int) time.Duration {
	ctx := context.Background()
	until := time.Now().Add(48 * time.Hour)
	t0 := time.Now()
	var next atomic.Int64
	next.Store(int64(from))
	var wg sync.WaitGroup
	var failed atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= to {
					return
				}
				if _, err := e.b.seedTurn(ctx, e.m, tenant, "project", fmt.Sprintf("%s%06d", prefix, i), complete, until); err != nil {
					failed.Add(1)
					t.Errorf("seed %d: %v", i, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if failed.Load() > 0 {
		t.Fatal("seed failed")
	}
	return time.Since(t0)
}

func ms(d time.Duration) float64 { return float64(d) / 1e6 }

func ladderAttemptRecord(atts []attempt, reps int, fatal error, d snap) map[string]any {
	var allDur []time.Duration
	log := make([]attemptObservation, 0, len(atts))
	for _, a := range atts {
		allDur = append(allDur, a.Dur)
		log = append(log, attemptObservation{a.Outcome, ms(a.Dur)})
	}
	counts := outcomesOf(atts)
	rec := map[string]any{
		"attempts": len(atts), "attempts_requested": reps, "timeouts": counts["timeout"],
		"attempt_outcomes": counts, "attempt_log": log, "all_attempts_elapsed": pcts(allDur), "aborted_on_unrelated_error": fatal != nil,
		"stats_scope":                "total/census_list/verify/target_chain: successful operations only; transport counters and read_lat: all attempts; *_per_op divides by actual attempts",
		"http_requests_per_op_basis": "estimate: one request per page and two per exact read; failed or partial reads may differ",
	}
	if n := float64(len(atts)); n > 0 {
		rec["pages_per_op"], rec["refs_per_op"] = float64(d.pages)/n, float64(d.refs)/n
		rec["exact_reads_per_op"], rec["bytes_read_per_op"] = float64(d.reads)/n, float64(d.bytes)/n
		rec["http_requests_per_op"] = (float64(d.pages) + 2*float64(d.reads)) / n
	}
	return rec
}

// TestPP09NativeLadder: seed the hot tenant to PP09_TURNS complete turns, then
// measure the corrected R1 candidate and the exhaustive oracle.
func TestPP09NativeLadder(t *testing.T) {
	needNative(t)
	e := newNenv(t)
	ctx := context.Background()
	tenant := os.Getenv("PP09_TENANT")
	if tenant == "" {
		tenant = "hot"
	}
	have, want := envInt("PP09_HAVE", 0), envInt("PP09_TURNS", 100)
	tier := envInt("PP09_TIER", want)
	if want > have {
		d := e.seedRange(t, tenant, "t", have, want, true, envInt("PP09_SEEDW", 16))
		e.emit(map[string]any{"kind": "seed", "tenant": tenant, "from": have, "to": want, "fixture": "complete", "refs_per_turn": 4, "wall_ms": ms(d), "turns_per_s": float64(want-have) / d.Seconds()})
	}
	target := fmt.Sprintf("t%06d", want/2)
	lim := censusLimits{PageSize: envInt("PP09_PAGE", 1000), MaxPages: 1000, MaxRefs: 80000}
	reps := envInt("PP09_REPS", 8)
	// cold: first op on a fresh process/connection pool.
	for _, w := range []int{1, 2, 4, 8, 16} {
		var walls, cens, vers, tgts []time.Duration
		var last r1Stats
		var d snap
		var readLat []time.Duration
		e.m.lat.Lock()
		e.m.readLat = nil
		e.m.lat.Unlock()
		s0 := e.m.snap()
		var pending []r1Stats
		var atts []attempt
		var fatal error
		heap, g := sample(func() {
			atts, fatal = measureAttempts(ctx, reps, func(rc context.Context) error {
				ents, st, err := e.b.r1Read(rc, e.pg, tenant, target, r1Opts{Workers: w, Limits: lim})
				pending = append(pending, st)
				if err == nil && len(ents) != 2 {
					return fmt.Errorf("unexpected entries %d", len(ents))
				}
				return err
			})
		})
		for i, a := range atts {
			if a.Outcome == "ok" {
				st := pending[i]
				walls, cens, vers, tgts = append(walls, st.TotalDur), append(cens, st.CensusDur), append(vers, st.VerifyDur), append(tgts, st.TargetDur)
				last = st
			}
		}
		d = e.m.snap().sub(s0)
		e.m.lat.Lock()
		readLat = append(readLat, e.m.readLat...)
		e.m.lat.Unlock()
		rec := map[string]any{"kind": "r1", "tenant": tenant, "tier": tier, "turns": want, "workers": w, "reps": reps, "page_size": lim.PageSize,
			"total": pcts(walls), "census_list": pcts(cens), "verify": pcts(vers), "target_chain": pcts(tgts),
			"admission_groups": last.Groups, "census_pages": last.Census.Pages, "max_page_refs": last.Census.MaxPageRefs,
			"read_lat": pcts(readLat), "peak_heap_inuse_mb": float64(heap) / 1e6, "peak_goroutines": g, "vmhwm_mb": float64(vmHWMkB()) / 1024, "fixture": "complete(4 refs/turn)", "deadline": deadlineLabel()}
		for k, v := range ladderAttemptRecord(atts, reps, fatal, d) {
			rec[k] = v
		}
		e.emit(rec)
		if fatal != nil {
			t.Fatalf("unrelated failure after %d recorded attempts: %v", len(atts), fatal)
		}
	}
	// oracle (legacy exhaustive read) equivalence + cost, bounded by the legacy 100k-ref cap.
	var owalls []time.Duration
	var want2 []retainedEntry
	s0 := e.m.snap()
	var oerr error
	for r := 0; r < 3; r++ {
		t0 := time.Now()
		ents, err := e.b.readTurn(ctx, tenant, target)
		owalls = append(owalls, time.Since(t0))
		want2, oerr = ents, err
	}
	od := e.m.snap().sub(s0)
	got, _, rerr := e.b.r1Read(ctx, e.pg, tenant, target, r1Opts{Workers: 8, Limits: lim})
	eq := oerr == nil && rerr == nil && sameEntries(want2, got)
	e.emit(map[string]any{"kind": "oracle", "tenant": tenant, "tier": tier, "turns": want, "equivalent_to_r1": eq, "oracle_err": fmt.Sprint(oerr), "total": pcts(owalls), "legacy_lists_per_op": float64(od.legacy) / 3, "refs_per_op": float64(od.refs) / 3, "exact_reads_per_op": float64(od.reads) / 3})
	if oerr == nil && !eq {
		t.Fatal("R1 differs from oracle at native tier")
	}
	t.Logf("tier %d ok", want)
}
