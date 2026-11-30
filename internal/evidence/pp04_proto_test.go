//go:build pp04proto

// PP04 scratch prototype (issue #27): a VERIFIED-HINT scoped turn read.
//
// This is investigation tooling, NOT production code and NOT a proposed final
// implementation. It answers three design questions with the real verifier:
//  1. Does reading one turn through a hinted admission key return exactly what
//     the global-scan readTurn returns?
//  2. Does its storage cost stop depending on the tenant's history size?
//  3. Do a wrong, forged, missing or stale hint fail safe (fallback to the
//     global scan, never acceptance of unverified state)?
//
// The hint is never authority: the admission marker found through it is read
// by exact key and verified by the same signature, coordinate and chain checks
// as today. The hint only chooses which bytes to verify.
package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/testdb"
)

type protoCount struct {
	in                     retentionTransport
	lists, listRefs, reads atomic.Int64
}

func (p *protoCount) Bucket() string { return p.in.Bucket() }
func (p *protoCount) Create(c context.Context, k string, d []byte, u time.Time) (string, error) {
	return p.in.Create(c, k, d, u)
}
func (p *protoCount) Versions(c context.Context, prefix string) ([]s3transport.Ref, error) {
	r, err := p.in.Versions(c, prefix)
	p.lists.Add(1)
	p.listRefs.Add(int64(len(r)))
	return r, err
}
func (p *protoCount) Read(c context.Context, k, id string) (s3transport.Version, error) {
	p.reads.Add(1)
	return p.in.Read(c, k, id)
}

// protoScopedReadTurn: verify the hinted admission by exact key, then read only
// the turn's own event namespace. Any mismatch falls back to the full scan.
func (b *RetentionBackend) protoScopedReadTurn(ctx context.Context, tenant, turn, hintKey string) ([]retainedEntry, bool, error) {
	if !strings.HasPrefix(hintKey, b.prefix+tenant+"/admissions/") {
		es, err := b.readTurn(ctx, tenant, turn)
		return es, true, err
	}
	admRefs, err := b.store.Versions(ctx, hintKey)
	if err == nil {
		var a retainedEntry
		a, _, err = b.slotRelaxed(ctx, hintKey, admRefs)
		if err == nil && a.commit.Turn == turn && a.commit.Tenant == tenant && a.commit.Seq == 0 && a.commit.Admission != nil &&
			hintKey == b.prefix+a.commit.Tenant+"/admissions/"+a.commit.Admission.IdempotencyDigest {
			var v s3transport.Version
			if v, err = b.store.Read(ctx, a.commit.Slot, a.marker.Version); err == nil && b.retentionOK(v, a.marker.Version) {
				evRefs, lerr := b.store.Versions(ctx, b.prefix+tenant+"/events/"+turn+"/")
				if lerr != nil {
					return nil, false, lerr
				}
				es, terr := b.turnFrom(ctx, a, append(admRefs, evRefs...))
				return es, false, terr
			}
		}
	}
	// Hint wrong/stale/forged/unreadable: never trusted; use the authoritative scan.
	es, err2 := b.readTurn(ctx, tenant, turn)
	return es, true, err2
}

func protoTiers() []int {
	if os.Getenv("PP04_STORE") == "native" {
		return []int{10, 50}
	}
	return []int{10, 50, 100}
}

func TestPP04ProtoScopedRead(t *testing.T) {
	ctx := context.Background()
	pg := PG{DB: testdb.New(t)}
	fence, err := pg.AcquireFence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fence.Release)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	native := os.Getenv("PP04_STORE") == "native"
	mem := &retainedMemory{objects: map[string]map[string]s3transport.Version{}}
	var inner retentionTransport = mem
	minRet := time.Time{}
	dep := "synthetic"
	if native {
		c, cerr := s3transport.New(s3transport.Config{Endpoint: os.Getenv("PP04_S3_ENDPOINT"), Region: "us-east-1", Bucket: os.Getenv("PP04_S3_BUCKET"),
			AccessKeyID: os.Getenv("PP04_S3_RT_ACCESS"), SecretAccessKey: os.Getenv("PP04_S3_RT_SECRET"), UseBucketDefault: true})
		if cerr != nil {
			t.Fatal(cerr)
		}
		inner, minRet, dep = c, time.Now().Add(time.Hour), fmt.Sprintf("pp04proto%d", time.Now().UnixNano()%1e9)
	}
	m := &protoCount{in: inner}
	b, err := NewRetentionBackend(RetentionOptions{Store: m, Deployment: dep, Bucket: m.Bucket(), TrustedCommitKey: pub, Signer: priv, Fence: fence, RetainFor: time.Hour, MinimumRetention: minRet})
	if err != nil {
		t.Fatal(err)
	}
	rec := &Recorder{Fence: fence, Backend: b, Logf: func(string, ...any) {}, Policy: func(context.Context, Request) (Decision, error) {
		return Decision{Allow: true, PolicyVersion: "policy", ReserveUnits: 3, Destination: Destination{Provider: "mock", EndpointID: "local", ModelID: "model"}}, nil
	}}
	out, _ := os.OpenFile(os.Getenv("PP04_OUT"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	emit := func(r map[string]any) {
		raw, _ := json.Marshal(r)
		if out != nil {
			_, _ = out.Write(append(raw, '\n'))
		}
		t.Log(string(raw))
	}
	var turns []string
	var reqs []Request
	hint := map[string]string{}
	for _, tier := range protoTiers() {
		for len(turns) < tier {
			i := len(turns)
			r := Request{TenantID: "tenant", ProjectID: "project", MatterID: "matter", CustodianID: "custodian", IdempotencyKey: fmt.Sprintf("idem-%d", i), RequestID: fmt.Sprintf("r%d", i), Input: []byte(fmt.Sprintf("input %d", i))}
			res, err := rec.Process(ctx, r, func(context.Context, []byte) (ModelOutcome, error) {
				return ModelOutcome{Accepted: true, Complete: true, Output: []byte(fmt.Sprintf("output %d", i))}, nil
			}, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			turns, reqs = append(turns, res.TurnID), append(reqs, r)
			d, _ := admissionDigest(Admission{TenantID: "tenant", ProjectID: "project", CustodianID: "custodian", IdempotencyKey: r.IdempotencyKey})
			hint[res.TurnID] = b.prefix + "tenant/admissions/" + d
		}
		target := turns[len(turns)/2]
		l0, r0, f0 := m.lists.Load(), m.reads.Load(), m.listRefs.Load()
		tg := time.Now()
		full, err := b.readTurn(ctx, "tenant", target)
		globalMs := float64(time.Since(tg).Microseconds()) / 1000
		if err != nil {
			t.Fatal(err)
		}
		l1, r1, f1 := m.lists.Load(), m.reads.Load(), m.listRefs.Load()
		ts := time.Now()
		scoped, fb, err := b.protoScopedReadTurn(ctx, "tenant", target, hint[target])
		scopedMs := float64(time.Since(ts).Microseconds()) / 1000
		if err != nil || fb {
			t.Fatalf("scoped read: fallback=%v err=%v", fb, err)
		}
		l2, r2, f2 := m.lists.Load(), m.reads.Load(), m.listRefs.Load()
		same := len(full) == len(scoped)
		for i := 0; same && i < len(full); i++ {
			same = reflect.DeepEqual(full[i].event, scoped[i].event) && full[i].commit.EventHash == scoped[i].commit.EventHash && full[i].marker == scoped[i].marker
		}
		emit(map[string]any{"scenario": "proto_scoped_vs_global", "history_turns": len(turns), "identical_result": same,
			"store": os.Getenv("PP04_STORE"), "global_ms": globalMs, "scoped_ms": scopedMs,
			"global": map[string]int64{"lists": l1 - l0, "list_refs": f1 - f0, "reads": r1 - r0},
			"scoped": map[string]int64{"lists": l2 - l1, "list_refs": f2 - f1, "reads": r2 - r1}})
		if !same {
			t.Fatal("scoped read diverged from the authoritative scan")
		}
	}
	// Hint failure modes: each must fall back to the authoritative scan and
	// still return the correct chain, or fail closed; never accept unverified bytes.
	target := turns[40]
	other := hint[turns[41]]
	modes := map[string]string{"wrong_turn_hint": other, "missing_hint": "", "foreign_tenant_hint": strings.Replace(hint[target], "/tenant/", "/other/", 1), "nonexistent_key_hint": hint[target] + "00"}
	for name, h := range modes {
		es, fb, err := b.protoScopedReadTurn(ctx, "tenant", target, h)
		emit(map[string]any{"scenario": "proto_hint_failure_" + name, "fell_back_to_global_scan": fb, "err": fmt.Sprint(err), "events": len(es)})
		if err != nil || !fb || len(es) != 12 {
			t.Fatalf("%s: err=%v fallback=%v events=%d", name, err, fb, len(es))
		}
	}
	// Forged marker at the hinted key: a version at the hinted slot whose bytes
	// are not a valid signed commit must NOT be accepted through the hint.
	if native {
		return
	}
	forgedKey := hint[target]
	mem.objects[forgedKey]["forged"] = s3transport.Version{ID: "forged", Data: []byte(`{"payload":"{}","signature":"x"}`), Mode: "COMPLIANCE", Until: time.Now().Add(time.Hour)}
	es, fb, err := b.protoScopedReadTurn(ctx, "tenant", target, forgedKey)
	gl, gerr := b.readTurn(ctx, "tenant", target)
	// Production slot verification already ignores an undecodable extra version
	// beside one valid signed marker; the scoped read must agree with the
	// authoritative scan on this input, whatever that behavior is.
	emit(map[string]any{"scenario": "proto_hint_forged_extra_version_agrees_with_global", "scoped_events": len(es), "scoped_err": fmt.Sprint(err), "global_events": len(gl), "global_err": fmt.Sprint(gerr), "fell_back": fb})
	if (err == nil) != (gerr == nil) || len(es) != len(gl) {
		t.Fatal("scoped read and authoritative scan disagree on a forged extra version")
	}
}
