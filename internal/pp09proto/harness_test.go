//go:build pp09proto

package pp09proto

import (
	"context"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// lab is the per-test disposable topology: fresh ledger database, fresh
// journal/receiver/operator directories, fresh signer, one relay in front
// of the shared pinned native server, one service instance, one reconciler
// and one monitor.
type lab struct {
	env        Environment
	metrics    *Metrics
	ledger     *Ledger
	native     *Native
	journal    *Journal
	receiver   *Receiver
	service    *Service
	reconciler *Reconciler
	monitor    *Monitor
	dir        string
	// deployment is the per-test v2 namespace identity: every test runs in
	// its own fresh synthetic deployment under the shared bucket.
	deployment string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	e := env()
	if e.Guard != "disposable-loopback" {
		t.Fatal("pp09proto: run only with the disposable runner in scripts/pp09-prototype")
	}
	if e.PGAdminURL == "" || e.WeedEndpoint == "" || e.Bucket == "" || e.OutRoot == "" {
		t.Fatal("pp09proto: incomplete runner environment")
	}
	metrics := NewMetrics()
	dir := filepath.Join(e.OutRoot, sanitizeName(t.Name()))
	deployment := "dep-" + sanitizeName(t.Name())
	l := &lab{env: e, metrics: metrics, dir: dir, deployment: deployment}
	ctx := context.Background()
	ledger, err := NewLedger(ctx, e.PGAdminURL, deployment, metrics)
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	l.ledger = ledger
	signer, err := NewSigner(filepath.Join(dir, "signer"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	native, err := NewNative(e, metrics, signer)
	if err != nil {
		t.Fatalf("native: %v", err)
	}
	l.native = native
	journal, err := NewJournal(filepath.Join(dir, "journal"), deployment, metrics)
	if err != nil {
		t.Fatalf("journal: %v", err)
	}
	l.journal = journal
	receiver, err := NewReceiver(filepath.Join(dir, "receiver"), 1, metrics)
	if err != nil {
		t.Fatalf("receiver: %v", err)
	}
	l.receiver = receiver
	l.service = NewService(ledger, native, journal, receiver, metrics)
	l.reconciler = NewReconciler(ledger, native, metrics)
	// Round-2: the reconciler consults the independent continuity authority,
	// and the receiver verifies each grant's authorized commitment against
	// it (conservative epoch reconstruction across restarts).
	l.reconciler.SetContinuity(journal)
	l.receiver.SetAuthority(journal)
	// The service's effect-boundary gate is the lab reconciler (monitor
	// containment included), and dispatch observes incident containment.
	l.service.Integrity = l.reconciler
	l.service.ContainmentCheck = func(tenant, turn string) bool { return l.monitor.Quarantined(tenant + "/" + turn) }
	l.monitor = NewMonitor(l.reconciler, journal, filepath.Join(dir, "operator", "notifications.jsonl"), metrics)
	l.reconciler.QuarantineCheck = l.monitor.Quarantined
	// Round-3 §3: every fresh lab deployment performs the EXPLICITLY
	// AUTHORIZED continuity initialization (authority identity + genesis
	// frontier bound to the deployment). Ordinary operation on an unbound
	// deployment refuses.
	if err := l.service.InitializeContinuity(ctx); err != nil {
		t.Fatalf("continuity initialization: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		l.monitor.Stop()
		l.monitor.StopWatchdog()
		l.native.Close()
		_ = l.journal.Close()
		_ = l.receiver.Close()
		_ = l.metrics.writeJSON(filepath.Join(dir, "metrics.json"))
		if err := l.ledger.Close(ctx); err != nil {
			t.Errorf("ledger close: %v", err)
		}
	})
	// The shared bucket must be a fresh v2 namespace (runner provisioned it
	// empty); verify and refuse otherwise.
	if err := native.rt.Check(ctx); err != nil {
		t.Fatalf("native bucket check: %v", err)
	}
	if refs, err := native.rt.Versions(ctx, TenantPrefix(deployment, "t1")); err != nil || len(refs) != 0 {
		t.Fatalf("native namespace not fresh: %v %d", err, len(refs))
	}
	return l
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (l *lab) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

// admitOK runs the full admission protocol and requires success.
func (l *lab) admitOK(t *testing.T, req AdmitRequest) *AdmitResult {
	t.Helper()
	ctx, cancel := l.ctx()
	defer cancel()
	res, err := l.service.Admit(ctx, req)
	if err != nil {
		t.Fatalf("admit %s/%s/%s: %v", req.Tenant, req.Turn, req.Slot, err)
	}
	if res.Effect != "delivered" {
		t.Fatalf("admit %s/%s/%s: effect state %q, want delivered", req.Tenant, req.Turn, req.Slot, res.Effect)
	}
	return res
}

func payload(n int) []byte {
	return []byte(fmt.Sprintf("synthetic-evidence-%d-%s", n, strings.Repeat("x", 32)))
}

func req(tenant, turn, slot, requestID string, n int) AdmitRequest {
	return AdmitRequest{RequestID: requestID, Tenant: tenant, Turn: turn, Slot: slot, Subject: "matter-1", Payload: payload(n)}
}

// seedCorpus admits the deterministic corpus: two tenants, a shared
// reference group, a terminal head, and returns the member keys for
// fixture targeting.
func (l *lab) seedCorpus(t *testing.T) map[string]*AdmissionRow {
	t.Helper()
	members := map[string]*AdmissionRow{}
	// t1 turn-001: a1, a2 (a2 references a1's version: shared reference).
	a1 := l.admitOK(t, req("t1", "turn-001", "a1", "req-t1-1-a1", 1))
	adm1, err := l.ledger.Admission(mustCtx(t), "t1", "turn-001", "a1")
	if err != nil || adm1 == nil {
		t.Fatalf("a1 membership: %v %v", adm1, err)
	}
	members["a1"] = adm1
	a2 := AdmitRequest{RequestID: "req-t1-1-a2", Tenant: "t1", Turn: "turn-001", Slot: "a2", Subject: "matter-1", Payload: payload(2), Refs: []PlannedRef{{Key: adm1.Key, VersionID: adm1.VersionID}}}
	l.admitOK(t, a2)
	adm2, _ := l.ledger.Admission(mustCtx(t), "t1", "turn-001", "a2")
	members["a2"] = adm2
	_ = a1
	// t1 turn-002: b1 references a1's version (cross-turn shared reference)
	// and b2 is the committed terminal head.
	b1 := AdmitRequest{RequestID: "req-t1-2-b1", Tenant: "t1", Turn: "turn-002", Slot: "b1", Subject: "matter-1", Payload: payload(3), Refs: []PlannedRef{{Key: adm1.Key, VersionID: adm1.VersionID}}}
	l.admitOK(t, b1)
	admB1, _ := l.ledger.Admission(mustCtx(t), "t1", "turn-002", "b1")
	members["b1"] = admB1
	l.admitOK(t, req("t1", "turn-002", "b2", "req-t1-2-b2", 4))
	admB2, _ := l.ledger.Admission(mustCtx(t), "t1", "turn-002", "b2")
	members["b2"] = admB2
	// Terminal transitions are journaled governing-state continuity
	// (round-2 §5: terminal/head completeness is provable independently).
	if err := l.service.MarkTerminal(mustCtx(t), "t1", "turn-002"); err != nil {
		t.Fatalf("terminal: %v", err)
	}
	// t2 turn-001: c1, c2.
	l.admitOK(t, req("t2", "turn-001", "c1", "req-t2-1-c1", 5))
	admC1, _ := l.ledger.Admission(mustCtx(t), "t2", "turn-001", "c1")
	members["c1"] = admC1
	l.admitOK(t, req("t2", "turn-001", "c2", "req-t2-1-c2", 6))
	admC2, _ := l.ledger.Admission(mustCtx(t), "t2", "turn-001", "c2")
	members["c2"] = admC2
	return members
}

func mustCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// fixtureAdmit creates a short-retention fixture member through the records
// credential (explicit retention a few seconds out) and admits it into the
// ledger as fixture membership: after expiry the version is genuinely
// deletable, producing genuine native absence states.
func (l *lab) fixtureAdmit(t *testing.T, tenant, turn, slot, requestID string, n int) (*AdmissionRow, []byte) {
	t.Helper()
	ctx, cancel := l.ctx()
	defer cancel()
	key := Key(l.deployment, tenant, turn, slot)
	head, _, err := l.ledger.TurnHead(ctx, tenant, turn)
	if err != nil {
		t.Fatalf("fixture head: %v", err)
	}
	epoch, _, err := l.ledger.CurrentEpoch(ctx)
	if err != nil {
		t.Fatalf("fixture epoch: %v", err)
	}
	m := marker{Deployment: l.deployment, Tenant: tenant, Turn: turn, Slot: slot, OpID: newUUID(), RequestID: requestID, Predecessor: digestHex([]byte(fmt.Sprintf("%s:%s:%s:%d", tenant, turn, "head", head))), Sequence: head + 1, Fixture: true}
	body := l.native.signer.signMarker(m, payload(n))
	versionID, err := l.native.rc.Create(ctx, key, body, time.Now().Add(6*time.Second))
	if err != nil {
		t.Fatalf("fixture write: %v", err)
	}
	row := AdmissionRow{Tenant: tenant, Turn: turn, Slot: slot, OpID: m.OpID, RequestID: requestID, RequestDigest: digestHex(body), SubjectDigest: digestHex([]byte("matter-1")), Key: key, VersionID: versionID, PayloadDigest: hexOf(payload(n)), Sequence: head + 1, Epoch: epoch, Bytes: int64(len(body)), Fixture: true}
	row.ExpectedHead = head
	if err := l.ledger.CommitAdmission(ctx, row, nil); err != nil {
		t.Fatalf("fixture admission: %v", err)
	}
	return &row, body
}

func hexOf(b []byte) string {
	return hex.EncodeToString(sha256Sum(b))
}
