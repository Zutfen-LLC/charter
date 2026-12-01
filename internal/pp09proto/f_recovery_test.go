//go:build pp09proto

// Group F — recovery and continuity drills. Maps to ADR "Recovery, restore
// and protection" and acceptance-matrix case F. Includes the coordinated
// rollback drill on a dedicated private native instance: PostgreSQL and
// native storage restored together to an older consistent state while the
// independent journal stays current.

package pp09proto

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const rollbackPort = "7491"
const rollbackBucket = "charter-pp09proto-rollback"

// rollbackLab is a dedicated disposable native instance plus its own
// ledger, journal and receiver, for the coordinated-rollback drill.
type rollbackLab struct {
	dir                                      string
	dataDir                                  string
	snapDir                                  string
	cmd                                      *exec.Cmd
	pid                                      int
	rtAccess, rtSecret, admAccess, admSecret string
	ledger                                   *Ledger
	journal                                  *Journal
	receiver                                 *Receiver
	native                                   *Native
	metrics                                  *Metrics
	service                                  *Service
}

func startRollbackLab(t *testing.T) *rollbackLab {
	t.Helper()
	if os.Getenv("PP09_PROTO_WEED_BIN") == "" {
		t.Fatal("PP09_PROTO_WEED_BIN not set; the rollback drill needs the pinned native binary")
	}
	dir := filepath.Join(env().OutRoot, sanitizeName(t.Name()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lb := &rollbackLab{dir: dir, dataDir: filepath.Join(dir, "data"), snapDir: filepath.Join(dir, "snap")}
	e := env()
	lb.rtAccess, lb.rtSecret, lb.admAccess, lb.admSecret = "rbt"+hexRand(8), hexRand(32), "bad"+hexRand(8), hexRand(32)
	if err := os.MkdirAll(lb.dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	iam := map[string]any{
		"identities": []map[string]any{
			{"name": "admin", "credentials": []map[string]any{{"accessKey": lb.admAccess, "secretKey": lb.admSecret}}, "actions": []string{"Admin"}, "policyNames": []string{}},
			{"name": "runtime", "credentials": []map[string]any{{"accessKey": lb.rtAccess, "secretKey": lb.rtSecret}}, "actions": []string{}, "policyNames": []string{"Runtime"}},
		},
		"policies": []map[string]any{
			{"name": "Runtime", "content": mustJSON(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{
				{"Effect": "Allow", "Action": []string{"s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration", "s3:ListBucketVersions"}, "Resource": []string{"arn:aws:s3:::" + rollbackBucket}},
				{"Effect": "Allow", "Action": []string{"s3:PutObject", "s3:GetObjectVersion", "s3:GetObjectRetention"}, "Resource": []string{"arn:aws:s3:::" + rollbackBucket + "/*"}},
			}})},
		},
	}
	if err := os.WriteFile(filepath.Join(dir, "iam.json"), []byte(mustJSON(iam)), 0o600); err != nil {
		t.Fatal(err)
	}
	lb.start(t)
	t.Cleanup(func() {
		lb.stop(t)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		lb.native.Close()
		_ = lb.journal.Close()
		_ = lb.receiver.Close()
		_ = lb.ledger.Close(ctx)
	})
	// Provision the bucket and wire the authorities.
	re := Environment{
		WeedEndpoint: "http://127.0.0.1:" + rollbackPort,
		RTAccess:     lb.rtAccess, RTSecret: lb.rtSecret,
		RCAccess: lb.rtAccess, RCSecret: lb.rtSecret,
		ADMAccess: lb.admAccess, ADMSecret: lb.admSecret,
		Bucket: rollbackBucket,
	}
	signer, err := NewSigner(filepath.Join(dir, "signer"))
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(re, NewMetrics(), signer)
	if err != nil {
		t.Fatalf("rollback native: %v", err)
	}
	lb.native = native
	if err := native.ProvisionBucket(context.Background(), rollbackBucket); err != nil {
		t.Fatalf("rollback bucket: %v", err)
	}
	lb.metrics = NewMetrics()
	ledger, err := NewLedger(context.Background(), e.PGAdminURL, "pp09proto-rb", lb.metrics)
	if err != nil {
		t.Fatalf("rollback ledger: %v", err)
	}
	lb.ledger = ledger
	journal, err := NewJournal(filepath.Join(dir, "journal"), "pp09proto-rb", lb.metrics)
	if err != nil {
		t.Fatal(err)
	}
	lb.journal = journal
	receiver, err := NewReceiver(filepath.Join(dir, "receiver"), 1, lb.metrics)
	if err != nil {
		t.Fatal(err)
	}
	lb.receiver = receiver
	lb.service = NewService(ledger, native, journal, receiver, lb.metrics)
	// Round-2: the receiver verifies grants against the independent
	// authority; the service's effect-boundary gate is wired automatically
	// (internal reconciler with continuity).
	lb.receiver.SetAuthority(journal)
	// Round-3 §3: the rollback lab's deployment is explicitly initialized
	// (authority identity + genesis frontier bound to the deployment).
	if err := lb.service.InitializeContinuity(context.Background()); err != nil {
		t.Fatalf("rollback continuity initialization: %v", err)
	}
	return lb
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func hexRand(n int) string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	const hexdigits = "0123456789abcdef"
	out := make([]byte, n)
	for i := range out {
		out[i] = hexdigits[int(b[i])%16]
	}
	return string(out)
}

func (lb *rollbackLab) start(t *testing.T) {
	t.Helper()
	cmd := exec.Command(os.Getenv("PP09_PROTO_WEED_BIN"), "mini",
		"-dir="+lb.dataDir, "-ip=127.0.0.1", "-ip.bind=127.0.0.1",
		"-master.telemetry=false", "-webdav=false", "-vector=false", "-admin.port.legacy=0",
		"-s3.port="+rollbackPort, "-s3.port.iceberg=0", "-s3.port.lance=0",
		"-s3.iam.config="+filepath.Join(lb.dir, "iam.json"), "-s3.iam.readOnly=true", "-s3.iam.selfServiceRequiresGrant=true")
	logFile, err := os.Create(filepath.Join(lb.dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("rollback weed start: %v", err)
	}
	lb.cmd = cmd
	lb.pid = cmd.Process.Pid
	// Readiness: the mini's startup banner (all components, including the
	// filer, which becomes ready seconds after the S3 listener), then an
	// actual authenticated S3 request: after a restart the volume/master
	// leases settle only after the banner, and the first write otherwise
	// stalls.
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(lb.dir, "server.log")); err == nil && strings.Contains(string(data), "ready to use") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+rollbackPort+"/"+rollbackBucket+"?list-type=2&max-keys=1", nil)
		req.SetBasicAuth(lb.rtAccess, lb.rtSecret)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				return
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("rollback native instance not serving in 60s")
}

func (lb *rollbackLab) stop(t *testing.T) {
	t.Helper()
	if lb.cmd == nil || lb.cmd.Process == nil {
		return
	}
	_ = lb.cmd.Process.Kill()
	_, _ = lb.cmd.Process.Wait()
	lb.cmd = nil
	// Verify the process is really gone.
	if cmd := exec.Command("kill", "-0", fmt.Sprint(lb.pid)); cmd.Run() == nil {
		t.Fatalf("rollback native process %d still alive", lb.pid)
	}
}

// snapshot stops the instance and copies its data directory (a consistent
// native state), then restarts.
func (lb *rollbackLab) snapshot(t *testing.T) {
	t.Helper()
	lb.stop(t)
	if err := os.RemoveAll(lb.snapDir); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("cp", "-a", lb.dataDir, lb.snapDir).Run(); err != nil {
		t.Fatalf("snapshot copy: %v", err)
	}
	lb.start(t)
}

// restore rolls the native state back to the snapshot.
func (lb *rollbackLab) restore(t *testing.T) {
	t.Helper()
	lb.stop(t)
	if err := os.RemoveAll(lb.dataDir); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("cp", "-a", lb.snapDir, lb.dataDir).Run(); err != nil {
		t.Fatalf("restore copy: %v", err)
	}
	lb.start(t)
}

func TestPP09F1F2F3InterruptedProtocolStates(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)

	// F1: crash after reserve: pending reservation, recovery resolves by
	// stable identity (no new identity acquired).
	l.service.ArmCrash("after_reserve")
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	r1 := req("t1", "turn-004", "p1", "req-f1", 11)
	if _, err := l.service.Admit(cctx, r1); !IsCrash(err) {
		t.Fatalf("F1 interrupt: %v", err)
	}
	cancel()
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("F1 recover: %v", err)
	}
	// The recovery resumed the pending reservation by identity and
	// completed it.
	if report.ResumedPending == 0 {
		t.Fatalf("F1: pending reservation not resumed: %+v", report)
	}
	l.admitOK(t, r1)
	reservations := countReservations(t, l)
	if reservations != 1 {
		t.Fatalf("F1: reservation count %d, want 1 (no new identity)", reservations)
	}

	// F2: crash after verified staging: recovery completes the commit,
	// journal and dispatch (or refuses with the orphan charged).
	l.service.ArmCrash("after_stage")
	r2 := req("t1", "turn-005", "p2", "req-f2", 12)
	cctx2, cancel2 := context.WithTimeout(context.Background(), 60*time.Second)
	if _, err := l.service.Admit(cctx2, r2); !IsCrash(err) {
		t.Fatalf("F2 interrupt: %v", err)
	}
	cancel2()
	svc2 := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	if _, err := svc2.Recover(ctx); err != nil {
		t.Fatalf("F2 recover: %v", err)
	}
	adm2, _ := l.ledger.Admission(ctx, "t1", "turn-005", "p2")
	if adm2 == nil {
		t.Fatal("F2: interrupted publication not recovered")
	}
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("F2: effects %d, want 2", n)
	}

	// F3: lost ACKs resolve conservatively (journal ACK: C2; receiver ACK:
	// D4) — re-verify the totals here.
	if commits, _ := l.journal.Commits(); len(commits) != 2 {
		t.Fatalf("F3: journal commits %d, want 2", len(commits))
	}
}

func countReservations(t *testing.T, l *lab) int {
	t.Helper()
	rows, err := l.ledger.pool.Query(mustCtx(t), `SELECT count(*) FROM v2.reservations WHERE request_id=$1`, "req-f1")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var n int
	if rows.Next() {
		_ = rows.Scan(&n)
	}
	return n
}

// TestPP09F4InterruptedIndependentDurability: a partial journal record is
// detected by the chain; dependent operations refuse; the truncation is an
// incident.
func TestPP09F4InterruptedIndependentDurability(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Interrupt the SECOND commit's journal append mid-write.
	l.service.ArmCrash("after_commit")
	cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	r := req("t1", "turn-001", "a2", "req-a2", 2)
	res, err := l.service.Admit(cctx, r)
	if !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	_ = res
	cancel()
	// The reservation is committed but unjournaled; arm a partial append
	// for its journal record.
	pending, err := l.ledger.OpenReservations(ctx)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending: %v %+v", err, pending)
	}
	InjectPartialAppend(pending[0].OpID, 40)
	svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
	report, err := svc.Recover(ctx)
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	// The interrupted append leaves a truncated tail: the chain no longer
	// verifies, and the recovery recorded the failed journaling.
	if _, verr := l.journal.Verify(); verr == nil || !strings.Contains(verr.Error(), "chain verification failed") {
		t.Fatalf("journal chain: got %v, want truncated-chain verification failure", verr)
	}
	if len(report.UnjournaledCommits) == 0 && !strings.Contains(strings.Join(report.Errors, ";"), "interrupted") {
		t.Fatalf("recovery did not record the interrupted append: %+v", report)
	}
	// Dependent operations refuse while the chain is untrusted.
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a3", "req-a3", 3)); err == nil {
		t.Fatal("admission must refuse with an unverified journal chain")
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1 (no effect from the unverified suffix)", n)
	}
}

// TestPP09F5OwnershipChange is exercised fully in D1; here verify the
// ownership change is durable and prior committed state survives.
func TestPP09F5OwnershipChange(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	if err := l.service.TransferOwnership(ctx, "owner-b", 2); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	epoch, owner, _ := l.ledger.CurrentEpoch(ctx)
	if epoch != 2 || owner != "owner-b" {
		t.Fatalf("ownership: %d %s", epoch, owner)
	}
	// The epoch record is in the journal (governing-state continuity).
	records, _ := l.journal.Records()
	found := false
	for _, rec := range records {
		if rec.Kind == "epoch" && rec.NewEpoch == 2 && rec.NewOwner == "owner-b" {
			found = true
		}
	}
	if !found {
		t.Fatal("epoch transfer not journaled")
	}
	// Prior committed state and effects are unchanged; new work proceeds.
	l.admitOK(t, req("t1", "turn-001", "a2", "req-a2", 2))
	if n, _ := l.receiver.EffectCount(); n != 2 {
		t.Fatalf("effects %d, want 2", n)
	}
}

// TestPP09F7RecoveryBetweenAnchors: the journal chain IS the anchor
// sequence; recovery replays the bounded suffix with no gaps or forks and
// re-establishes the frontier.
func TestPP09F7RecoveryBetweenAnchors(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	l.admitOK(t, req("t1", "turn-001", "a2", "req-a2", 2))
	ctx := mustCtx(t)
	// Two crash-recovery cycles: the suffix after each durable record
	// replays exactly.
	for i := 0; i < 2; i++ {
		l.service.ArmCrash("after_grant")
		cctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		r := req("t1", "turn-001", fmt.Sprintf("s%d", i), fmt.Sprintf("req-f7-%d", i), 20+i)
		if _, err := l.service.Admit(cctx, r); !IsCrash(err) {
			t.Fatalf("interrupt %d: %v", i, err)
		}
		cancel()
		svc := NewService(l.ledger, l.native, l.journal, l.receiver, l.metrics)
		if _, err := svc.Recover(ctx); err != nil {
			t.Fatalf("recover %d: %v", i, err)
		}
		l.admitOK(t, r)
	}
	frontier, err := l.journal.Verify()
	if err != nil || frontier.Seq != 13 {
		t.Fatalf("frontier: %v %+v", err, frontier)
	}
	// The chain is the anchor sequence: after the round-3 genesis record
	// (seq 1), each admission contributes its write-ahead intent record,
	// its physical-attempt record and its commit record (rounds 2–3), and
	// the frontier record is the final commit.
	if frontier.Kind != "commit" {
		t.Fatalf("frontier record kind %q, want commit", frontier.Kind)
	}
	if commits, _ := l.journal.Commits(); len(commits) != 4 {
		t.Fatalf("commit records %d, want 4", len(commits))
	}
	if n, _ := l.receiver.EffectCount(); n != 4 {
		t.Fatalf("effects %d, want 4", n)
	}
}

// TestPP09F8CoordinatedRollback is the centerpiece drill: PostgreSQL and
// native storage restored TOGETHER to an older consistent state with the
// journal current — dependent operations refuse, recovery repairs forward
// from the journal, and already-delivered effects are not re-dispatched.
//
// Round-2 correction (charter §2): the reviewed head asserted new work
// after logical repair even when the native restore point predated the
// independently committed member. The corrected oracle runs TWO paired
// worlds with the same protocol, identities and journal proof, varying
// only whether the exact native identity of the independently committed
// member survives the restore:
//
//   - F8a (unrestorable): the native restore predates m3, so m3's exact
//     native identity does not survive. Logical reconstruction succeeds
//     (the journal proves the commit) but is NOT recovery readiness: an
//     incident records the unrestorable evidence, new same-turn work
//     refuses at the effect boundary, and the delivered effect is not
//     re-dispatched.
//   - F8b (restorable): the native state is current (the exact version
//     survives) while the ledger is restored older. Repair verifies the
//     exact native identity and required authority, and new work proceeds
//     under the reconciled frontier.
func TestPP09F8CoordinatedRollback(t *testing.T) {
	t.Run("unrestorable-evidence-refuses", func(t *testing.T) {
		lb := startRollbackLab(t)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()
		for i := 1; i <= 2; i++ {
			if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: fmt.Sprintf("rb-%d", i), Tenant: "t1", Turn: "turn-001", Slot: fmt.Sprintf("m%d", i), Subject: "matter-1", Payload: payload(30 + i)}); err != nil {
				t.Fatalf("rb admit %d: %v", i, err)
			}
		}
		snap, err := lb.ledger.Snapshot(ctx)
		if err != nil {
			t.Fatalf("ledger snapshot: %v", err)
		}
		lb.snapshot(t)
		// Third member committed and delivered AFTER the snapshot.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rb-3", Tenant: "t1", Turn: "turn-001", Slot: "m3", Subject: "matter-1", Payload: payload(33)}); err != nil {
			t.Fatalf("rb admit 3: %v", err)
		}
		adm3, _ := lb.ledger.Admission(ctx, "t1", "turn-001", "m3")
		if adm3 == nil {
			t.Fatal("m3 membership missing before rollback")
		}
		effectsBefore, _ := lb.receiver.EffectCount()
		if effectsBefore != 3 {
			t.Fatalf("effects before rollback: %d", effectsBefore)
		}
		journalHashBefore := fileHash(t, lb.journal.Path())
		// Coordinated rollback: PG to the snapshot, native to its snapshot.
		if err := lb.ledger.Restore(ctx, snap); err != nil {
			t.Fatalf("ledger restore: %v", err)
		}
		lb.restore(t)
		// The journal is untouched (independent authority, separate domain).
		if fileHash(t, lb.journal.Path()) != journalHashBefore {
			t.Fatal("coordinated rollback modified the independent journal")
		}
		// The restored world LOOKS consistent (PG has m1/m2, native has their
		// versions) — but the journal frontier proves it stale: dependent
		// operations refuse.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rb-4", Tenant: "t1", Turn: "turn-001", Slot: "m4", Subject: "matter-1", Payload: payload(34)}); err == nil {
			t.Fatal("admission must refuse from the jointly stale state")
		}
		svc := NewService(lb.ledger, lb.native, lb.journal, lb.receiver, lb.metrics)
		lb.receiver.SetAuthority(lb.journal)
		report, err := svc.Recover(ctx)
		if err != nil {
			t.Fatalf("recover: %v", err)
		}
		if len(report.MissingMembership) != 1 {
			t.Fatalf("missing membership: %+v", report)
		}
		outcome, err := svc.RepairFromJournal(ctx, report.MissingMembership[0])
		if err != nil {
			t.Fatalf("forward repair: %v", err)
		}
		// The native restore point predates m3: the exact identity did not
		// survive, so the repair outcome is explicitly NOT readiness.
		if outcome != RepairUnrestorable {
			t.Fatalf("repair outcome %q, want %q (the native restore predates the independently committed member)", outcome, RepairUnrestorable)
		}
		adm3b, _ := lb.ledger.Admission(ctx, "t1", "turn-001", "m3")
		if adm3b == nil {
			t.Fatal("forward repair did not reconstruct membership")
		}
		// The exact native identity is genuinely absent, and equal bytes
		// under a new version ID would not restore it (B5).
		if _, rerr := lb.native.rt.Read(ctx, adm3.Key, adm3.VersionID); rerr == nil {
			t.Fatal("m3's native evidence unexpectedly survived the older native restore")
		}
		// The unrestorable evidence is a durable incident.
		if !hasIncidentClass(t, lb, "evidence_unrestorable") {
			t.Fatal("unrestorable evidence was not recorded as a durable incident")
		}
		// Dependent new work on the damaged closure REFUSES at the effect
		// boundary; the effect for m3 was already delivered and is NOT
		// re-dispatched.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rb-5", Tenant: "t1", Turn: "turn-001", Slot: "m5", Subject: "matter-1", Payload: payload(35)}); err == nil {
			t.Fatal("new same-turn work succeeded after an unrestorable repair: logical reconstruction must not establish recovery readiness")
		}
		if n, _ := lb.receiver.EffectCount(); n != 3 {
			t.Fatalf("effects after unrestorable repair %d, want 3 (no re-dispatch, no new effect)", n)
		}
		// The m3 physical obligation is preserved as an unplanned loss in
		// the expected set (not silent absence).
		rec3, _, _ := lb.journal.Lookup(adm3.OpID)
		if rec3.Seq == 0 || rec3.Transition == nil || rec3.Transition.VersionID != adm3.VersionID {
			t.Fatalf("journal proof of m3 incomplete: %+v", rec3)
		}
		// Durable resulting state assertions.
		frontier, err := lb.journal.Verify()
		if err != nil || frontier.Seq < 4 {
			t.Fatalf("frontier after drill: %v %+v", err, frontier)
		}
		head, _, _ := lb.ledger.TurnHead(ctx, "t1", "turn-001")
		if head < 3 {
			t.Fatalf("head after drill: %d, want >= 3 (m1, m2, reconstructed m3)", head)
		}
	})

	t.Run("restorable-identity-recovers", func(t *testing.T) {
		lb := startRollbackLab(t)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancel()
		for i := 1; i <= 2; i++ {
			if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: fmt.Sprintf("rr-%d", i), Tenant: "t1", Turn: "turn-001", Slot: fmt.Sprintf("m%d", i), Subject: "matter-1", Payload: payload(40 + i)}); err != nil {
				t.Fatalf("rr admit %d: %v", i, err)
			}
		}
		snap, err := lb.ledger.Snapshot(ctx)
		if err != nil {
			t.Fatalf("ledger snapshot: %v", err)
		}
		// Third member committed and delivered; the NATIVE state is NOT
		// rolled back (the exact version survives), only the ledger.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rr-3", Tenant: "t1", Turn: "turn-001", Slot: "m3", Subject: "matter-1", Payload: payload(43)}); err != nil {
			t.Fatalf("rr admit 3: %v", err)
		}
		if n, _ := lb.receiver.EffectCount(); n != 3 {
			t.Fatalf("effects before ledger restore: %d", n)
		}
		if err := lb.ledger.Restore(ctx, snap); err != nil {
			t.Fatalf("ledger restore: %v", err)
		}
		// The ledger is behind the journal: dependent operations refuse.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rr-4", Tenant: "t1", Turn: "turn-001", Slot: "m4", Subject: "matter-1", Payload: payload(44)}); err == nil {
			t.Fatal("admission must refuse while the ledger is behind the independent frontier")
		}
		svc := NewService(lb.ledger, lb.native, lb.journal, lb.receiver, lb.metrics)
		lb.receiver.SetAuthority(lb.journal)
		report, err := svc.Recover(ctx)
		if err != nil {
			t.Fatalf("recover: %v", err)
		}
		if len(report.MissingMembership) != 1 {
			t.Fatalf("missing membership: %+v", report)
		}
		outcome, err := svc.RepairFromJournal(ctx, report.MissingMembership[0])
		if err != nil {
			t.Fatalf("forward repair: %v", err)
		}
		// The exact native identity and required authority genuinely
		// survive: the repair outcome IS recovery readiness.
		if outcome != RepairRepaired {
			t.Fatalf("repair outcome %q, want %q (the exact native identity survived)", outcome, RepairRepaired)
		}
		adm3, _ := lb.ledger.Admission(ctx, "t1", "turn-001", "m3")
		if adm3 == nil {
			t.Fatal("forward repair did not restore membership")
		}
		if _, rerr := lb.native.rt.Read(ctx, adm3.Key, adm3.VersionID); rerr != nil {
			t.Fatalf("restored member's exact native evidence unreadable: %v", rerr)
		}
		// The already-delivered effect for m3 is not re-dispatched.
		if n, _ := lb.receiver.EffectCount(); n != 3 {
			t.Fatalf("effects after repair %d, want 3 (no re-dispatch)", n)
		}
		// New work proceeds under the reconciled frontier.
		if _, err := lb.service.Admit(ctx, AdmitRequest{RequestID: "rr-5", Tenant: "t1", Turn: "turn-001", Slot: "m5", Subject: "matter-1", Payload: payload(45)}); err != nil {
			t.Fatalf("post-repair admission: %v", err)
		}
		if n, _ := lb.receiver.EffectCount(); n != 4 {
			t.Fatalf("effects after new work: %d, want 4", n)
		}
		head, _, _ := lb.ledger.TurnHead(ctx, "t1", "turn-001")
		if head != 4 {
			t.Fatalf("head after drill: %d, want 4", head)
		}
	})
}

func hasIncidentClass(t *testing.T, lb *rollbackLab, class string) bool {
	t.Helper()
	records, err := lb.journal.Records()
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if rec.Kind == "incident" && rec.Incident != nil && rec.Incident.Class == class {
			return true
		}
	}
	return false
}

func fileHash(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256Sum(data))
}

func TestPP09F9IndependentAuthorityLossDurableState(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	if err := l.journal.Unavailable(); err != nil {
		t.Fatalf("unavailable: %v", err)
	}
	t.Cleanup(func() { _ = l.journal.Restore() })
	// Dependent operations refuse with durable resulting state: no new
	// membership, journal or effects.
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-a2", 2)); err == nil {
		t.Fatal("admission must refuse without the independent authority")
	}
	if adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", "a2"); adm != nil {
		t.Fatal("membership created under authority loss")
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effects %d, want 1", n)
	}
	// The committed prior state remains fully durable.
	adm1, _ := l.ledger.Admission(ctx, "t1", "turn-001", "a1")
	if adm1 == nil {
		t.Fatal("prior membership lost")
	}
}

// TestPP09F10ExactIdentityRestorationLimitRefusal: restoration/readiness
// refusal exercised IN-TEST (round-2 §8: a case may not qualify solely by
// reference to another test). After a genuine native loss of a committed
// member's exact version, (1) equal-byte re-upload cannot restore the
// exact identity (B5's boundary, executed here), (2) the member is
// classified as an unplanned loss in the expected set, and (3) dependent
// readiness/effects REFUSE at the intended decision boundary.
func TestPP09F10ExactIdentityRestorationLimitRefusal(t *testing.T) {
	l := newLab(t)
	members := l.seedCorpus(t)
	ctx := mustCtx(t)
	// A short-retention fixture member that becomes genuinely absent.
	fixture, fixtureBody := l.fixtureAdmit(t, "t2", "turn-006", "f10", "req-f10", 9)
	waitForRetentionExpiry(t)
	if err := l.native.rc.DeleteVersion(ctx, fixture.Key, fixture.VersionID); err != nil {
		t.Fatalf("unplanned deletion: %v", err)
	}
	// (1) Equal-byte re-upload produces a NEW version identity: refused
	// as a restoration of the lost exact identity.
	if err := l.reconciler.RestoreExactIdentity(ctx, fixture.Key, fixture.VersionID, fixtureBody); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("restoration must refuse: %v", err)
	}
	// (2) The lost member is an explicit unplanned loss, not absence.
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t2", "turn-006")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	found := false
	for _, rep := range reports {
		if rep.Slot == "f10" {
			found = true
			if rep.State != StateVersionAbsent {
				t.Fatalf("lost member classified %s, want %s", rep.State, StateVersionAbsent)
			}
		}
	}
	if !found {
		t.Fatalf("lost member missing from reconciliation: %+v", reports)
	}
	if complete {
		t.Fatal("unplanned loss reported a complete expected set")
	}
	// (3) Dependent readiness/effects refuse at the intended decision
	// boundary (the closure verification), with the lost member named.
	integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-006")
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if integrity.Allowed {
		t.Fatal("readiness allowed while required evidence cannot be restored")
	}
	named := false
	for _, refusal := range integrity.Refusals {
		if strings.Contains(refusal, fixture.Key) && strings.Contains(refusal, fixture.VersionID) {
			named = true
		}
	}
	if !named {
		t.Fatalf("refusals did not name the unrestorable member: %+v", integrity.Refusals)
	}
	// The unrelated healthy scope is unaffected (decision-scoped).
	if integrity, err := l.reconciler.DecisionScopedIntegrity(ctx, "t2", "turn-001"); err != nil || !integrity.Allowed {
		t.Fatalf("unrelated scope refused: %v %+v", err, integrity)
	}
	_ = members
}
