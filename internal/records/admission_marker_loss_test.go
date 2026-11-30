package records_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/Zutfen-LLC/charter/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Issue #46 lifecycle qualification: these tests drive the REAL retained
// backend (real Admit/Append, real inventory and enumeration walks) through
// the REAL records lifecycle (hold establishment, export snapshot capture,
// disposal) against real PostgreSQL, with a deterministic transport/storage
// hybrid that injects exactly the marker-loss state: the admission marker's
// listing ref survives while its exact version read reports verified
// absence (ErrObjectAbsent).

// retainedHybrid is the in-memory retained transport (Create/Read/Versions)
// AND the records storage primitive set (Head/LegalHold/SetLegalHold/
// DeleteVersion), with faithful pinned-transport semantics:
//
//   - a version deleted through DeleteVersion disappears from the listing
//     and from reads (the normal deletion path);
//   - a VANISHED version (vanish) keeps a live, non-delete-marker listing
//     ref while its read reports s3transport.ErrObjectAbsent - the exact
//     listing/read divergence the pinned transport can observe between a
//     listing page and the read of a version deleted in between;
//   - deletion is refused only by an active legal hold (retention-mode
//     refusal is not under test here; the records fixture's fakeStorage
//     has the same semantics).
type retainedHybrid struct {
	mu         sync.Mutex
	objects    map[string]map[string]s3transport.Version
	extra      []s3transport.Ref
	legal      map[string]string
	next       int
	failDelete error
}

func newRetainedHybrid() *retainedHybrid {
	return &retainedHybrid{objects: map[string]map[string]s3transport.Version{}, legal: map[string]string{}}
}

func (h *retainedHybrid) Bucket() string { return "archive" }

func (h *retainedHybrid) Create(_ context.Context, key string, data []byte, until time.Time) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next++
	id := fmt.Sprintf("v%08d", h.next)
	if h.objects[key] == nil {
		h.objects[key] = map[string]s3transport.Version{}
	}
	h.objects[key][id] = s3transport.Version{ID: id, Data: append([]byte(nil), data...), Mode: "COMPLIANCE", Until: until}
	return id, nil
}

func (h *retainedHybrid) Read(_ context.Context, key, version string) (s3transport.Version, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v, ok := h.objects[key][version]; ok {
		return v, nil
	}
	return s3transport.Version{}, s3transport.ErrObjectAbsent
}

func (h *retainedHybrid) Versions(_ context.Context, prefix string) ([]s3transport.Ref, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []s3transport.Ref
	for key, vs := range h.objects {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			for id := range vs {
				out = append(out, s3transport.Ref{Key: key, VersionID: id})
			}
		}
	}
	for _, x := range h.extra {
		if len(x.Key) >= len(prefix) && x.Key[:len(prefix)] == prefix {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].VersionID < out[j].VersionID
	})
	return out, nil
}

func (h *retainedHybrid) Head(_ context.Context, key, version string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.objects[key][version]; ok {
		return nil
	}
	return s3transport.ErrObjectAbsent
}

func (h *retainedHybrid) LegalHold(_ context.Context, key, version string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.objects[key][version]; !ok {
		return "", s3transport.ErrObjectAbsent
	}
	return h.legal[key+"|"+version], nil
}

func (h *retainedHybrid) SetLegalHold(_ context.Context, key, version string, on bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.objects[key][version]; !ok {
		return s3transport.ErrObjectAbsent
	}
	state := "OFF"
	if on {
		state = "ON"
	}
	h.legal[key+"|"+version] = state
	return nil
}

func (h *retainedHybrid) DeleteVersion(_ context.Context, key, version string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failDelete != nil {
		return h.failDelete
	}
	if _, ok := h.objects[key][version]; !ok {
		return s3transport.ErrObjectAbsent
	}
	if h.legal[key+"|"+version] == "ON" {
		return s3transport.ErrObjectProtected
	}
	delete(h.objects[key], version)
	return nil
}

// vanish removes the exact version's bytes while KEEPING its live listing
// ref: the marker-loss state of issue #46.
func (h *retainedHybrid) vanish(key, version string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.objects[key], version)
	h.extra = append(h.extra, s3transport.Ref{Key: key, VersionID: version})
}

func (h *retainedHybrid) present(key, version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.objects[key][version]
	return ok
}

func (h *retainedHybrid) holdState(key, version string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.legal[key+"|"+version]
}

// objectVersion resolves the single live version of a content-addressed
// object key (or "" when absent).
func (h *retainedHybrid) objectVersion(key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range h.objects[key] {
		return id
	}
	return ""
}

// rrfx is the real-backend lifecycle fixture: real evidence admissions and
// appends through the real retained backend, real PostgreSQL lifecycle
// catalog, holds, plans and disposal.
type rrfx struct {
	t       *testing.T
	pool    *pgxpool.Pool
	st      *store.Store
	rs      *records.Store
	svc     *records.Service
	mem     *retainedHybrid
	be      *evidence.RetentionBackend
	fence   *evidence.Fence
	tenant  string
	p1, m1  string
	u       map[string]string
	byLabel map[string]string
}

func newRealRfx(t *testing.T) *rrfx {
	t.Helper()
	pool := testdb.New(t)
	ctx := context.Background()
	st := &store.Store{DB: pool}
	f := &rrfx{t: t, pool: pool, st: st, u: map[string]string{}, byLabel: map[string]string{}}
	ok := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	f.tenant = ok(st.CreateTenant(ctx, issuer, "tid-real", "R"))
	for _, n := range []string{"alice", "bob", "carol", "erin"} {
		f.u[n] = ok(st.CreateUser(ctx, f.tenant, "sub-"+n, n))
	}
	f.p1 = ok(st.CreateProject(ctx, f.tenant, "PR1"))
	var m1 string
	if err := pool.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE id=$1`, f.p1).Scan(&m1); err != nil {
		t.Fatal(err)
	}
	f.m1 = m1
	if err := st.SeedMember(ctx, f.tenant, f.p1, f.u["alice"]); err != nil {
		t.Fatal(err)
	}
	if err := st.SeedMember(ctx, f.tenant, f.p1, f.u["bob"]); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"carol", "erin"} {
		if err := st.SeedRole(ctx, f.tenant, f.u[n], store.RoleRecordsOfficer); err != nil {
			t.Fatal(err)
		}
	}
	// The retained backend with a REAL writer: admissions and appends go
	// through Admit/Append (signed commits, staged objects, exact-version
	// readback) under the PostgreSQL ownership fence.
	seedArr := sha256.Sum256([]byte("real-backend admission marker loss fixture"))
	priv := ed25519.NewKeyFromSeed(seedArr[:])
	f.mem = newRetainedHybrid()
	pg := evidence.PG{DB: pool}
	fence, err := pg.AcquireFence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.fence = fence
	t.Cleanup(fence.Release)
	be, err := evidence.NewRetentionBackend(evidence.RetentionOptions{
		Store: f.mem, Deployment: "dep", Bucket: "archive",
		TrustedCommitKey: priv.Public().(ed25519.PublicKey),
		Signer:           priv, RetainFor: time.Hour, Fence: fence,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.be = be
	f.rs = &records.Store{DB: pool}
	f.svc = &records.Service{Store: f.rs, Backend: f.be, Storage: f.mem, Retained: true, Logf: func(string, ...any) {}}
	// Fast synthetic policy: retention 1s, no grace.
	if err := f.rs.SetPolicy(ctx, f.principal("carol"), 1, 0); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *rrfx) principal(name string) store.Principal {
	f.t.Helper()
	p, err := f.st.Resolve(context.Background(), issuer, "tid-real", "sub-"+name)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *rrfx) ctx() context.Context { return context.Background() }

// admitTurn drives a REAL admission (and, with terminal, a real terminal
// append) for one synthetic turn. Recorded time is two hours in the past so
// an expired-retention sweep can act immediately. objects[0] is the turn's
// exact input reference; every object becomes a sequence-0
// content-addressed reference of the admission commit - the only place a
// turn's input objects are referenced.
func (f *rrfx) admitTurn(label, custodian string, objects [][]byte, terminal bool) string {
	f.t.Helper()
	if len(objects) == 0 {
		f.t.Fatal("an admitted turn requires at least one input object")
	}
	ctx := f.ctx()
	turn := evidence.NewUUID()
	f.byLabel[label] = turn
	fp := evidence.SHA256([]byte("request-" + label))
	recorded := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	var refs []any
	for _, o := range objects {
		refs = append(refs, map[string]any{"sha256": evidence.SHA256(o), "bytes": len(o)})
	}
	e0 := evidence.Event{
		"schema_version": "1.0.0",
		"tenant_id":      f.tenant, "project_id": f.p1, "matter_id": f.m1, "turn_id": turn,
		"seq": 0, "type": "turn_received",
		"actor": map[string]any{"kind": "user", "id": custodian},
		"payload": map[string]any{
			"custodian_id": custodian, "request_fingerprint": fp,
			"evidence_profile": evidence.RetentionProfile,
			"input":            refs[0], "objects": refs,
		},
		"prev_hash":   nil,
		"recorded_at": recorded.Format("2006-01-02T15:04:05.000Z"),
	}
	if err := evidence.Seal(e0); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.be.Admit(ctx, evidence.Admission{
		TenantID: f.tenant, ProjectID: f.p1, MatterID: f.m1, CustodianID: custodian,
		TurnID: turn, IdempotencyKey: "idem-" + label, Fingerprint: fp,
	}, e0, objects); err != nil {
		f.t.Fatal(err)
	}
	if terminal {
		ev := evidence.Event{
			"schema_version": "1.0.0",
			"tenant_id":      f.tenant, "project_id": f.p1, "matter_id": f.m1, "turn_id": turn,
			"seq": 1, "type": evidence.TypeTurnInterrupted,
			"actor":     map[string]any{"kind": "service", "id": "synthetic"},
			"payload":   map[string]any{"reason": "synthetic terminal", "disclosure": evidence.DisclosureNone},
			"prev_hash": e0["event_hash"], "recorded_at": recorded.Add(time.Second).Format("2006-01-02T15:04:05.000Z"),
		}
		if err := evidence.Seal(ev); err != nil {
			f.t.Fatal(err)
		}
		if _, err := f.be.Append(ctx, ev); err != nil {
			f.t.Fatal(err)
		}
	}
	return turn
}

// admissionRef resolves the turn's admission marker key and version from the
// live namespace (the admission slot of the real backend's layout).
func (f *rrfx) admissionRef(turn string) (string, string) {
	f.t.Helper()
	refs, err := f.be.TurnDisposalRefs(f.ctx(), f.tenant, turn)
	if err != nil {
		f.t.Fatalf("admission enumeration of %s: %v", turn, err)
	}
	for _, r := range refs {
		if strings.Contains(r.Key, "/admissions/") {
			return r.Key, r.Version
		}
	}
	f.t.Fatalf("no admission marker ref enumerated for %s", turn)
	return "", ""
}

// vanishTurnAdmission injects the marker-loss state for one turn: its
// admission marker's listing ref survives while its exact version is
// verifiably gone.
func (f *rrfx) vanishTurnAdmission(label string) {
	f.t.Helper()
	key, version := f.admissionRef(f.byLabel[label])
	f.mem.vanish(key, version)
}

func (f *rrfx) objectKey(digest string) string {
	return "charter/v1/dep/" + f.tenant + "/data/objects/" + digest
}

func (f *rrfx) sweepAs(name string) int {
	f.t.Helper()
	marked, err := f.svc.Sweep(f.ctx(), f.principal(name))
	if err != nil {
		f.t.Fatal(err)
	}
	return marked
}

func (f *rrfx) placeHold(name, reason string, custodians ...string) (*records.Hold, error) {
	return f.svc.Place(f.ctx(), f.principal(name), records.Scope{MatterID: f.m1, CustodianIDs: custodians}, reason, "idem-"+reason)
}

// ---------------- B: legal hold coverage ----------------

// An unplanned admission marker loss (a listing ref survives, the exact
// version is verifiably gone, and no durable disposal plan authorizes the
// removal) must refuse the effective hold transition: the admission's
// identity and references are unknown, so coverage of the tenant's
// population cannot be claimed complete. The baseline silently omitted the
// admission, so the hold reported effective coverage over an incomplete
// population (false coverage).
func TestUnplannedAdmissionMarkerLossRefusesHoldCoverage(t *testing.T) {
	f := newRealRfx(t)
	f.admitTurn("held", f.u["alice"], [][]byte{[]byte("held-input")}, true)
	f.admitTurn("ghost", f.u["alice"], [][]byte{[]byte("ghost-input")}, true)
	f.vanishTurnAdmission("ghost")
	_, err := f.placeHold("carol", "loss coverage", f.u["alice"])
	if err == nil {
		t.Fatal("hold went EFFECTIVE while an unplanned admission marker loss is unresolved: the tenant's admission population was silently incomplete (false coverage)")
	}
}

// Control: without the loss, the same hold covers every admitted record
// (including the never-swept, newly admitted one).
func TestHoldCoverageControlWithoutLoss(t *testing.T) {
	f := newRealRfx(t)
	f.admitTurn("held", f.u["alice"], [][]byte{[]byte("held-input")}, true)
	f.admitTurn("ghost", f.u["alice"], [][]byte{[]byte("ghost-input")}, true)
	h, err := f.placeHold("carol", "control coverage", f.u["alice"])
	if err != nil {
		t.Fatalf("control hold must succeed: %v", err)
	}
	if h.State != records.HoldEffective {
		t.Fatalf("control hold state %s", h.State)
	}
	if len(h.Report.Items) != 2 {
		t.Fatalf("control hold must cover both admitted records: %d items", len(h.Report.Items))
	}
	if len(h.Report.ProtectedVersions) == 0 {
		t.Fatal("control hold must protect versions")
	}
}

// ---------------- C: export snapshot completeness ----------------

// A record admitted after the hold went effective (never cataloged) whose
// admission marker is then lost must refuse the export snapshot: the
// selection would otherwise look complete while an in-scope-unknown
// admission is silently missing (falsely complete selection).
func TestUnplannedAdmissionMarkerLossRefusesExportSnapshot(t *testing.T) {
	f := newRealRfx(t)
	f.admitTurn("held", f.u["alice"], [][]byte{[]byte("held-input")}, true)
	if _, err := f.placeHold("carol", "export coverage", f.u["alice"]); err != nil {
		t.Fatalf("hold must succeed before the loss: %v", err)
	}
	f.admitTurn("ghost", f.u["alice"], [][]byte{[]byte("ghost-input")}, true) // admitted after establishment: uncataloged
	f.vanishTurnAdmission("ghost")
	snapshot, _ := f.svc.ExportSnapshotCallbacks(f.tenant, f.u["carol"])
	intent := records.ExportIntent{ProjectID: f.p1, MatterID: f.m1, CustodianIDs: []string{f.u["alice"]}, WindowStart: time.Now().UTC().Add(-4 * time.Hour), WindowEnd: time.Now().UTC().Add(time.Hour), Reason: "loss snapshot"}
	tx, err := f.pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	var locked bool
	if err := tx.QueryRow(context.Background(), `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, f.tenant).Scan(&locked); err != nil || !locked {
		t.Fatalf("test did not acquire tenant serialization lock: %v", err)
	}
	if _, err := snapshot(context.Background(), tx, intent); err == nil {
		t.Fatal("export snapshot COMPLETED with an unresolved admission marker loss: the selection claimed completeness over a silently incomplete admission population")
	}
}

// ---------------- D: shared-object disposition ----------------

// Disposing one record while a sibling admission marker is lost (unplanned)
// must refuse the irreversible deletion: the sibling's admission commit is
// the only place its input objects are referenced, so its reference set is
// unknown and an unknown shared reference is never an absent one. The
// baseline enumerated the sibling without its admission references and
// authorized deleting the shared exact version.
func TestUnplannedAdmissionMarkerLossBlocksSharedVersionDeletion(t *testing.T) {
	f := newRealRfx(t)
	shared := []byte("shared-input-evidence")
	owner := f.admitTurn("owner", f.u["alice"], [][]byte{shared}, true)
	f.admitTurn("ghost", f.u["alice"], [][]byte{shared}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, owner, nil); err != nil || outcome != "purging" {
		t.Fatalf("begin purge: %s %v", outcome, err)
	}
	f.vanishTurnAdmission("ghost")
	key := f.objectKey(evidence.SHA256(shared))
	version := f.mem.objectVersion(key)
	if version == "" {
		t.Fatal("shared object version missing before the disposal")
	}
	_, _, err := f.svc.FinishPurge(f.ctx(), &officer, owner)
	if err == nil {
		t.Fatal("disposal COMPLETED while a sibling admission marker loss is unresolved: unknown shared references authorized an irreversible deletion")
	}
	if !f.mem.present(key, version) {
		t.Fatal("the shared exact version was deleted although a sibling admission's reference set was unknown")
	}
}

// ---------------- E: plan-backed loss stays covered (positive control) ----------------

// A plan-backed admission marker loss (an authorized disposal in progress:
// the durable plan was committed before any deletion and names the exact
// admission key and version) is reconciled from durable state, omits the
// turn from the live inventory, and keeps full hold coverage through the
// plan's outstanding versions. This must hold at the corrected head exactly
// as it did before (no regression of interrupted-disposal recovery).
func TestPlanBackedAdmissionMarkerLossKeepsHoldCoverage(t *testing.T) {
	f := newRealRfx(t)
	shared := []byte("plan-shared-input")
	turn := f.admitTurn("purging", f.u["alice"], [][]byte{shared}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, turn, nil); err != nil || outcome != "purging" {
		t.Fatalf("begin purge: %s %v", outcome, err)
	}
	// Commit the durable exact-version disposal plan (phase 1) and interrupt
	// the delete phase (phase 2) before any version is deleted: the plan
	// now durably authorizes the removal of every planned version,
	// including the admission marker's exact version.
	f.mem.failDelete = errors.New("synthetic delete-phase interruption")
	if _, _, err := f.svc.FinishPurge(f.ctx(), &officer, turn); err == nil {
		t.Fatal("the interrupted finish must report the injected failure")
	}
	f.mem.failDelete = nil
	// The admission marker's exact version is now verifiably gone while its
	// listing ref survives - but the loss is PLAN-BACKED.
	f.vanishTurnAdmission("purging")
	h, err := f.placeHold("carol", "plan-backed coverage", f.u["alice"])
	if err != nil {
		t.Fatalf("plan-backed admission marker loss must not block coverage: %v", err)
	}
	if h.State != records.HoldEffective {
		t.Fatalf("hold state %s", h.State)
	}
	key := f.objectKey(evidence.SHA256(shared))
	version := f.mem.objectVersion(key)
	if version == "" {
		t.Fatal("shared object version missing before coverage")
	}
	if f.mem.holdState(key, version) != "ON" {
		t.Fatal("the plan-backed turn's surviving shared version must be protected")
	}
}
