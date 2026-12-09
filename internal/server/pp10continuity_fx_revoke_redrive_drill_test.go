//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-REVOKE-REDRIVE", drillFXRevokeRedrive})
}

// f9Wire belongs exclusively to one serving client. Operator observations
// use a different client and do not pass through this transport.
type f9Wire struct {
	base                  http.RoundTripper
	fx                    *pp10ContinuityFixture
	armed                 bool
	wantChain             bool
	tenant                string
	baselineID            int64
	wantDigest            []byte
	heads, chains, faults int
	deliveredHeads        int
	appends               []authority.AppendRequest
	gateHead              authority.HeadInfo
	gateChain             []authority.Record
	auditID               int64
	failure               error
}

func (w *f9Wire) RoundTrip(req *http.Request) (*http.Response, error) {
	var raw []byte
	if req.Body != nil {
		var err error
		raw, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
	}
	if req.URL.Path == "/append" {
		var a authority.AppendRequest
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		w.appends = append(w.appends, a)
	}
	if !w.armed {
		resp, err := w.base.RoundTrip(req)
		if err == nil && req.URL.Path == "/head" && resp.StatusCode == http.StatusOK {
			w.deliveredHeads++
		}
		return resp, err
	}
	if req.URL.Path != "/head" && req.URL.Path != "/chain" {
		w.failure = fmt.Errorf("unexpected serving request %s during refusal", req.URL.Path)
		return nil, w.failure
	}
	var peer struct {
		TenantID string             `json:"tenant_id"`
		Peer     authority.PeerAuth `json:"peer"`
	}
	if err := json.Unmarshal(raw, &peer); err != nil || peer.TenantID != w.tenant || peer.Peer.Lineage == nil || peer.Peer.Operator != nil {
		w.failure = fmt.Errorf("incorrect serving request identity path=%s: %v", req.URL.Path, err)
		return nil, w.failure
	}
	if req.URL.Path == "/head" {
		w.heads++
		if w.heads == 2 {
			// The resolver enters only after the transaction's audit commit.
			// Query through a separate owner pool before failing its Head.
			id, err := f9ObserveUnknown(req.Context(), w.fx, w.baselineID, w.wantDigest)
			if err != nil || w.chains != boolInt(w.wantChain) {
				w.failure = fmt.Errorf("resolver arrived without exact committed refusal or gate calls: id=%d chains=%d err=%v", id, w.chains, err)
				return nil, w.failure
			}
			w.auditID, w.faults = id, w.faults+1
			return nil, errors.New("f9 injected resolver-only transport failure")
		}
		if w.heads != 1 {
			w.failure = errors.New("unexpected extra head")
			return nil, w.failure
		}
	} else {
		w.chains++
		if w.heads != 1 || !w.wantChain || w.chains != 1 {
			w.failure = errors.New("unexpected gate chain order")
			return nil, w.failure
		}
	}
	resp, err := w.base.RoundTrip(req)
	if err != nil {
		w.failure = fmt.Errorf("gate transport: %w", err)
		return nil, w.failure
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		w.failure = err
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	if resp.StatusCode != http.StatusOK {
		w.failure = fmt.Errorf("gate %s status=%d", req.URL.Path, resp.StatusCode)
		return nil, w.failure
	}
	if req.URL.Path == "/head" {
		if err = json.Unmarshal(b, &w.gateHead); err != nil || w.gateHead.GenesisDigest != w.fx.genesis.GenesisDigest {
			w.failure = fmt.Errorf("gate head genesis/decode: %v", err)
			return nil, w.failure
		}
	} else {
		var result struct {
			Records []authority.Record `json:"records"`
		}
		if err = json.Unmarshal(b, &result); err != nil {
			w.failure = err
			return nil, err
		}
		w.gateChain = result.Records
	}
	return resp, nil
}

// f9ObserveUnknown is shared by the independent unarmed control and the
// measured requests. It observes all new tenant rows, not only matching rows.
func f9ObserveUnknown(ctx context.Context, fx *pp10ContinuityFixture, after int64, digest []byte) (int64, error) {
	var total, matches int
	var id int64
	err := fx.audit.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE action='refusal' AND outcome='unknown' AND detail_digest=$3),coalesce(max(id) FILTER (WHERE action='refusal' AND outcome='unknown' AND detail_digest=$3),0) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id>$2`, fx.http.e.tenant, after, digest).Scan(&total, &matches, &id)
	if err != nil || total != 1 || matches != 1 || id <= after {
		return 0, fmt.Errorf("unknown observer: total=%d matches=%d id=%d after=%d err=%v", total, matches, id, after, err)
	}
	return id, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// Install a fresh serving client only after the old client is quiescent.
// The same client is used by the reconstructed inspection and HTTP stack.
func f9Compose(t *testing.T, fx *pp10ContinuityFixture, rig *drillRig) (*f9Wire, *records.SyntheticInspection) {
	t.Helper()
	w := &f9Wire{base: rig.transport, fx: fx, tenant: fx.http.e.tenant}
	fx.serving = authority.NewClient(rig.acURL, rig.genesis.DeploymentID, rig.genesis.GenesisDigest, rig.vk, w).WithLineage(fx.lineage)
	gate := records.NewAuthorityGate(fx.serving)
	ins, err := records.NewGatedSyntheticInspectionStore(fx.http.ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	reads, err := records.NewSyntheticProtectedReadStore(fx.http.ctx, ins, fx.http.identity)
	if err != nil {
		t.Fatal(err)
	}
	if err = records.CheckSyntheticPolicySeed(fx.http.ctx, fx.http.service.Store.DB); err != nil {
		t.Fatal(err)
	}
	auth := &Auth{Verifier: fx.http.e.auth.Verifier, Store: &store.Store{DB: fx.http.identity}, Logf: func(string, ...any) {}}
	fx.http.h = syntheticInspectionMux(auth, fx.http.service, ins, true, reads)
	fx.http.foreign = fx.http.h
	fx.readStore = reads
	t.Cleanup(func() { w.armed = false })
	return w, ins
}

func f9Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = fx.operator.VerifyChain(chain, h); err != nil {
		t.Fatal(err)
	}
	if len(chain) == 0 || uint64(len(chain)) != h.SlotHead || chain[0].PrevDigest != h.GenesisDigest {
		t.Fatal("incomplete chain")
	}
	var positioned authority.Digest
	for i, record := range chain {
		if record.Slot != uint64(i+1) || record.TenantID != tenant {
			t.Fatal("noncontiguous chain")
		}
		if record.Kind.IsAuthority() {
			positioned = record.Digest
		}
	}
	if positioned != h.AuthorityHeadDigest {
		t.Fatal("positioned chain digest mismatch")
	}
	return h, chain
}

func f9Identity(t *testing.T, fx *pp10ContinuityFixture) string {
	t.Helper()
	var db, sys, schema string
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT current_database(),system_identifier::text,current_schema() FROM pg_control_system()`).Scan(&db, &sys, &schema); err != nil {
		t.Fatal(err)
	}
	return db + "/" + sys + "/" + schema
}

func f9ResetPools(fx *pp10ContinuityFixture) {
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.http.e.st.DB.Reset()
	fx.guarded.Reset()
}

func f9Snapshot(t *testing.T, rig *drillRig, fx *pp10ContinuityFixture) {
	t.Helper()
	drillSignal(t, rig, "q08-snapshot", "")
	drillWait(t, rig, "q08-snapshot")
	f9ResetPools(fx)
}
func f9Rollback(t *testing.T, rig *drillRig, fx *pp10ContinuityFixture) {
	t.Helper()
	drillSignal(t, rig, "q08-rollback", "")
	drillWait(t, rig, "q08-rollback")
	f9ResetPools(fx)
}

type f9Pending struct {
	position                                                             uint64
	kind, subKind, table, grant, actor, project, matter, intent, binding string
	digest                                                               []byte
}

func f9ReadPending(t *testing.T, fx *pp10ContinuityFixture) f9Pending {
	t.Helper()
	var p f9Pending
	err := fx.audit.QueryRow(fx.http.ctx, `SELECT position,kind,coalesce(sub_kind,''),grant_table,coalesce(grant_id::text,''),coalesce(actor_id::text,''),coalesce(project_id::text,''),coalesce(matter_id::text,''),intent_id,db_binding,governing_digest FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&p.position, &p.kind, &p.subKind, &p.table, &p.grant, &p.actor, &p.project, &p.matter, &p.intent, &p.binding, &p.digest)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&count); err != nil || count != 1 {
		t.Fatalf("pending row census count=%d err=%v", count, err)
	}
	return p
}

// Bind every field used by transitionIdentity, excluding only the before image.
func f9AssertIntent(t *testing.T, p f9Pending, chain []authority.Record) {
	t.Helper()
	want := authority.TransitionPayload{Kind: p.kind, SubKind: p.subKind, GrantTable: p.table, GrantID: p.grant, ActorID: p.actor, RequestedBy: p.actor, ProjectID: p.project, MatterID: p.matter, IntentID: p.intent}
	matches := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindIntent {
			continue
		}
		var ip authority.IntentPayload
		if err := json.Unmarshal(rec.Payload, &ip); err != nil {
			t.Fatalf("invalid signed intent: %v", err)
		}
		if ip.IntentID != p.intent {
			continue
		}
		matches++
		ip.Transition.Applied = nil
		if !reflect.DeepEqual(ip.Transition, want) {
			t.Fatalf("signed intent identity differs from full pending tuple: got=%+v want=%+v", ip.Transition, want)
		}
	}
	if matches != 1 {
		t.Fatalf("matching signed intent count=%d want=1", matches)
	}
}

func f9Interrupted(t *testing.T, fx *pp10ContinuityFixture, w *f9Wire, target pp10Surface, initial authority.HeadInfo, prefix []authority.Record) (f9Pending, authority.HeadInfo, []authority.Record) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	start := len(w.appends)
	calls := 0
	records.TransitionFault = func(phase int) bool {
		if phase == 1 {
			calls++
			return true
		}
		return false
	}
	t.Cleanup(func() { records.TransitionFault = nil })
	body := fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(target), "", 503)
	records.TransitionFault = nil
	if body != "{\"error\":\"unavailable\"}\n" || calls != 1 {
		t.Fatal("original revoke did not return at phase 1")
	}
	appended := w.appends[start:]
	if len(appended) != 1 || appended[0].Kind != authority.KindIntent {
		t.Fatalf("expected one intent and zero phase-2 append: %v", appended)
	}
	p := f9ReadPending(t, fx)
	pos, ack := drillMarkers(t, fx)
	var revoked bool
	if err := fx.audit.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, tenant, target.Grant).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	gov, err := records.GoverningDigest(ctx, fx.audit, tenant)
	if err != nil || !revoked || p.position != pos || pos != ack+1 || ack != initial.AuthorityHead || p.kind != "revoke" || p.table != "synthetic_membership_grants" || p.grant != target.Grant || p.actor != fx.http.e.users["erin"] || p.intent == "" || p.binding == "" || !bytes.Equal(p.digest, gov[:]) {
		t.Fatalf("phase 1 binding failed: %+v pos=%d ack=%d revoked=%v err=%v", p, pos, ack, revoked, err)
	}
	h, chain := f9Chain(t, fx)
	if h.AuthorityHead != ack || len(h.UnresolvedIntents) != 1 || h.UnresolvedIntents[0] != p.intent || len(chain) != len(prefix)+1 || !reflect.DeepEqual(chain[:len(prefix)], prefix) || h.SlotHead != initial.SlotHead+1 {
		t.Fatal("phase-0 intent/chain mismatch")
	}
	f9AssertIntent(t, p, chain)
	return p, h, chain
}

func f9Refusal(t *testing.T, fx *pp10ContinuityFixture, w *f9Wire, s pp10Surface, p f9Pending, h authority.HeadInfo, chain []authority.Record, wantChain bool) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	var lastID int64
	if err := fx.audit.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1`, tenant).Scan(&lastID); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]any{string(records.GateClosedTransition), h.AuthorityHead, h.AuthorityHeadDigest.String()})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	w.armed, w.wantChain, w.baselineID, w.wantDigest = true, wantChain, lastID, sum[:]
	w.heads, w.chains, w.faults, w.auditID, w.failure = 0, 0, 0, 0, nil
	w.gateChain = nil
	beforeAllow := pp10SurfaceAllows(t, fx, s)
	body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", 503)
	w.armed = false
	if body != "{\"error\":\"unavailable\"}\n" || w.failure != nil || w.heads != 2 || w.chains != boolInt(wantChain) || w.faults != 1 || w.auditID <= lastID || pp10SurfaceAllows(t, fx, s) != beforeAllow {
		t.Fatalf("%s refusal event mismatch body=%q head/chain/fault=%d/%d/%d audit=%d err=%v", s.ID, body, w.heads, w.chains, w.faults, w.auditID, w.failure)
	}
	if w.gateHead.GenesisDigest != h.GenesisDigest || w.gateHead.AuthorityHead != h.AuthorityHead || w.gateHead.AuthorityHeadDigest != h.AuthorityHeadDigest || w.gateHead.SlotHead != h.SlotHead || !reflect.DeepEqual(w.gateHead.UnresolvedIntents, h.UnresolvedIntents) {
		t.Fatal("gate head differs from operator witness")
	}
	if wantChain && (!reflect.DeepEqual(w.gateChain, chain) || fx.serving.VerifyChain(w.gateChain, w.gateHead) != nil) {
		t.Fatal("genuine gate chain differs from verified chain")
	}
	if wantChain {
		f9AssertIntent(t, p, w.gateChain)
	}
	id, err := f9ObserveUnknown(ctx, fx, lastID, sum[:])
	if err != nil || id != w.auditID {
		t.Fatalf("refusal observer mismatch id=%d want=%d err=%v", id, w.auditID, err)
	}
	h2, c2 := f9Chain(t, fx)
	if !reflect.DeepEqual(h, h2) || !reflect.DeepEqual(chain, c2) {
		t.Fatal("refusal changed independent head/chain")
	}
	t.Logf("F9_REFUSAL surface=%s actor=%s grant=%s tenant=%s audit=%d gate_head=1 gate_chain=%d resolver_failure=1", s.ID, fx.http.e.users["alice"], s.Grant, tenant, w.auditID, w.chains)
}

func f9Resolve(t *testing.T, fx *pp10ContinuityFixture, w *f9Wire, ins *records.SyntheticInspection, target pp10Surface, p f9Pending, h authority.HeadInfo, chain []authority.Record) {
	t.Helper()
	start := len(w.appends)
	beforeHeads := w.deliveredHeads
	ins.ResolveOutstanding(fx.http.ctx, fx.http.e.tenant)
	if w.deliveredHeads <= beforeHeads {
		t.Fatal("disarmed resolver did not deliver a successful Head to AC")
	}
	h2, c2 := f9Chain(t, fx)
	if len(c2) != len(chain)+1 || !reflect.DeepEqual(c2[:len(chain)], chain) || h2.SlotHead != h.SlotHead+1 || len(h2.UnresolvedIntents) != 0 {
		t.Fatal("resolver did not append exactly one terminal")
	}
	term := c2[len(c2)-1]
	if term.PrevDigest != chain[len(chain)-1].Digest {
		t.Fatal("terminal predecessor mismatch")
	}
	if term.Kind == authority.KindRevoke {
		gov, err := records.GoverningDigest(fx.http.ctx, fx.audit, fx.http.e.tenant)
		if err != nil || term.GoverningDigest != gov {
			t.Fatalf("terminal governing digest mismatch: %v", err)
		}
	}
	switch term.Kind {
	case authority.KindRevoke:
		var payload authority.TransitionPayload
		if json.Unmarshal(term.Payload, &payload) != nil || payload.IntentID != p.intent || payload.GrantID != p.grant || payload.GrantTable != p.table || payload.ActorID != p.actor || term.Position != p.position {
			t.Fatal("terminal revoke binding mismatch")
		}
	case authority.KindCancel:
		var payload authority.CancelPayload
		if json.Unmarshal(term.Payload, &payload) != nil || payload.IntentID != p.intent || payload.ActorID != p.actor || (payload.Reason != "subject_absent" && payload.Reason != "already_effect") {
			t.Fatal("terminal cancel binding/reason mismatch")
		}
		fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(target), "", 204)
		replayedHead, replayed := f9Chain(t, fx)
		if len(replayed) != len(c2)+2 || !reflect.DeepEqual(replayed[:len(c2)], c2) || replayedHead.SlotHead != h2.SlotHead+2 {
			t.Fatal("re-driven revoke did not append an intent and terminal")
		}
		var replayIntent authority.IntentPayload
		var replayTerminal authority.TransitionPayload
		intentRecord, terminalRecord := replayed[len(c2)], replayed[len(c2)+1]
		if intentRecord.Kind != authority.KindIntent || terminalRecord.Kind != authority.KindRevoke || json.Unmarshal(intentRecord.Payload, &replayIntent) != nil || json.Unmarshal(terminalRecord.Payload, &replayTerminal) != nil || replayIntent.IntentID == "" || replayIntent.Transition.GrantID != p.grant || replayIntent.Transition.GrantTable != p.table || replayIntent.Transition.ActorID != p.actor || replayTerminal.IntentID != replayIntent.IntentID || replayTerminal.GrantID != p.grant || replayTerminal.GrantTable != p.table || replayTerminal.ActorID != p.actor || terminalRecord.PrevDigest != intentRecord.Digest {
			t.Fatal("re-driven signed revoke is not bound to original target and actor")
		}
	default:
		t.Fatalf("unexpected terminal kind %s", term.Kind)
	}
	if len(w.appends) == start {
		t.Fatal("resolver produced no serving append")
	}
	pos, ack := drillMarkers(t, fx)
	var n int
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&n); err != nil || n != 0 || pos != ack {
		t.Fatalf("pending not resolved p/a=%d/%d n=%d err=%v", pos, ack, n, err)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	if body := pp10SurfaceRead(t, fx, target, 404); body != "{\"error\":\"not found\"}\n" {
		t.Fatalf("target 404 body=%q", body)
	}
}

// f9TeardownContract is a machine-readable controller prerequisite, not an
// executable cleanup or a receipt. A separate controller must perform and
// record it; the row cannot verify host paths or Docker resource absence.
var f9TeardownContract = struct {
	Scope        string `json:"scope"`
	Preflight    string `json:"preflight"`
	Launch       string `json:"launch"`
	Discovery    string `json:"discovery"`
	Evidence     string `json:"evidence"`
	Resources    string `json:"resources"`
	Paths        string `json:"paths"`
	Verification string `json:"verification"`
	Recovery     string `json:"recovery"`
}{
	Scope:        "This is a **pre-run prerequisite**, not a run receipt or execution authorization. Use it only for `Q-FX-REVOKE-REDRIVE`; do not run the driver directly without this controller procedure. The existing driver owns Docker acquisition and its normal cleanup; this procedure supplements it for its four retained attempt paths and failures before its EXIT trap is installed. Never use pruning, wildcard removal, or another attempt's paths.",
	Preflight:    "1. A single controller creates a new, empty `0700`, invoking-UID-owned parent `BASE` by exclusive `mkdir` under an existing private, invoking-UID-owned non-symlink directory. Create a separate new empty `0700` `EVIDENCE` outside `BASE`, and a private controller log there. Record absolute paths, uid/gid, directory device/inode, exact candidate `HEAD`, and a fresh `NS` matching `^[a-z0-9][a-z0-9-]{0,31}$` in an immutable preflight receipt. Verify no symlink component or nested mount, the source worktree is clean and `HEAD` matches the approved commit, and `BASE` is empty. Refuse collisions; do not reuse old directories. The exact namespace names are `$NS-net`, `$NS-pgA`, `$NS-pgB`, `$NS-ac`, `$NS-go`; inventory all containers and networks and refuse if any name already exists. Retain these inventories and do not remove colliding resources.",
	Launch:       "2. Launch precisely one driver, in the foreground under a supervising controller which remains alive until its children have exited, recording its raw stdout/stderr and exit without exposing credentials:\n\n   ```sh\n   PP10_EXPECT_HEAD=\"$HEAD\" PP10_DRILL_NAMESPACE=\"$NS\" \\\n   PP10_DRILL_WORK=\"$BASE\" PP10_DRILL_EVIDENCE=\"$EVIDENCE\" \\\n   scripts/pp10_drill.sh Q-FX-REVOKE-REDRIVE\n   ```\n\n   No other process may write `BASE` or use `NS`. The parent is unique to this single invocation, even on retries. Preserve an interrupted driver and its child PID/start-time identity; never launch a duplicate against its resources.",
	Discovery:    "3. Once preparation starts, discover the **literal** `RUN_ID` from the direct children `attempt-$RUN_ID`, `private-$RUN_ID`, `acstore-$RUN_ID`, `source-$RUN_ID` in the previously empty owned parent, and cross-check the driver's printed preparation/cleanup log, `W/out/source-manifest.json` producer SHA and any `volume-ownership.txt` or cleanup readback that exist. Require a single suffix matching the driver's `YYYYMMDDTHHMMSSZ-<pid>-<16 hex>` construction and record each existing direct child's path, owner, device/inode and type before taking action. `W`, `PRIVATE`, `ACSTORE`, `SOURCE` mean those exact four names. A subset is legitimate on partial preparation failure; unknown children, multiple suffixes, symlinks, changed base identity or inconsistent observations mean **STOP without deletion** for human disposition. If `BASE` is still empty and no preparation identifier exists, record that outcome; the driver creates Docker resources only after successful preparation. Do not infer ownership of pre-existing Docker resources from names alone.",
	Evidence:     "4. Record the driver's primary exit, whether its own cleanup/trap and evidence-preservation marker completed, and the separate cleanup result. Before removing paths, preserve `W/out` regular evidence (source manifest, producer stamp if present, result JSON, driver/test logs, database identities, volume ownership and cleanup readback) plus `W/markers` marker evidence and the controller log under the unique `EVIDENCE`, with private permissions. Reject symlinked or non-regular evidence entries; copy without following links, hash source and copy and compare them. Preserve partial logs without inventing missing results. Do **not** copy `PRIVATE`, `$W/client-tls`, `$W/test.env`, `ACSTORE`, source tree, or database snapshots into retained evidence. If evidence copy/hash fails, retain all paths, record failure and stop; do not claim cleanup success.",
	Resources:    "5. Inventory exact container/network names and volumes `pp10-$RUN_ID-pga` and `pp10-$RUN_ID-pgb`. The fixture schemas and roles belong only to these disposable clusters; preserve their known identifiers from test/driver logs, and prove their backing clusters and volumes absent rather than touching a resident PostgreSQL. For each present resource, inspect its `pp10-run` label and remove **only** if it equals the recorded `RUN_ID` (containers first, then exact volumes, then network). A mismatched or missing label is unowned: leave it alone, mark cleanup blocked and stop before path deletion. A Docker inventory/inspect error is unknown, never absence. Verify by fresh successful full container, network and volume inventories that all four named containers, the network and both exact volume names are absent. This supplements the driver's own readback and covers partial setup. A surviving owned process, mount or container means stop and do not remove its paths.",
	Paths:        "6. Recheck the original `BASE` device/inode, invoking-UID ownership, `0700` mode and no symlink/nested mount, the exact recorded direct-child device/inode/type, and that the only children are the recorded subset of the four names for this `RUN_ID`. Confirm no live process has a working directory or open file under them; if uncertain, stop. Since PostgreSQL snapshot and AC-store contents may be root-owned, remove only these already-bound literal direct-child paths using a bounded root helper with `--network none`, `BASE` as its **sole writable bind mount**, and no Docker socket; pass each exact child name as a separate argument and refuse `/`, `.`, `..`, slashes, links or unexpected names. Never recursively operate on `BASE` itself or an unverified child. Do not change permissions on retained evidence or foreign paths.",
	Verification: "7. Verify fresh `lstat`/directory listing proves each of the four exact paths absent and the original `BASE` empty, then remove that empty owned directory with `rmdir` and verify its absence. Retain the separate evidence directory. Save before/after inventories, exact removal targets and labels, path absence results, evidence checksums, the primary exit and an independent teardown exit in `EVIDENCE`. Fail closed if any inventory, deletion, verification or evidence retention failed; report both exits even if the primary failed. Do not represent a partial or missing readback as successful teardown.",
	Recovery:     "If the supervising controller is killed, a later human may resume only from the private preflight and acquisition records after verifying controller/driver termination and the same base inode; a stale timestamp or matching basename alone is not ownership. If `RUN_ID` or provenance cannot be uniquely established, retain the material and escalate rather than deleting it. No physical attempt or absence result is asserted by this document.",
}

// Emit before the first row fixture is acquired. The driver has already
// provisioned its infrastructure; its preflight and partial-setup procedure
// remain controller obligations, including when this row never starts.
func f9EmitTeardownContract(t *testing.T, rig *drillRig) {
	t.Helper()
	out := filepath.Dir(rig.results)
	manifestBytes, err := os.ReadFile(filepath.Join(out, "source-manifest.json"))
	if err != nil {
		t.Fatalf("F9 source manifest: %v", err)
	}
	var manifest struct {
		SourceDirectory string `json:"source_directory"`
		ProducerSHA     string `json:"producer_sha"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatalf("F9 source manifest decoding: %v", err)
	}
	source := manifest.SourceDirectory
	runID := strings.TrimPrefix(filepath.Base(source), "source-")
	if !filepath.IsAbs(source) || filepath.Clean(source) != source || filepath.Base(source) != "source-"+runID || !regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]+-[0-9a-f]{16}$`).MatchString(runID) || manifest.ProducerSHA != os.Getenv("PP10_PRODUCER_SHA") {
		t.Fatal("F9 source manifest has invalid attempt identity")
	}
	ownership, err := os.ReadFile(filepath.Join(out, "volume-ownership.txt"))
	if err != nil {
		t.Fatalf("F9 volume ownership: %v", err)
	}
	wantOwnership := fmt.Sprintf("volume pp10-%s-pga pp10-run=%s\nvolume pp10-%s-pgb pp10-run=%s\n", runID, runID, runID, runID)
	if string(ownership) != wantOwnership {
		t.Fatal("F9 volume ownership does not match attempt")
	}
	type resource struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		PostRun    string `json:"post_run_assertion"`
		Obligation string `json:"teardown_obligation"`
	}
	path := filepath.Join(out, "contract-"+runID+".json")
	file, err := os.CreateTemp(out, ".f9-contract-*.tmp")
	if err != nil {
		t.Fatalf("F9 teardown contract create: %v", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()

	// The driver binds the attempt work directory at the parent of out. Map
	// only paths visible beneath that bind to the manifest-derived host path.
	work := filepath.Dir(out)
	hostWork := filepath.Join(filepath.Dir(source), "attempt-"+runID)
	var resources []resource
	for _, visible := range []string{rig.store, rig.markers, rig.results, path, file.Name()} {
		rel, err := filepath.Rel(work, visible)
		if err != nil || !filepath.IsAbs(work) || !filepath.IsAbs(visible) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Fatal("F9 test-visible path outside attempt work directory")
		}
		resources = append(resources, resource{"host_path", filepath.Join(hostWork, rel), "absent after evidence retention and controller cleanup", "controller preserves evidence and removes only identity-verified owned attempt path per procedure"})
	}
	for _, entry := range []struct{ name, dsn string }{
		{"serving", os.Getenv("CHARTER_TEST_DATABASE_URL")},
		{"restored_copy", rig.copyURL},
	} {
		cfg, err := pgx.ParseConfig(entry.dsn)
		if err != nil || entry.dsn == "" || cfg.Host == "" || cfg.Database == "" || cfg.User == "" {
			t.Fatalf("F9 invalid %s database identity", entry.name)
		}
		identity := fmt.Sprintf("%s host=%s port=%d database=%s user=%s", entry.name, cfg.Host, cfg.Port, cfg.Database, cfg.User)
		resources = append(resources, resource{"database_connection", identity, "fixture schemas and roles absent with disposable backing clusters", "fixture cleanup and controller verifies disposable backing clusters absent"})
	}
	resources = append(resources, resource{"table", "f9_owned_marker", "absent from the pending-image fixture schema", "row cleanup drops table and reads back absence"})
	contract, err := json.MarshalIndent(struct {
		AttemptID        string     `json:"attempt_id"`
		DockerLayerOwner string     `json:"docker_layer_owner"`
		Resources        []resource `json:"resources"`
		InProcess        []string   `json:"in_process_teardown_obligations"`
		Procedure        any        `json:"controller_procedure"`
	}{runID, "controller", resources, []string{"disarm each serving transport", "clear records.TransitionFault", "drop f9_owned_marker and verify absence"}, f9TeardownContract}, "", "  ")
	if err != nil {
		t.Fatalf("F9 teardown contract encoding: %v", err)
	}
	contract = append(contract, '\n')
	_, writeErr := file.Write(contract)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatalf("F9 teardown contract write: write=%v close=%v", writeErr, closeErr)
	}
	// Publish a complete file without replacing an existing attempt artifact.
	if err := os.Link(file.Name(), path); err != nil {
		t.Fatalf("F9 teardown contract publish: %v", err)
	}
	t.Cleanup(func() {
		actual, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(actual, contract) {
			t.Errorf("F9 emitted teardown contract readback mismatch: %v", err)
		}
		if records.TransitionFault != nil {
			t.Error("F9 transition fault remained armed after cleanup")
		}
		t.Logf("F9_TEARDOWN_PREREQUISITE %s", contract)
	})
}

func drillFXRevokeRedrive(t *testing.T, rig *drillRig) string {
	f9EmitTeardownContract(t, rig)
	// A third, isolated tenant calibrates the very same audit observer before
	// any failure interceptor is armed in either physical-image case.
	if !t.Run("unarmed-refusal-audit-calibration", func(t *testing.T) {
		key, err := authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		fx := newPP10DrillFixture(t, rig, key)
		target := pp10SurfaceByID(t, pp10AllSurfaces(t, fx), "M")
		pp10SurfaceRead(t, fx, target, 200)
		w, _ := f9Compose(t, fx, rig)
		initial, prefix := f9Chain(t, fx)
		p, h, chain := f9Interrupted(t, fx, w, target, initial, prefix)
		var baseline int64
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT coalesce(max(id),0) FROM synthetic_recovery_audit WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&baseline); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal([]any{string(records.GateClosedTransition), h.AuthorityHead, h.AuthorityHeadDigest.String()})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		if id, err := f9ObserveUnknown(fx.http.ctx, fx, baseline, digest[:]); err == nil {
			t.Fatalf("observer accepted no new refusal: %d", id)
		}
		allow, heads, appends := pp10SurfaceAllows(t, fx, target), w.deliveredHeads, len(w.appends)
		if w.armed {
			t.Fatal("calibration unexpectedly armed")
		}
		body := fx.http.call(t, "alice", http.MethodGet, target.Path, "", 503)
		if body != "{\"error\":\"unavailable\"}\n" || w.armed || w.faults != 0 || w.deliveredHeads < heads+2 || pp10SurfaceAllows(t, fx, target) != allow {
			t.Fatal("unarmed actual refusal did not execute correctly")
		}
		id, err := f9ObserveUnknown(fx.http.ctx, fx, baseline, digest[:])
		if err != nil || id <= baseline {
			t.Fatalf("unarmed observer calibration failed id=%d err=%v", id, err)
		}
		h2, c2 := f9Chain(t, fx)
		if len(c2) != len(chain)+1 || !reflect.DeepEqual(c2[:len(chain)], chain) || h2.SlotHead != h.SlotHead+1 || len(h2.UnresolvedIntents) != 0 || len(w.appends) != appends+1 {
			t.Fatal("unarmed resolver did not append exactly one terminal")
		}
		terminal := c2[len(c2)-1]
		var tr authority.TransitionPayload
		if terminal.Kind != authority.KindRevoke || terminal.Position != p.position || terminal.PrevDigest != chain[len(chain)-1].Digest || !bytes.Equal(terminal.GoverningDigest[:], p.digest) || json.Unmarshal(terminal.Payload, &tr) != nil || tr.IntentID != p.intent || tr.GrantID != p.grant || tr.GrantTable != p.table || tr.ActorID != p.actor {
			t.Fatal("unarmed calibration terminal mismatch")
		}
		pp10RequireGateState(t, fx, records.GateOpenCurrent)
		if pp10SurfaceRead(t, fx, target, 404) != "{\"error\":\"not found\"}\n" {
			t.Fatal("calibration target did not remain revoked")
		}
		t.Logf("F9_UNARMED_UNKNOWN tenant=%s actor=%s grant=%s audit=%d", fx.http.e.tenant, fx.http.e.users["alice"], target.Grant, id)
	}) {
		t.FailNow()
	}
	if !t.Run("main-pre-revoke-checkpoint", func(t *testing.T) {
		key, err := authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		fx := newPP10DrillFixture(t, rig, key)
		surfaces := pp10AllSurfaces(t, fx)
		for _, s := range surfaces {
			pp10SurfaceRead(t, fx, s, 200)
		}
		target := pp10SurfaceByID(t, surfaces, "M")
		w, _ := f9Compose(t, fx, rig)
		identity := f9Identity(t, fx)
		pos, ack, digest, root := pp10ImageMarkers(t, fx)
		initial, prefix := f9Chain(t, fx)
		if pos != ack || initial.AuthorityHead != ack || !bytes.Equal(digest, initial.AuthorityHeadDigest[:]) || len(initial.UnresolvedIntents) != 0 {
			t.Fatal("checkpoint not open")
		}
		f9Snapshot(t, rig, fx)
		p, h, chain := f9Interrupted(t, fx, w, target, initial, prefix)
		f9Rollback(t, rig, fx)
		pos2, ack2, digest2, root2 := pp10ImageMarkers(t, fx)
		if f9Identity(t, fx) != identity || pos2 != pos || ack2 != ack || !bytes.Equal(digest, digest2) || !bytes.Equal(root, root2) {
			t.Fatal("rollback identity/checkpoint mismatch")
		}
		var revoked bool
		var n int
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target.Grant).Scan(&revoked); err != nil || revoked {
			t.Fatalf("rollback target not restored: %v", err)
		}
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&n); err != nil || n != 0 {
			t.Fatal("rollback retained pending")
		}
		h2, c2 := f9Chain(t, fx)
		if !reflect.DeepEqual(h, h2) || !reflect.DeepEqual(chain, c2) || h.AuthorityHead != ack2 || len(h.UnresolvedIntents) != 1 || h.UnresolvedIntents[0] != p.intent {
			t.Fatal("rollback changed authority intent")
		}
		w, ins := f9Compose(t, fx, rig)
		for _, s := range surfaces {
			f9Refusal(t, fx, w, s, p, h, chain, false)
		}
		f9Resolve(t, fx, w, ins, target, p, h, chain)
		for _, s := range surfaces {
			if s.ID != "M" {
				pp10SurfaceRead(t, fx, s, 200)
			}
		}
	}) {
		t.FailNow()
	}
	if !t.Run("pending-image-chain-calibration", func(t *testing.T) {
		key, err := authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		fx := newPP10DrillFixture(t, rig, key)
		surfaces := pp10AllSurfaces(t, fx)
		target := pp10SurfaceByID(t, surfaces, "M")
		pp10SurfaceRead(t, fx, target, 200)
		fx.http.exec(t, `CREATE TABLE f9_owned_marker (id integer PRIMARY KEY, value integer NOT NULL); INSERT INTO f9_owned_marker VALUES (1,10)`)
		t.Cleanup(func() {
			if _, err := fx.audit.Exec(fx.http.ctx, `DROP TABLE IF EXISTS f9_owned_marker`); err != nil {
				t.Errorf("owned marker cleanup: %v", err)
				return
			}
			var absent bool
			if err := fx.audit.QueryRow(fx.http.ctx, `SELECT to_regclass('f9_owned_marker') IS NULL`).Scan(&absent); err != nil || !absent {
				t.Errorf("owned marker cleanup readback: absent=%t err=%v", absent, err)
			}
		})
		w, ins := f9Compose(t, fx, rig)
		identity := f9Identity(t, fx)
		initial, prefix := f9Chain(t, fx)
		p, h, chain := f9Interrupted(t, fx, w, target, initial, prefix)
		cpPos, cpAck, cpDigest, cpRoot := pp10ImageMarkers(t, fx)
		f9Snapshot(t, rig, fx)
		fx.http.exec(t, `UPDATE f9_owned_marker SET value=20 WHERE id=1`)
		var marker int
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT value FROM f9_owned_marker WHERE id=1`).Scan(&marker); err != nil || marker != 20 {
			t.Fatal("marker sensitivity failed")
		}
		f9Rollback(t, rig, fx)
		if err := fx.audit.QueryRow(fx.http.ctx, `SELECT value FROM f9_owned_marker WHERE id=1`).Scan(&marker); err != nil || marker != 10 || f9Identity(t, fx) != identity {
			t.Fatal("pending image rollback marker/identity mismatch")
		}
		restored := f9ReadPending(t, fx)
		pos, ack, afterDigest, afterRoot := pp10ImageMarkers(t, fx)
		if pos != cpPos || ack != cpAck || !bytes.Equal(cpDigest, afterDigest) || !bytes.Equal(cpRoot, afterRoot) {
			t.Fatal("restored pending image markers differ from checkpoint")
		}
		gov, err := records.GoverningDigest(fx.http.ctx, fx.audit, fx.http.e.tenant)
		var revoked bool
		if e := fx.audit.QueryRow(fx.http.ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, target.Grant).Scan(&revoked); e != nil {
			t.Fatal(e)
		}
		if !reflect.DeepEqual(p, restored) || pos != ack+1 || pos != p.position || h.AuthorityHead != ack || err != nil || !bytes.Equal(gov[:], p.digest) || !revoked {
			t.Fatal("restored pending image mismatch")
		}
		h2, c2 := f9Chain(t, fx)
		if !reflect.DeepEqual(h, h2) || !reflect.DeepEqual(chain, c2) {
			t.Fatal("control AC changed")
		}
		f9Refusal(t, fx, w, target, restored, h, chain, true)
		f9Resolve(t, fx, w, ins, target, p, h, chain)
	}) {
		t.FailNow()
	}
	return "physical pre-revoke rollback and separate physical pending-image chain calibration; four gated refusals and real resolution"
}
