//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-RECOVERY-READY", drillFXRecoveryReady})
}

// FX custody is a machine-readable, per-run handoff to the launching
// controller, not proof that any host or Docker resource was removed. The
// controller must bind this contract digest to the separately retained SOP.
const fxCustodyContractSHA256 = "30f5b3aed95eef324ca1dba994cfddfc73fbb08459c9280eb4c940a35a6b9a25"

type fxCustody struct {
	row      string
	runID    string
	source   string
	producer string
	binding  string
	events   []map[string]any
}

func (c *fxCustody) record(t *testing.T, event map[string]any) {
	t.Helper()
	c.events = append(c.events, event)
	data, err := json.Marshal(event)
	if err != nil {
		t.Errorf("FX custody event encoding: %v", err)
		return
	}
	t.Logf("FX_CUSTODY_RESOURCE %s", data)
}

// The driver's existing source manifest is an observation made inside the
// attempt; it is not a new marker or proof of external ownership. Unknown
// attempt binding never silently becomes a cleanup success.
func fxStartCustody(t *testing.T, rig *drillRig, row string) *fxCustody {
	t.Helper()
	c := &fxCustody{row: row, producer: os.Getenv("PP10_PRODUCER_SHA"), binding: "unknown", events: []map[string]any{}}
	if rig != nil && rig.results != "" {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(rig.results), "source-manifest.json"))
		var m struct {
			Producer string `json:"producer_sha"`
			Source   string `json:"source_directory"`
			Tree     string `json:"tree_oid"`
		}
		if err == nil && json.Unmarshal(raw, &m) == nil && m.Producer == c.producer && filepath.IsAbs(m.Source) && filepath.Clean(m.Source) == m.Source && regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(m.Tree) {
			name := filepath.Base(m.Source)
			if strings.HasPrefix(name, "source-") && regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9]+-[0-9a-f]{16}$`).MatchString(strings.TrimPrefix(name, "source-")) {
				c.runID, c.source, c.binding = strings.TrimPrefix(name, "source-"), m.Source, "source-manifest-observed-controller-verification-required"
			}
		}
	}
	c.record(t, map[string]any{"event": "fixture-setup-start", "row": row, "run_id": c.runID, "binding": c.binding, "producer_sha": c.producer})
	t.Cleanup(func() {
		contract := map[string]any{
			"version": "pp10-fx-custody-v1", "row_id": c.row, "producer_sha": c.producer,
			"run_id": c.runID, "source_directory": c.source, "attempt_binding": c.binding,
			"namespace": "controller-must-bind", "contract_sha256": fxCustodyContractSHA256,
			"contract_path":          "lanes/fb1-impl/FB1-CONTROLLER-CLEANUP-CONTRACT.md",
			"controller_obligations": []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"},
			"cleanup_proven":         false, "test_failed": t.Failed(), "events": c.events,
		}
		if c.runID != "" {
			base := filepath.Dir(c.source)
			contract["derived_candidate_paths"] = []string{filepath.Join(base, "attempt-"+c.runID), filepath.Join(base, "private-"+c.runID), filepath.Join(base, "acstore-"+c.runID), c.source}
			contract["derived_candidate_volume_names"] = []string{"pp10-" + c.runID + "-pga", "pp10-" + c.runID + "-pgb"}
			contract["docker_ownership_label"] = map[string]string{"key": "pp10-run", "value": c.runID}
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("FX custody contract encoding: %v", err)
			return
		}
		t.Logf("FX_CUSTODY %s", data)
		if rig == nil || rig.results == "" {
			t.Errorf("FX custody output path unavailable")
			return
		}
		path := filepath.Join(filepath.Dir(rig.results), "custody-"+strings.ToLower(row)+".json")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Errorf("FX custody receipt create: %v", err)
			return
		}
		if _, err = f.Write(append(data, '\n')); err != nil {
			_ = f.Close()
			t.Errorf("FX custody receipt write: %v", err)
			return
		}
		if err := f.Close(); err != nil {
			t.Errorf("FX custody receipt close: %v", err)
		}
	})
	return c
}

// Provision the guarded login in test code so its exact role cleanup is
// registered immediately after CREATE ROLE, before any grants/pool/bootstrap.
// The inherited newReadsHTTP fixture owns its own resources; an abort before
// it returns is explicitly unknown and belongs to the controller's disposable
// database/volume cleanup contract, not an unsafe name-pattern deletion.
func fxScopedGuardedPool(t *testing.T, f *membershipHTTP, c *fxCustody, scope string) *pgxpool.Pool {
	t.Helper()
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(random[:])
	role, password := "charter_syn_rcv_"+suffix, "guard-"+suffix
	schema := f.records.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" {
		t.Fatal("FX guarded schema unavailable")
	}
	owner := f.e.st.DB
	if _, err := owner.Exec(f.ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" LOGIN PASSWORD '"+password+"'"); err != nil {
		c.record(t, map[string]any{"event": "guarded-create-failed-ownership-unknown", "scope": scope, "role": role})
		t.Fatal("FX guarded role create failed; ownership may be unknown")
	}
	t.Cleanup(func() {
		if _, err := owner.Exec(context.Background(), "DROP OWNED BY "+pgx.Identifier{role}.Sanitize()); err != nil {
			c.record(t, map[string]any{"event": "guarded-role-cleanup-failed", "scope": scope, "role": role})
			t.Errorf("FX guarded role owned cleanup: %v", err)
			return
		}
		if _, err := owner.Exec(context.Background(), "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
			c.record(t, map[string]any{"event": "guarded-role-cleanup-failed", "scope": scope, "role": role})
			t.Errorf("FX guarded role drop: %v", err)
			return
		}
		var exists bool
		if err := owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil || exists {
			c.record(t, map[string]any{"event": "guarded-role-readback-unknown", "scope": scope, "role": role})
			t.Errorf("FX guarded role absence not verified: exists=%t error=%v", exists, err)
			return
		}
		c.record(t, map[string]any{"event": "guarded-role-absent-in-test", "scope": scope, "role": role})
	})
	c.record(t, map[string]any{"event": "guarded-role-created", "scope": scope, "role": role, "schema": schema})
	if _, err := owner.Exec(f.ctx, "GRANT charter_synthetic_recovery TO "+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(f.ctx, "GRANT USAGE ON SCHEMA "+pgx.Identifier{schema}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if err != nil || u == nil {
		t.Fatal("FX guarded database configuration invalid")
	}
	u.User = url.UserPassword(role, password)
	cfg, err := pgxpool.ParseConfig(u.String())
	if err != nil {
		t.Fatal("FX guarded pool configuration invalid")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_guarded"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal("FX guarded pool allocation failed")
	}
	t.Cleanup(func() {
		pool.Close()
		c.record(t, map[string]any{"event": "guarded-pool-closed", "scope": scope, "role": role})
	})
	c.record(t, map[string]any{"event": "guarded-pool-acquired", "scope": scope, "role": role})
	return pool
}

func fxScopedDrillFixture(t *testing.T, rig *drillRig, lineage *authority.LineageKey, c *fxCustody, scope string) *pp10ContinuityFixture {
	t.Helper()
	c.record(t, map[string]any{"event": "inherited-fixture-start", "scope": scope, "partial_setup_ownership": "controller-volume-boundary"})
	f := newReadsHTTP(t)
	c.record(t, map[string]any{"event": "inherited-fixture-observed", "scope": scope, "schema": f.e.st.DB.Config().ConnConfig.RuntimeParams["search_path"], "serving_role": f.records.Config().ConnConfig.User, "identity_role": f.identity.Config().ConnConfig.User, "tenant": f.e.tenant, "other_tenant": f.e.otherTen})
	var database, systemID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT current_database(),system_identifier::text FROM pg_control_system()`).Scan(&database, &systemID); err != nil {
		t.Fatal(err)
	}
	c.record(t, map[string]any{"event": "fixture-pg-identity", "scope": scope, "database": database, "system_id": systemID})
	operatorTransport := &pp10TransportSwitch{delegate: rig.transport}
	operator := authority.NewClient(rig.acURL, rig.genesis.DeploymentID, rig.genesis.GenesisDigest, rig.vk, operatorTransport).WithOperator(rig.op)
	serving := rig.servingClient(lineage)
	guarded := fxScopedGuardedPool(t, f, c, scope)
	handoffService, err := handoff.NewService(operator, guarded)
	if err != nil {
		t.Fatalf("FX handoff service: %v", err)
	}
	if err := handoffService.Bootstrap(f.ctx, f.e.tenant, lineage.Digest()); err != nil {
		t.Fatalf("FX lineage bootstrap: %v", err)
	}
	gate := records.NewAuthorityGate(serving)
	drillStartup(t, gate, f.ctx)
	gated, readStore := drillGatedStack(t, f.ctx, f, gate)
	f.h, f.foreign = gated, gated
	fx := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, operatorTransport: operatorTransport, lineage: lineage, handoff: handoffService, pool: f.records, guarded: guarded, audit: f.e.st.DB, genesis: rig.genesis, vk: rig.vk, readStore: readStore}
	fx.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, f) }
	c.record(t, map[string]any{"event": "fixture-composed", "scope": scope, "tenant": f.e.tenant, "lineage_digest": lineage.Digest().String()})
	return fx
}

type fxReadyIdentity struct{ database, system, schema, guarded, serving, tenant string }
type fxReadyImage struct {
	identity        fxReadyIdentity
	position, acked uint64
	digest, root    []byte
}
type fxReadyChain struct {
	head    authority.HeadInfo
	records []authority.Record
}

// The existing guarded fixture creates a unique login but does not remove it.
// Bind cleanup to this fixture's exact generated role while its owner pool is live.
func fxReadyOwnGuardedRole(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	role := fx.guarded.Config().ConnConfig.User
	if role == "" || role == fx.http.records.Config().ConnConfig.User {
		t.Fatal("guarded/serving role identity invalid")
	}
	t.Cleanup(func() {
		fx.guarded.Close()
		owner := fx.http.e.st.DB
		if _, err := owner.Exec(context.Background(), "DROP OWNED BY "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("guarded role owned-object cleanup: %v", err)
			return
		}
		if _, err := owner.Exec(context.Background(), "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("guarded role cleanup: %v", err)
			return
		}
		var exists bool
		if err := owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil || exists {
			t.Errorf("guarded role absence not verified: exists=%t error=%v", exists, err)
		}
	})
}

// Reads the same authenticated guarded pool whose transaction gate is tested.
func fxReadyReadImage(t *testing.T, fx *pp10ContinuityFixture) fxReadyImage {
	t.Helper()
	ctx := fx.http.ctx
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatalf("guarded transaction unavailable: %v", err)
	}
	defer tx.Rollback(context.Background())
	var v fxReadyImage
	v.identity.tenant = fx.http.e.tenant
	v.identity.serving = fx.http.records.Config().ConnConfig.User
	err = tx.QueryRow(ctx, `SELECT current_database(), current_user, current_schema(), system_identifier::text FROM pg_control_system()`).Scan(&v.identity.database, &v.identity.guarded, &v.identity.schema, &v.identity.system)
	if err != nil {
		t.Fatalf("guarded identity: %v", err)
	}
	var tenant string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1`, v.identity.tenant).Scan(&tenant); err != nil || tenant != v.identity.tenant {
		t.Fatalf("guarded tenant query failed: %v", err)
	}
	if err := tx.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&v.position, &v.acked, &v.digest, &v.root); err != nil {
		t.Fatalf("guarded markers: %v", err)
	}
	if v.identity.guarded != fx.guarded.Config().ConnConfig.User || v.identity.schema != fx.guarded.Config().ConnConfig.RuntimeParams["search_path"] || v.identity.guarded == v.identity.serving || len(v.digest) != 32 || len(v.root) != 32 {
		t.Fatal("guarded identity/image markers malformed")
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("guarded transaction commit: %v", err)
	}
	return v
}

func fxReadyHead(h authority.HeadInfo) authority.HeadInfo {
	h.UnresolvedIntents = append([]string{}, h.UnresolvedIntents...)
	sort.Strings(h.UnresolvedIntents)
	return h
}

// The Head is authenticated by the rig's mTLS client, not signed. Bracket a
// complete pinned-key signed chain with the SAME operator client and reject a
// changed head; these sequential observations are not an atomic snapshot.
func fxReadyReadChain(t *testing.T, fx *pp10ContinuityFixture, rig *drillRig, rid string, generation uint64) fxReadyChain {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	first, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("operator head: %v", err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatalf("operator chain: %v", err)
	}
	last, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatalf("operator second head: %v", err)
	}
	first, last = fxReadyHead(first), fxReadyHead(last)
	if !reflect.DeepEqual(first, last) {
		t.Fatal("operator head changed across signed-chain bracket")
	}
	if fx.genesis.GenesisDigest != rig.genesis.GenesisDigest || fx.genesis.DeploymentID != rig.genesis.DeploymentID || first.GenesisDigest != rig.genesis.GenesisDigest || uint64(len(chain)) != first.SlotHead || len(chain) == 0 {
		t.Fatal("head genesis or chain census mismatch")
	}
	if err := fx.operator.VerifyChain(chain, first); err != nil {
		t.Fatalf("signed chain verify: %v", err)
	}
	previous := rig.genesis.GenesisDigest
	var position uint64
	var positioned authority.Digest
	pending := map[string]bool{}
	admissions := 0
	for i, r := range chain {
		if r.Slot != uint64(i+1) || r.TenantID != tenant || r.DeploymentID != rig.genesis.DeploymentID || r.PrevDigest != previous || r.DigestOf() != r.Digest || !r.VerifySignature(rig.vk) {
			t.Fatalf("signed chain identity/link mismatch at slot %d", i+1)
		}
		previous = r.Digest
		if r.Kind.IsAuthority() {
			position = r.Position
			positioned = r.Digest
		}
		switch r.Kind {
		case authority.KindIntent:
			var p authority.IntentPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.IntentID == "" || pending[p.IntentID] {
				t.Fatal("invalid signed intent")
			}
			pending[p.IntentID] = true
		case authority.KindCancel:
			var p authority.CancelPayload
			if json.Unmarshal(r.Payload, &p) != nil || !pending[p.IntentID] {
				t.Fatal("invalid signed cancellation")
			}
			delete(pending, p.IntentID)
		case authority.KindApprove, authority.KindRevoke, authority.KindEpochAdvance:
			var p authority.TransitionPayload
			if json.Unmarshal(r.Payload, &p) != nil || !pending[p.IntentID] {
				t.Fatal("invalid signed intent resolution")
			}
			delete(pending, p.IntentID)
		case authority.KindRecoveryAdmission:
			var p authority.RecoveryAdmissionPayload
			if json.Unmarshal(r.Payload, &p) != nil || p.RecoveryID != rid || p.Generation != generation || p.PriorLineage != fx.lineage.Digest() || i != len(chain)-1 {
				t.Fatal("admission not exact terminal control suffix")
			}
			admissions++
		case authority.KindRecoveryAttestation, authority.KindRecoveryComplete, authority.KindRecoveryFence, authority.KindReplayPrepare, authority.KindReplayProgress:
			t.Fatal("unexpected prior recovery/control suffix in isolated fixture")
		}
	}
	if len(pending) != 0 || len(first.UnresolvedIntents) != 0 || admissions != 1 || position == 0 || first.AuthorityHead != position || first.AuthorityHeadDigest != positioned || first.AttestationHead || first.PostRecoveryDigest != authority.ZeroDigest || first.CompletionCount != 0 || first.CompletionRoot != authority.ZeroDigest || first.ActiveLineage != authority.ZeroDigest || !first.RecoveryActive || first.ControlSlot.Kind != "recovery" || first.ControlSlot.ID != rid || first.ControlSlot.Generation != generation || first.ControlSlot.Stage != "admitted" {
		t.Fatal("authenticated head is not bound to admitted signed chain")
	}
	return fxReadyChain{head: first, records: chain}
}

func fxReadyPending(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	if got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); got != records.GateRecoveryPending {
		t.Fatalf("guarded readiness=%s, want exact recovery pending", got)
	}
}

func drillFXRecoveryReady(t *testing.T, rig *drillRig) string {
	custody := fxStartCustody(t, rig, "Q-FX-RECOVERY-READY")
	var positive fxReadyIdentity
	t.Run("isolated-untampered-capture", func(t *testing.T) {
		key, err := authority.GenerateLineageKey()
		if err != nil {
			t.Fatal(err)
		}
		fx := fxScopedDrillFixture(t, rig, key, custody, "positive-control")
		pp10AllSurfaces(t, fx)
		positive = fxReadyReadImage(t, fx).identity
		svc := replayRecovery(t, fx)
		rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
		if err != nil || rid == "" || gen == 0 {
			t.Fatalf("positive admission: %v", err)
		}
		fxReadyReadChain(t, fx, rig, rid, gen)
		barrier := replayBarrier(t, fx, svc, rid, gen)
		if barrier.ControlID != rid || barrier.Generation != gen || barrier.Lineage != fx.lineage.Digest() || barrier.RemainingBackends != 0 || barrier.PreparedRemaining != 0 || barrier.ReconnectSQLState != "28000" {
			t.Fatal("positive physical barrier mismatch")
		}
		cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen)
		if err != nil || cap == nil || cap.RecoveryID != rid || cap.Generation != gen || cap.FenceID == "" {
			t.Fatalf("untampered capture refused: %v", err)
		}
	})
	if t.Failed() {
		t.Fatal("isolated valid capture control failed")
	}
	fx := fxScopedDrillFixture(t, rig, rig.lineage, custody, "target")
	pp10AllSurfaces(t, fx)
	initial := fxReadyReadImage(t, fx)
	if initial.identity.tenant == positive.tenant || initial.identity.schema == positive.schema || initial.identity.guarded == positive.guarded || initial.identity.serving == positive.serving {
		t.Fatal("positive control and target share fixture identity")
	}
	if got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); got != records.GateOpenCurrent {
		t.Fatalf("guarded open sensitivity control: %s", got)
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if initial.position != initial.acked || initial.acked != head.AuthorityHead || !bytes.Equal(initial.digest, head.AuthorityHeadDigest[:]) {
		t.Fatal("open marker/head disagreement")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil || uint64(len(chain)) != head.SlotHead || len(chain) == 0 || chain[0].PrevDigest != rig.genesis.GenesisDigest {
		t.Fatal("open operator chain is not complete and verified")
	}
	var lastPosition uint64
	var lastDigest authority.Digest
	for i, rec := range chain {
		if rec.Slot != uint64(i+1) || rec.TenantID != fx.http.e.tenant || rec.DeploymentID != rig.genesis.DeploymentID || rec.DigestOf() != rec.Digest || !rec.VerifySignature(rig.vk) {
			t.Fatal("open operator chain identity/signature mismatch")
		}
		if rec.Kind.IsAuthority() {
			lastPosition, lastDigest = rec.Position, rec.Digest
		}
	}
	if lastPosition != head.AuthorityHead || lastDigest != head.AuthorityHeadDigest {
		t.Fatal("open head not chain-bound")
	}
	svc := replayRecovery(t, fx)
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil || rid == "" || gen == 0 {
		t.Fatalf("admission: %v", err)
	}
	beforeImage := fxReadyReadImage(t, fx)
	beforeChain := fxReadyReadChain(t, fx, rig, rid, gen)
	fxReadyPending(t, fx)
	bad, err := recovery.NewService(fx.serving, fx.guarded)
	if err == nil || bad != nil {
		t.Fatal("serving identity constructed recovery service")
	}
	afterImage := fxReadyReadImage(t, fx)
	afterChain := fxReadyReadChain(t, fx, rig, rid, gen)
	fxReadyPending(t, fx)
	if !reflect.DeepEqual(beforeImage, afterImage) || !reflect.DeepEqual(beforeChain, afterChain) {
		t.Fatal("unauthorized constructor changed image/head/chain")
	}
	barrier := replayBarrier(t, fx, svc, rid, gen)
	if barrier.ControlID != rid || barrier.Generation != gen || barrier.Lineage != fx.lineage.Digest() || barrier.RemainingBackends != 0 || barrier.PreparedRemaining != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("target physical drain mismatch")
	}
	image := fxReadyReadImage(t, fx)
	tampered := append([]byte(nil), image.digest...)
	tampered[0] ^= 1
	if _, err := fx.guarded.Exec(fx.http.ctx, `UPDATE synthetic_authority_position SET acked_digest=$2 WHERE tenant_id=$1`, fx.http.e.tenant, tampered); err != nil {
		t.Fatal(err)
	}
	beforeImage = fxReadyReadImage(t, fx)
	beforeChain = fxReadyReadChain(t, fx, rig, rid, gen)
	fxReadyPending(t, fx)
	if !bytes.Equal(beforeImage.digest, tampered) || beforeImage.position != image.position || beforeImage.acked != image.acked || !bytes.Equal(beforeImage.root, image.root) {
		t.Fatal("tamper changed more than acknowledged digest")
	}
	capture, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen)
	if err == nil || capture != nil || !strings.Contains(err.Error(), "R2 refused: PostgreSQL acknowledged digest does not match verified AC record") {
		t.Fatalf("capture did not reject the exact tampered digest: %v", err)
	}
	afterImage = fxReadyReadImage(t, fx)
	afterChain = fxReadyReadChain(t, fx, rig, rid, gen)
	fxReadyPending(t, fx)
	if !reflect.DeepEqual(beforeImage, afterImage) || !reflect.DeepEqual(beforeChain, afterChain) {
		t.Fatal("rejected capture changed image/head/chain")
	}
	t.Logf("FX_RECOVERY_READY guarded_database=%s system=%s target_schema=%s positive_schema=%s tenant=%s generation=%d", initial.identity.database, initial.identity.system, initial.identity.schema, positive.schema, initial.identity.tenant, gen)
	return "Q-12: isolated positive capture with physical drain; same admitted owner closed across unauthorized constructor and tampered capture; usable guarded image and independently verified complete signed chain unchanged; head is mTLS-authenticated, not signed"
}
