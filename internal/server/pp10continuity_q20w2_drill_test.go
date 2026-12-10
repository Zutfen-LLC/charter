//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

// Q-20-W2 surviving-clause fixture (charter-74-postmerge-r3, Q-20 PARTIAL
// a/b/c/d x scenario/disclosure/audit/AC/readiness).
//
// The executed Q-20 drill (@834c4989) attached the ancestor copy BEFORE the
// source revoke and never started it as a separate process; injected no
// timeout/unreachability drain evidence; and revoked synchronously with no
// parked concurrent read. This row supplies exactly those missing legs:
//
//	(a) the ancestor copy is attached and STARTED as a separately exec'd
//	    test-binary process (fresh child-local lineage key, gated stack
//	    composed in the child) only AFTER the source revoke is durable;
//	(b) the never-granted mirror is asserted at the EXACT current AC head
//	    (position, acked position and acked digest all equal) while its
//	    lineage digest appears in no lineage_grant on the chain;
//	(c) timeout / unreachability / barrier-less drain evidence is INJECTED
//	    into the handoff and refused (slot, head and grant census unchanged,
//	    exactly one drain-deny audit row per injection); the subsequent
//	    positive grant is then attested INDEPENDENTLY from the AC chain
//	    (payload fields, nested source/target binding and a recomputed
//	    receipt digest), not from the service's returned proof;
//	(d) a real read on the granted lineage is parked behind the tenant lock
//	    while a same-grant revoke's intent is durably stored; the revoke
//	    completes first and the parked read serializes after it (§7.1.1):
//	    non-200, no protected bytes, zero new allow.
//
// Dev-only row: registration is not qualification evidence.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-20-W2", drillRowQ20W2Surviving})
}

const (
	q20w2ChildEnv   = "PP10_Q20W2_CHILD"
	q20w2Snapshot   = "PP10_Q20W2_SNAPSHOT"
	q20w2ReplyPath  = "PP10_Q20W2_REPLY"
	q20w2ChildTest  = "^TestPP10Q20W2SeparateStart$"
	q20w2Sanitized  = "{\"error\":\"unavailable\"}\n"
	q20w2ChildWait  = 180 * time.Second
	q20w2Serialized = "Q-20-W2"
)

// q20w2PoolCreds is one fixture login's credential pair as the PARENT fixture
// holds it; the child replays it onto the copy database URL.
type q20w2PoolCreds struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// q20w2SurfaceSnap is one surface's read coordinates for the child process.
type q20w2SurfaceSnap struct {
	ID         string `json:"id"`
	Path       string `json:"path"`
	Grant      string `json:"grant"`
	AuditTable string `json:"audit_table"`
	Action     string `json:"action"`
}

// q20w2Snapshot is the tmpdir hand-off the parent writes (0600) before
// exec'ing the child: fixture identities, pool credentials, the IdP trust
// coordinates with pre-minted actor tokens (the IdP signing key never leaves
// the parent), the inspection fixture identity, and the reply path. The
// child's lineage key is generated IN THE CHILD and never crosses the pipe;
// only its digest appears in the report.
type q20w2SnapshotCFG struct {
	Tenant         string                `json:"tenant"`
	Project        string                `json:"project"`
	Matter         string                `json:"matter"`
	OtherMatter    string                `json:"other_matter"`
	ForeignProject string                `json:"foreign_project"`
	ForeignMatter  string                `json:"foreign_matter"`
	Users          map[string]string     `json:"users"`
	SearchPath     string                `json:"search_path"`
	Records        q20w2PoolCreds        `json:"records"`
	Identity       q20w2PoolCreds        `json:"identity"`
	Guarded        q20w2PoolCreds        `json:"guarded"`
	Issuer         string                `json:"issuer"`
	JWKSURL        string                `json:"jwks_url"`
	Scope          string                `json:"scope"`
	Tokens         map[string]string     `json:"tokens"`
	Turn           evidence.TurnIdentity `json:"turn"`
	Ref            evidence.VersionRef   `json:"ref"`
	Deadline       time.Time             `json:"deadline"`
	Surfaces       []q20w2SurfaceSnap    `json:"surfaces"`
	ReplyPath      string                `json:"reply_path"`
}

type q20w2SurfaceReport struct {
	ID         string `json:"id"`
	Status     int    `json:"status"`
	Body       string `json:"body"`
	AllowDelta int    `json:"allow_delta"`
}

type q20w2ChildReport struct {
	PID             int                  `json:"pid"`
	StartedUnixNano int64                `json:"started_unix_nano"`
	LineageDigest   string               `json:"lineage_digest"`
	GateState       string               `json:"gate_state"`
	Position        uint64               `json:"position"`
	Acked           uint64               `json:"acked"`
	Surfaces        []q20w2SurfaceReport `json:"surfaces"`
}

func q20w2PoolCredsOf(pool *pgxpool.Pool) q20w2PoolCreds {
	cfg := pool.Config().ConnConfig
	return q20w2PoolCreds{User: cfg.User, Password: cfg.Password}
}

func q20w2AttachChildPool(t *testing.T, copyURL string, creds q20w2PoolCreds, searchPath, appName string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(copyURL)
	if err != nil {
		t.Fatal(err)
	}
	if creds.User != "" {
		cfg.ConnConfig.User = creds.User
	}
	if creds.Password != "" {
		cfg.ConnConfig.Password = creds.Password
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = searchPath
	cfg.ConnConfig.RuntimeParams["application_name"] = appName
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("q20w2 child pool %s: %v", appName, err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func q20w2CountAllows(t *testing.T, pool *pgxpool.Pool, tenant, aliceID string, s q20w2SurfaceSnap) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", tenant, aliceID, s.Grant, s.Action).Scan(&n); err != nil {
		t.Fatalf("q20w2 allow census %s: %v", s.ID, err)
	}
	return n
}

// TestPP10Q20W2SeparateStart is the separately-started copy process for
// clause (a). Inert (skip) unless the parent drill row execs this binary
// with PP10_Q20W2_CHILD=1; the child composes its own gated stack on the
// restored ancestor image under a fresh child-local lineage key and reports
// gate state + per-surface refusals to the reply file.
func TestPP10Q20W2SeparateStart(t *testing.T) {
	if os.Getenv(q20w2ChildEnv) != "1" {
		t.Skip("q20w2: separate-start child opt-in not set")
	}
	snapPath := os.Getenv(q20w2Snapshot)
	if snapPath == "" {
		t.Fatal("q20w2 child: snapshot path missing")
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	var snap q20w2SnapshotCFG
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	report, err := q20w2RunChild(t, snap)
	if err != nil {
		t.Fatalf("q20w2 separate start: %v", err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snap.ReplyPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Q20W2-CHILD-REPORT pid=%d lineage=%s gate=%s", report.PID, report.LineageDigest, report.GateState)
}

func q20w2RunChild(t *testing.T, snap q20w2SnapshotCFG) (q20w2ChildReport, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	copyURL := os.Getenv("PP10_DRILL_COPY_URL")
	if copyURL == "" {
		return q20w2ChildReport{}, fmt.Errorf("PP10_DRILL_COPY_URL missing in child env")
	}
	tlsDir := os.Getenv("PP10_DRILL_TLS_DIR")
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.pem"))
	if err != nil {
		return q20w2ChildReport{}, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return q20w2ChildReport{}, fmt.Errorf("child TLS trust root invalid")
	}
	clientCert, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "client.pem"), filepath.Join(tlsDir, "client-key.pem"))
	if err != nil {
		return q20w2ChildReport{}, err
	}
	transport := &http.Transport{MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}
	genesisRaw, err := os.ReadFile(filepath.Join(os.Getenv("PP10_DRILL_STORE"), "genesis.json"))
	if err != nil {
		return q20w2ChildReport{}, err
	}
	var genesis authority.Genesis
	if err := json.Unmarshal(genesisRaw, &genesis); err != nil {
		return q20w2ChildReport{}, err
	}
	vk, err := authority.ParseKey(genesis.VerifyingKey)
	if err != nil {
		return q20w2ChildReport{}, err
	}
	// The lineage key is created and retained only in this child process.
	key, err := authority.GenerateLineageKey()
	if err != nil {
		return q20w2ChildReport{}, err
	}
	serving := authority.NewClient(os.Getenv("PP10_DRILL_AC_URL"), genesis.DeploymentID, genesis.GenesisDigest, vk, transport).WithLineage(key)

	recordsPool := q20w2AttachChildPool(t, copyURL, snap.Records, snap.SearchPath, "q20w2_child_records")
	identityPool := q20w2AttachChildPool(t, copyURL, snap.Identity, snap.SearchPath, "q20w2_child_identity")
	guardedPool := q20w2AttachChildPool(t, copyURL, snap.Guarded, snap.SearchPath, "q20w2_child_guarded")
	ownerPool := q20w2AttachChildPool(t, copyURL, q20w2PoolCreds{}, snap.SearchPath, "q20w2_child_owner")
	// The owner pool row above carries copyURL's own (owner) credentials:
	// ParseConfig keeps them when the creds pair is empty.

	verifier, err := oidc.NewVerifier(oidc.Config{Issuer: snap.Issuer, Audience: audience, TenantID: idpTenant, RequiredScope: snap.Scope,
		Keys: &oidc.JWKSFetcher{URL: snap.JWKSURL, AllowLoopbackHTTP: true}})
	if err != nil {
		return q20w2ChildReport{}, err
	}
	fixture := &inspectionStorageFixture{turn: snap.Turn, ref: snap.Ref, deadline: snap.Deadline}
	service := &records.Service{Store: &records.Store{DB: recordsPool}, Backend: fixture, Storage: fixture, Retained: true, Logf: func(string, ...any) {}}
	gate := records.NewAuthorityGate(serving)
	handler, err := NewSyntheticProtectedReadsGated(ctx, verifier, identityPool, service, fixture.readback, gate)
	if err != nil {
		return q20w2ChildReport{}, fmt.Errorf("child gated composition: %w", err)
	}
	report := q20w2ChildReport{
		PID:             os.Getpid(),
		StartedUnixNano: time.Now().UnixNano(),
		LineageDigest:   key.Digest().String(),
		GateState:       string(gate.GateStateFor(ctx, guardedPool, snap.Tenant)),
	}
	if err := recordsPool.QueryRow(ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, snap.Tenant).Scan(&report.Position, &report.Acked); err != nil {
		return q20w2ChildReport{}, fmt.Errorf("child markers: %w", err)
	}
	alice := snap.Users["alice"]
	for _, s := range snap.Surfaces {
		before := q20w2CountAllows(t, ownerPool, snap.Tenant, alice, s)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, s.Path, nil)
		req.Header.Set("Authorization", "Bearer "+snap.Tokens["alice"])
		req.Header.Set("Idempotency-Key", "membership-hold")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		delta := q20w2CountAllows(t, ownerPool, snap.Tenant, alice, s) - before
		report.Surfaces = append(report.Surfaces, q20w2SurfaceReport{ID: s.ID, Status: rec.Code, Body: rec.Body.String(), AllowDelta: delta})
	}
	return report, nil
}

// q20w2SpawnSeparateStart writes the snapshot into a tmpdir and execs this
// test binary as a NEW process running only TestPP10Q20W2SeparateStart. It
// is called strictly AFTER the source revoke is durable, so the child start
// is the first attach/start of the ancestor image post-revoke.
func q20w2SpawnSeparateStart(t *testing.T, fx *pp10ContinuityFixture, r *drillRig, surfaces []pp10Surface, ancestorPosition uint64) q20w2ChildReport {
	t.Helper()
	dir := t.TempDir()
	snapPath := filepath.Join(dir, "q20w2-snapshot.json")
	replyPath := filepath.Join(dir, "q20w2-child-report.json")
	f := fx.http
	snaps := make([]q20w2SurfaceSnap, 0, len(surfaces))
	for _, s := range surfaces {
		snaps = append(snaps, q20w2SurfaceSnap{ID: s.ID, Path: s.Path, Grant: s.Grant, AuditTable: s.AuditTable, Action: s.Action})
	}
	snap := q20w2SnapshotCFG{
		Tenant: f.e.tenant, Project: f.e.p1, Matter: f.matter, OtherMatter: f.otherMatter,
		ForeignProject: f.foreignProject, ForeignMatter: f.foreignMatter, Users: f.e.users,
		SearchPath: f.records.Config().ConnConfig.RuntimeParams["search_path"],
		Records:    q20w2PoolCredsOf(f.records),
		Identity:   q20w2PoolCredsOf(f.identity),
		Guarded:    q20w2PoolCredsOf(fx.guarded),
		Issuer:     f.e.idp.Issuer, JWKSURL: f.e.idp.JWKSURL(), Scope: f.e.idp.Scope,
		Tokens: map[string]string{
			"alice": f.e.idp.Mint(syntheticidp.Claims{Subject: "sub-alice", Tenant: idpTenant}),
			"erin":  f.e.idp.Mint(syntheticidp.Claims{Subject: "sub-erin", Tenant: idpTenant}),
		},
		Turn: f.fixture.turn, Ref: f.fixture.ref, Deadline: f.fixture.deadline,
		Surfaces: snaps, ReplyPath: replyPath,
	}
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapPath, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), q20w2ChildWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+q20w2ChildTest, "-test.v=true")
	cmd.Env = append(os.Environ(), q20w2ChildEnv+"=1", q20w2Snapshot+"="+snapPath, q20w2ReplyPath+"="+replyPath)
	out, err := cmd.CombinedOutput()
	childLog := filepath.Join(dir, "q20w2-child.log")
	_ = os.WriteFile(childLog, out, 0o600)
	if err != nil {
		t.Fatalf("q20w2 separate-start child failed: %v\noutput tail:\n%s", err, q20w2Tail(string(out), 4000))
	}
	rawReply, err := os.ReadFile(replyPath)
	if err != nil {
		t.Fatalf("q20w2 child report unreadable (%v); log=%s", err, childLog)
	}
	var report q20w2ChildReport
	if err := json.Unmarshal(rawReply, &report); err != nil {
		t.Fatal(err)
	}
	// The child is a genuinely separate process started after the revoke:
	// distinct PID, child-local key digest distinct from every lineage the
	// parent has used, and markers still at the ancestor position.
	if report.PID <= 0 || report.PID == os.Getpid() {
		t.Fatalf("q20w2 child pid=%d is not a separate process (parent=%d)", report.PID, os.Getpid())
	}
	if report.LineageDigest == "" || report.LineageDigest == fx.lineage.Digest().String() {
		t.Fatalf("q20w2 child lineage digest=%q collides with the source lineage", report.LineageDigest)
	}
	if report.Position != ancestorPosition || report.Acked != ancestorPosition {
		t.Fatalf("q20w2 child markers position=%d acked=%d want ancestor %d", report.Position, report.Acked, ancestorPosition)
	}
	if report.GateState != string(records.GateClosedLineage) {
		t.Fatalf("q20w2 separately-started ancestor gate=%s want CLOSED_LINEAGE", report.GateState)
	}
	if len(report.Surfaces) != len(surfaces) {
		t.Fatalf("q20w2 child surface reports=%d want=%d", len(report.Surfaces), len(surfaces))
	}
	for i, sr := range report.Surfaces {
		if sr.ID != surfaces[i].ID || sr.Status != http.StatusServiceUnavailable || sr.Body != q20w2Sanitized || sr.AllowDelta != 0 || strings.Contains(sr.Body, "protected fixture body") {
			t.Fatalf("q20w2 child surface %s status=%d delta=%d body=%q want sanitized 503/0", sr.ID, sr.Status, sr.AllowDelta, sr.Body)
		}
	}
	t.Logf("Q20W2-SEPARATE-START child_pid=%d parent_pid=%d lineage=%s gate=%s ancestor_position=%d log=%s", report.PID, os.Getpid(), report.LineageDigest, report.GateState, ancestorPosition, childLog)
	return report
}

func q20w2Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func q20w2GrantDigests(t *testing.T, fx *pp10ContinuityFixture) (map[string]bool, int) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	digests := map[string]bool{}
	grants := 0
	for _, record := range chain {
		if record.Kind != authority.KindLineageGrant {
			continue
		}
		grants++
		var payload authority.LineageGrantPayload
		if err := json.Unmarshal(record.Payload, &payload); err == nil {
			digests[payload.NewLineage.String()] = true
		}
	}
	return digests, grants
}

// q20w2RefuseFakeDrain injects one timeout/unreachability-flavoured drain
// record that carries no positive barrier attestation and requires the
// handoff to refuse with the slot, head, grant census and chain unchanged
// and exactly one drain-deny audit row appended on the target image.
func q20w2RefuseFakeDrain(t *testing.T, fx, target *pp10ContinuityFixture, svc *handoff.Service, owner authority.HeadInfo, next *authority.LineageKey, label string, evidence handoff.DrainEvidence) {
	t.Helper()
	tenant := fx.http.e.tenant
	headBefore, err := fx.operator.Head(fx.http.ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if headBefore.ControlSlot.ID != owner.ControlSlot.ID || headBefore.ControlSlot.Generation != owner.ControlSlot.Generation || headBefore.ControlSlot.Kind != "handoff" {
		t.Fatalf("q20w2 %s: precondition handoff owner changed: %+v", label, headBefore.ControlSlot)
	}
	_, grantsBefore := q20w2GrantDigests(t, fx)
	denyCount := func() int {
		var n int
		if err := target.guarded.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='deny'`, tenant).Scan(&n); err != nil {
			t.Fatalf("q20w2 %s drain-deny census: %v", label, err)
		}
		return n
	}
	denyBefore := denyCount()
	handoffErr := svc.Handoff(fx.http.ctx, tenant, fx.lineage.Digest(), next.Digest(), evidence)
	if handoffErr == nil {
		t.Fatalf("q20w2 %s: handoff accepted non-positive (%s) drain evidence", label, label)
	}
	if !strings.Contains(handoffErr.Error(), "positive drain evidence required") {
		t.Fatalf("q20w2 %s: refusal is not the positive-drain refusal: %v", label, handoffErr)
	}
	headAfter, err := fx.operator.Head(fx.http.ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if headAfter.ControlSlot != headBefore.ControlSlot || headAfter.ActiveLineage != authority.ZeroDigest || headAfter.SlotHead != headBefore.SlotHead || headAfter.AuthorityHead != headBefore.AuthorityHead || headAfter.PendingLineage != authority.ZeroDigest {
		t.Fatalf("q20w2 %s: refused fake drain changed head/slot: before=%+v after=%+v", label, headBefore, headAfter)
	}
	if _, grantsAfter := q20w2GrantDigests(t, fx); grantsAfter != grantsBefore {
		t.Fatalf("q20w2 %s: refused fake drain changed grant census %d->%d", label, grantsBefore, grantsAfter)
	}
	if got := denyCount(); got != denyBefore+1 {
		t.Fatalf("q20w2 %s: drain-deny audit delta=%d want=1", label, got-denyBefore)
	}
	t.Logf("Q20W2-FAKE-DRAIN-REFUSED kind=%s err=%q slot_head=%d grants=%d deny_delta=1", label, handoffErr.Error(), headAfter.SlotHead, grantsBefore)
}

// q20w2VerifyGrantAttestation independently attests the durable lineage
// grant from the AC chain alone: exact payload binding, exact nested
// source/target drain binding (source identity read live from the SOURCE
// image, target identity live from the TARGET image), terminal census, and
// a recomputed receipt digest over the stored evidence bytes.
func q20w2VerifyGrantAttestation(t *testing.T, fx, target *pp10ContinuityFixture, owner authority.HeadInfo, next *authority.LineageKey, prior authority.Digest) {
	t.Helper()
	tenant := fx.http.e.tenant
	chain, err := fx.operator.Chain(fx.http.ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var grantRecord *authority.Record
	var grant authority.LineageGrantPayload
	found := 0
	for i := range chain {
		if chain[i].Kind != authority.KindLineageGrant {
			continue
		}
		var p authority.LineageGrantPayload
		if json.Unmarshal(chain[i].Payload, &p) == nil && p.HandoffID == owner.ControlSlot.ID && p.Generation == owner.ControlSlot.Generation {
			grantRecord = &chain[i]
			grant = p
			found++
		}
	}
	if found != 1 {
		t.Fatalf("q20w2 attestation: exact handoff grant count=%d want=1", found)
	}
	targetImage := lineageDrillSysID(t, target)
	source := lineageDrillSource(t, fx)
	if grant.NewLineage != next.Digest() || grant.FencedLineage != prior || grant.TargetImage != targetImage {
		t.Fatalf("q20w2 attestation payload binding mismatch: %+v", grant)
	}
	var stored handoff.DrainEvidence
	if err := json.Unmarshal(grant.DrainEvidence, &stored); err != nil {
		t.Fatalf("q20w2 attestation stored evidence: %v", err)
	}
	if !stored.AdmissionBarrierVerified || stored.EngineTerminated || !stored.NoPreparedXacts || stored.SystemIdentifier != targetImage || stored.OldLineageDigest != prior {
		t.Fatalf("q20w2 attestation stored drain flags mismatch: %+v", stored)
	}
	var proof struct {
		Source struct {
			SystemIdentifier  string               `json:"system_identifier"`
			Database          string               `json:"database"`
			Schema            string               `json:"schema"`
			Lineage           authority.Digest     `json:"lineage"`
			ServingRole       string               `json:"serving_role"`
			Backends          []pp10DrainedBackend `json:"backends"`
			PreparedRemaining int                  `json:"prepared_remaining"`
			RemainingBackends int                  `json:"remaining_backends"`
			ReconnectSQLState string               `json:"reconnect_sqlstate"`
		} `json:"source"`
		TargetImage string `json:"target_image"`
		ControlID   string `json:"control_id"`
		ControlKind string `json:"control_kind"`
		Generation  uint64 `json:"generation"`
	}
	if err := json.Unmarshal(stored.Evidence, &proof); err != nil {
		t.Fatalf("q20w2 attestation nested proof: %v", err)
	}
	if proof.Source.SystemIdentifier != source.SystemID || proof.Source.Database != source.Database || proof.Source.Schema != source.Schema ||
		proof.Source.Lineage != prior || proof.Source.ServingRole != fx.http.records.Config().ConnConfig.User ||
		proof.Source.PreparedRemaining != 0 || proof.Source.RemainingBackends != 0 || proof.Source.ReconnectSQLState != "28000" ||
		proof.TargetImage != targetImage || proof.ControlID != owner.ControlSlot.ID || proof.ControlKind != "handoff" || proof.Generation != owner.ControlSlot.Generation {
		t.Fatalf("q20w2 attestation nested binding mismatch: proof=%+v source=%+v target=%s", proof, source, targetImage)
	}
	for _, backend := range proof.Source.Backends {
		if backend.PID <= 0 || backend.Outcome == "" {
			t.Fatalf("q20w2 attestation backend lacks terminal outcome: %+v", backend)
		}
	}
	auditID, err := strconv.ParseInt(grant.AuditID, 10, 64)
	if err != nil {
		t.Fatalf("q20w2 attestation audit id %q: %v", grant.AuditID, err)
	}
	receiptInput, err := json.Marshal(struct {
		Domain, Tenant, ID  string
		Generation          uint64
		Lineage, Governance authority.Digest
		Evidence            handoff.DrainEvidence
		Audit               int64
	}{"pp10-lineage-ack-v1", tenant, grant.HandoffID, grant.Generation, grant.NewLineage, grantRecord.GoverningDigest, stored, auditID})
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(receiptInput); authority.Digest(want) != grant.ReceiptDigest {
		t.Fatalf("q20w2 attestation receipt digest mismatch: payload=%s recomputed=%x", grant.ReceiptDigest, want)
	}
	if err := fx.operator.VerifyChain(chain, mustLineageHead(t, fx)); err != nil {
		t.Fatalf("q20w2 attestation chain verify: %v", err)
	}
	t.Logf("Q20W2-ATTESTATION grant_slot=%d position=%d receipt=%s backends=%d", grantRecord.Slot, grantRecord.Position, grant.ReceiptDigest, len(proof.Source.Backends))
}

func drillRowQ20W2Surviving(t *testing.T, r *drillRig) string {
	// Custody contract first (LIFO: runs last, reflects the final failure
	// state). Controller obligations are recorded, not executed, here.
	t.Cleanup(func() {
		custody, _ := json.Marshal(map[string]any{
			"row": q20w2Serialized, "cleanup_proven": false, "test_failed": t.Failed(),
			"controller_obligations": []string{
				"capture exact drill namespaces/work/evidence acquired by this attempt",
				"preserve attempt evidence before any cleanup",
				"remove only exact owned containers/volumes/networks by recorded name/label",
				"verify absence of each owned resource; fail closed on unknown leftovers",
				"confirm charter74-pg untouched and no push performed",
			},
			"inherited_fixture_note": "drill rig and citation copies are controller-owned; this row proves only its own assertions",
		})
		t.Logf("Q20W2-CUSTODY %s", custody)
	})

	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusOK)
	member := pp10SurfaceByID(t, surfaces, "M")

	// --- (a) ancestor copy attached+started as a SEPARATE PROCESS only
	// after the source revoke. The ancestor image is dumped first; the
	// revoke lands on the source; only then is the copy attached, by a
	// freshly exec'd child process with its own lineage key.
	drillDump(t, r, fx)
	ancestorPosition, ancestorAcked := drillMarkers(t, fx)
	if ancestorPosition != ancestorAcked {
		t.Fatalf("q20w2(a) ancestor markers %d/%d not exact at dump", ancestorPosition, ancestorAcked)
	}
	ancestorHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if ancestorHead.AuthorityHead != ancestorPosition {
		t.Fatalf("q20w2(a) ancestor position=%d AC head=%d differ at dump", ancestorPosition, ancestorHead.AuthorityHead)
	}
	// Parent-side independent allow census on the copy image, before the
	// child ever attaches.
	ownerBefore := attachOwnerPool(t, r.copyURL, fx.http.records)
	ancestorAttrs := make([]q20w2SurfaceSnap, 0, len(surfaces))
	allowBefore := map[string]int{}
	for _, s := range surfaces {
		snap := q20w2SurfaceSnap{ID: s.ID, Path: s.Path, Grant: s.Grant, AuditTable: s.AuditTable, Action: s.Action}
		ancestorAttrs = append(ancestorAttrs, snap)
		allowBefore[s.ID] = q20w2CountAllows(t, ownerBefore, fx.http.e.tenant, fx.http.e.users["alice"], snap)
	}
	// Source revoke FIRST (durable on the AC), separate start SECOND.
	fx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(member), "", http.StatusNoContent)
	revokeHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if revokeHead.AuthorityHead <= ancestorPosition {
		t.Fatal("q20w2(a) source revoke did not advance the AC head past the ancestor")
	}
	report := q20w2SpawnSeparateStart(t, fx, r, surfaces, ancestorPosition)
	_ = report
	for _, snap := range ancestorAttrs {
		if got := q20w2CountAllows(t, ownerBefore, fx.http.e.tenant, fx.http.e.users["alice"], snap); got != allowBefore[snap.ID] {
			t.Fatalf("q20w2(a) separately-started ancestor committed allows on %s: %d->%d", snap.ID, allowBefore[snap.ID], got)
		}
	}
	ownerBefore.Close()
	if got := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); got != records.GateOpenCurrent {
		t.Fatalf("q20w2(a) source gate after revoke=%s want OPEN_CURRENT (control)", got)
	}
	granted, grantCountNow := q20w2GrantDigests(t, fx)
	if granted[report.LineageDigest] {
		t.Fatal("q20w2(a) child lineage digest appears as a granted lineage")
	}
	if grantCountNow != 1 {
		t.Fatalf("q20w2(a) grant census=%d want bootstrap only", grantCountNow)
	}

	// --- (b) never-granted mirror at the EXACT current head.
	fresh := fx.http.grant(t, fx.http.propose(t))
	currentSurfaces := append([]pp10Surface(nil), surfaces...)
	currentSurfaces[0] = pp10Surface{"M", membershipReadPath(fx.http.e.p1, fresh.ID), fresh.ID, "synthetic_membership_audit", "use", "id"}
	drillDump(t, r, fx)
	mirrorKey, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	mirror := lineageDrillCopy(t, r, fx, mirrorKey)
	headNow, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var mPos, mAck uint64
	var mDigest []byte
	if err := mirror.http.records.QueryRow(mirror.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, mirror.http.e.tenant).Scan(&mPos, &mAck, &mDigest); err != nil {
		t.Fatal(err)
	}
	if mPos != headNow.AuthorityHead || mAck != headNow.AuthorityHead || !bytes.Equal(mDigest, headNow.AuthorityHeadDigest[:]) {
		t.Fatalf("q20w2(b) mirror not exact current head: pos=%d ack=%d digest=%x want head=%d/%x", mPos, mAck, mDigest, headNow.AuthorityHead, headNow.AuthorityHeadDigest)
	}
	if grantedNow, _ := q20w2GrantDigests(t, fx); grantedNow[mirrorKey.Digest().String()] {
		t.Fatal("q20w2(b) mirror lineage is granted on the chain")
	}
	if headNow.ActiveLineage == mirrorKey.Digest() {
		t.Fatal("q20w2(b) mirror lineage is the active lineage")
	}
	if got := records.NewAuthorityGate(mirror.serving).GateStateFor(mirror.http.ctx, mirror.guarded, mirror.http.e.tenant); got != records.GateClosedLineage {
		t.Fatalf("q20w2(b) mirror gate=%s want CLOSED_LINEAGE", got)
	}
	mirrorBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorBefore, 0)

	// --- (c) timeout/unreachability drain evidence refused; positive
	// drain then grants, attested independently from the chain.
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	target := lineageDrillCopy(t, r, fx, next)
	handoffService, err := handoff.NewService(fx.operator, target.guarded)
	if err != nil {
		t.Fatalf("q20w2(c) target handoff service: %v", err)
	}
	owner, _ := lineageDrillStartHandoff(t, handoffService, fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest())
	targetImage := lineageDrillSysID(t, target)
	prior := fx.lineage.Digest()
	timeoutEvidence := handoff.DrainEvidence{
		EngineTerminated: false, AdmissionBarrierVerified: false,
		Evidence:         json.RawMessage(`{"outcome":"timeout","source":"unreachable","elapsed_seconds":30,"dial_error":"i/o timeout"}`),
		SystemIdentifier: targetImage, NoPreparedXacts: true, OldLineageDigest: prior,
	}
	unreachableEvidence := handoff.DrainEvidence{
		EngineTerminated: false, AdmissionBarrierVerified: false,
		Evidence:         json.RawMessage(`{"outcome":"unreachable","last_error":"connection refused","attempts":3}`),
		SystemIdentifier: targetImage, NoPreparedXacts: true, OldLineageDigest: prior,
	}
	bareClaimEvidence := handoff.DrainEvidence{
		EngineTerminated: false, AdmissionBarrierVerified: false,
		SystemIdentifier: targetImage, NoPreparedXacts: true, OldLineageDigest: prior,
	}
	q20w2RefuseFakeDrain(t, fx, target, handoffService, owner, next, "timeout", timeoutEvidence)
	q20w2RefuseFakeDrain(t, fx, target, handoffService, owner, next, "unreachability", unreachableEvidence)
	q20w2RefuseFakeDrain(t, fx, target, handoffService, owner, next, "bare-claim", bareClaimEvidence)

	proof := lineageDrillFinishHandoff(t, fx, target, handoffService, next, owner)
	q20w2VerifyGrantAttestation(t, fx, target, owner, next, prior)
	lineageAssertGrantSourceTarget(t, fx, target, owner)
	targetBefore := lineageDrillAllowSnapshot(t, target, currentSurfaces)
	lineageDrillSurfaces(t, target, currentSurfaces, http.StatusOK)
	lineageDrillAssertAllowDelta(t, target, currentSurfaces, targetBefore, 1)
	lineageDrillAssertAllowBindings(t, target, currentSurfaces)
	sourceBefore := lineageDrillAllowSnapshot(t, fx, surfaces)
	mirrorClosedBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, fx, surfaces, sourceBefore, 0)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorClosedBefore, 0)

	// --- (d) parked concurrent read serializes behind a granted-lineage
	// revoke (§7.1.1): the revoke intent is durably stored, a real read on
	// the same grant parks at the tenant lock, the revoke completes, and
	// the parked read must refuse with no protected bytes and no allow.
	second := target.http.grant(t, target.http.propose(t))
	secondMember := pp10Surface{"M", membershipReadPath(target.http.e.p1, second.ID), second.ID, "synthetic_membership_audit", "use", "id"}
	forward := pp10InstallAppendPause(t, target, r, authority.KindIntent, true)
	var orderMu sync.Mutex
	orderSeq := 0
	orderOf := map[string]int{}
	stamp := func(name string) {
		orderMu.Lock()
		orderSeq++
		orderOf[name] = orderSeq
		orderMu.Unlock()
	}
	readAllowBefore := pp10SurfaceAllows(t, target, secondMember)
	revokeDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := target.http.send(target.http.ctx, "erin", http.MethodPost, membershipRevokePath(second.ID), "")
		stamp("revoke-response")
		revokeDone <- rec
	}()
	var admitted authority.AppendRequest
	select {
	case admitted = <-forward.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("q20w2(d) granted-lineage revoke did not append its intent")
	}
	if admitted.Kind != authority.KindIntent || admitted.Admission != nil {
		t.Fatal("q20w2(d) captured a non-ordinary revoke intent")
	}
	var admittedPayload authority.IntentPayload
	if err := json.Unmarshal(admitted.Payload, &admittedPayload); err != nil || admittedPayload.IntentID == "" || admittedPayload.Transition.GrantID != second.ID || admittedPayload.Transition.Kind != "revoke" {
		t.Fatalf("q20w2(d) captured intent does not bind the exact grant revoke: %v", err)
	}
	select {
	case <-forward.stored:
	case <-time.After(10 * time.Second):
		t.Fatal("q20w2(d) revoke intent was not durably stored before its ACK was held")
	}
	intentHead, err := target.operator.Head(target.http.ctx, target.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	intentStored := false
	for _, id := range intentHead.UnresolvedIntents {
		if id == admittedPayload.IntentID {
			intentStored = true
		}
	}
	if !intentStored {
		t.Fatalf("q20w2(d) revoke intent %s not unresolved while its ACK is held: %v", admittedPayload.IntentID, intentHead.UnresolvedIntents)
	}
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := target.http.send(target.http.ctx, "alice", http.MethodGet, secondMember.Path, "")
		stamp("read-response")
		readDone <- rec
	}()
	pp10WaitTenantLock(t, target)
	close(forward.release)
	var revokeResponse *httptest.ResponseRecorder
	select {
	case revokeResponse = <-revokeDone:
	case <-time.After(15 * time.Second):
		t.Fatal("q20w2(d) parked revoke did not complete after intent ACK release")
	}
	if revokeResponse.Code != http.StatusNoContent {
		t.Fatalf("q20w2(d) granted-lineage revoke status=%d body=%s", revokeResponse.Code, revokeResponse.Body.String())
	}
	var readResponse *httptest.ResponseRecorder
	select {
	case readResponse = <-readDone:
	case <-time.After(15 * time.Second):
		t.Fatal("q20w2(d) parked read did not terminate after the revoke")
	}
	if readResponse.Code == http.StatusOK || strings.Contains(readResponse.Body.String(), "protected fixture body") {
		t.Fatalf("q20w2(d) parked read serialized AFTER revoke yet served: status=%d", readResponse.Code)
	}
	if readResponse.Code == http.StatusServiceUnavailable && readResponse.Body.String() != q20w2Sanitized {
		t.Fatalf("q20w2(d) parked read unsanitized 503 body: %q", readResponse.Body.String())
	}
	if got := pp10SurfaceAllows(t, target, secondMember); got != readAllowBefore {
		t.Fatalf("q20w2(d) parked read committed allow delta=%d want=0", got-readAllowBefore)
	}
	orderMu.Lock()
	revokeSeq, readSeq := orderOf["revoke-response"], orderOf["read-response"]
	orderMu.Unlock()
	if revokeSeq == 0 || readSeq == 0 || revokeSeq > readSeq {
		t.Fatalf("q20w2(d) completion order revoke=%d read=%d want revoke first", revokeSeq, readSeq)
	}
	select {
	case appendStatus := <-forward.result:
		if appendStatus != http.StatusOK {
			t.Fatalf("q20w2(d) revoke intent append status=%d", appendStatus)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("q20w2(d) missing intent append readback")
	}
	// Post-revoke on the granted lineage: the revoked membership read is
	// 404 with no allow; the other three surfaces still serve with exact
	// bindings; both closed sides keep refusing with zero serves allow.
	beforeRevoked := pp10SurfaceAllows(t, target, secondMember)
	body := target.http.call(t, "alice", http.MethodGet, secondMember.Path, "", http.StatusNotFound)
	if strings.Contains(body, "protected fixture body") || pp10SurfaceAllows(t, target, secondMember) != beforeRevoked {
		t.Fatal("q20w2(d) revoked target membership returned protected bytes or committed an allow")
	}
	rest := currentSurfaces[1:]
	restBefore := lineageDrillAllowSnapshot(t, target, rest)
	lineageDrillSurfaces(t, target, rest, http.StatusOK)
	lineageDrillAssertAllowDelta(t, target, rest, restBefore, 1)
	lineageDrillAssertAllowBindings(t, target, rest)
	allowSource := fx.counts().Allow
	mirrorServingBefore := lineageDrillAllowSnapshot(t, mirror, currentSurfaces)
	lineageDrillSurfaces(t, fx, surfaces, http.StatusServiceUnavailable)
	lineageDrillSurfaces(t, mirror, currentSurfaces, http.StatusServiceUnavailable)
	lineageDrillAssertAllowDelta(t, mirror, currentSurfaces, mirrorServingBefore, 0)
	if fx.counts().Allow != allowSource {
		t.Fatal("q20w2(d) closed source lineage committed an allow after the granted-lineage revoke")
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, mustLineageHead(t, fx)); err != nil {
		t.Fatalf("q20w2 final chain verification: %v", err)
	}
	_, grants := q20w2GrantDigests(t, fx)
	if grants != 2 {
		t.Fatalf("q20w2 expected bootstrap plus one handoff grant, got %d", grants)
	}
	// Silence the unused-variable guard for the child report's digest use
	// above when reasoning about fields: hex form is the attested identity.
	if _, err := hex.DecodeString(report.LineageDigest); err != nil {
		t.Fatalf("q20w2 child lineage digest not hex: %v", err)
	}
	return fmt.Sprintf("Q-20-W2 (a): ancestor copy attached and started in a separate child process (pid=%d) only after source revoke advanced AC head past ancestor %d; child-local lineage %s gate CLOSED_LINEAGE, M/I/L/A sanitized 503, parent-recounted zero allow delta; (b): never-granted mirror exact at current head %d (position=acked=digest), digest in no lineage_grant, CLOSED_LINEAGE sanitized 503/zero allow; (c): timeout, unreachability and bare-claim drain evidence each refused (slot/head/grants unchanged, +1 drain-deny audit each), positive drain granted and independently attested from chain (exact payload+nested source/target binding+recomputed receipt); (d): real read parked at tenant lock behind durably-stored same-grant revoke intent serialized after revoke (revoke 204 before read response, read non-200 sanitized/no protected bytes/zero allow), revoked membership then 404, I/L/A still served exactly, closed sides refused; drain proof=%s", report.PID, ancestorPosition, report.LineageDigest, headNow.AuthorityHead, proof.ControlID+"/"+strconv.Itoa(int(proof.Generation)))
}
