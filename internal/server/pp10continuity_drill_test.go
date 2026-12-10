//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// The PP10 two-PostgreSQL disposable drill: real data-directory rollback,
// dump/restore copies, a separately provisioned charter-ac host, network
// partition, and prepared-transaction drain. Rows map to the §13 matrix IDs
// the in-process harness must not claim (Q-06, Q-07, Q-08, Q-27, Q-35).
// Run with -tags "pp10continuity pp10drill" under scripts/pp10_drill.sh,
// which provides:
//
//	PP10_DRILL_AC_URL           charter-ac base URL (http://ac:9091)
//	PP10_DRILL_STORE            charter-ac store directory (genesis.json readable)
//	PP10_DRILL_MARKERS          shared marker directory (controller handshake)
//	PP10_DRILL_RESULTS          results JSON output path
//	PP10_DRILL_COPY_URL         pgB restored-copy database URL (attach rows)
//	CHARTER_TEST_DATABASE_URL   pgA (the live serving instance)
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/oidc"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/Zutfen-LLC/charter/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type drillRig struct {
	acURL     string
	store     string
	markers   string
	results   string
	copyURL   string
	transport http.RoundTripper
	op        *authority.OperatorKey
	lineage   *authority.LineageKey
	genesis   authority.Genesis
	vk        ed25519.PublicKey
}

type drillRow struct {
	ID              string `json:"id"`
	Note            string `json:"note"`
	ProducerSHA     string `json:"producer_sha"`
	Backend         string `json:"backend"`
	ExecutionStatus string `json:"execution_status"`
}

func drillMark(r *drillRig, name, ext string) string {
	return filepath.Join(r.markers, name+"."+ext)
}

func drillSignal(t *testing.T, r *drillRig, name, payload string) {
	t.Helper()
	if err := os.Remove(drillMark(r, name, "done")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if payload != "" {
		if err := os.WriteFile(drillMark(r, name, "payload"), []byte(payload), 0o600); err != nil {
			t.Fatalf("drill signal payload: %v", err)
		}
	}
	if err := os.WriteFile(drillMark(r, name, "request"), []byte("1"), 0o600); err != nil {
		t.Fatalf("drill signal: %v", err)
	}
}

func drillWait(t *testing.T, r *drillRig, name string) {
	t.Helper()
	deadline := time.Now().Add(180 * time.Second)
	for {
		if _, err := os.Stat(drillMark(r, name, "done")); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("drill controller did not acknowledge %q within 180s", name)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func newDrillRig(t *testing.T) *drillRig {
	t.Helper()
	// Outside the controller-run physical drill this test has nothing to
	// exercise: skip instead of failing every local tagged-suite run. A drill
	// run with a partially provisioned environment still fails loudly below,
	// and the reviewed row-selection completeness guard refuses skipped rows.
	if os.Getenv("PP10_DRILL_AC_URL") == "" && os.Getenv("PP10_DRILL_STORE") == "" && os.Getenv("PP10_DRILL_MARKERS") == "" && os.Getenv("PP10_DRILL_RESULTS") == "" && os.Getenv("PP10_DRILL_TLS_DIR") == "" {
		t.Skip("pp10drill: physical drill environment not provided; the controller drill runner supplies AC, store, marker, results and TLS paths")
	}
	producer, expected := os.Getenv("PP10_PRODUCER_SHA"), os.Getenv("PP10_EXPECT_SOURCE_HEAD")
	if len(producer) != 40 || expected != producer {
		t.Fatal("pp10drill: exact source head pin required")
	}
	if raw, err := hex.DecodeString(producer); err != nil || len(raw) != 20 {
		t.Fatal("pp10drill: malformed source head pin")
	}
	r := &drillRig{
		acURL:   os.Getenv("PP10_DRILL_AC_URL"),
		store:   os.Getenv("PP10_DRILL_STORE"),
		markers: os.Getenv("PP10_DRILL_MARKERS"),
		results: os.Getenv("PP10_DRILL_RESULTS"),
		copyURL: os.Getenv("PP10_DRILL_COPY_URL"),
	}
	if r.acURL == "" || r.store == "" || r.markers == "" || r.results == "" || os.Getenv("PP10_DRILL_TLS_DIR") == "" {
		t.Fatal("pp10drill: AC, store, marker, results and TLS paths are required")
	}
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	r.op = op
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	r.lineage = lineage
	drillSignal(t, r, "keygen", fmt.Sprintf(`{"operator_pub":%q}`, hex.EncodeToString(op.Public)))
	drillWait(t, r, "keygen")
	body, err := os.ReadFile(filepath.Join(r.store, "genesis.json"))
	if err != nil {
		t.Fatalf("read genesis: %v", err)
	}
	if err := json.Unmarshal(body, &r.genesis); err != nil {
		t.Fatalf("parse genesis: %v", err)
	}
	r.vk, err = authority.ParseKey(r.genesis.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(os.Getenv("PP10_DRILL_TLS_DIR"), "ca.pem"))
	if err != nil {
		t.Fatalf("read drill TLS trust root: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("drill TLS trust root is invalid")
	}
	clientCert, err := tls.LoadX509KeyPair(filepath.Join(os.Getenv("PP10_DRILL_TLS_DIR"), "client.pem"), filepath.Join(os.Getenv("PP10_DRILL_TLS_DIR"), "client-key.pem"))
	if err != nil {
		t.Fatalf("load drill client certificate: %v", err)
	}
	r.transport = &http.Transport{MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}}
	if resp, err := noCert.Get(r.acURL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("D-1 mTLS negative control: AC accepted a client without a client certificate")
	}
	untrusted := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool(), Certificates: []tls.Certificate{clientCert}}}}
	if resp, err := untrusted.Get(r.acURL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("D-1 TLS negative control: AC server certificate accepted without its configured trust root")
	}
	return r
}

func (r *drillRig) operatorClient() *authority.Client {
	return authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport).WithOperator(r.op)
}

func (r *drillRig) servingClient(lineage *authority.LineageKey) *authority.Client {
	return authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, r.transport).WithLineage(lineage)
}

func drillStartup(t *testing.T, gate *records.AuthorityGate, ctx context.Context) {
	t.Helper()
	var err error
	for i := 0; i < 40; i++ {
		if err = gate.Startup(ctx); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("authority gate startup: %v", err)
}

// drillGatedStack composes the same gated serving stack as
// NewSyntheticProtectedReadsGated (same composition checks, same mux) while
// additionally returning the exact protected-read store instance the handler
// owns. Q-07 observes that instance so its cursor counters measure the store
// that actually serves the fixture; no key material is exposed and acceptance
// behavior is unchanged.
func drillGatedStack(t *testing.T, ctx context.Context, f *membershipHTTP, gate *records.AuthorityGate) (http.Handler, *records.SyntheticProtectedReads) {
	t.Helper()
	if gate == nil {
		t.Fatal("drill gated stack requires an authority gate")
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("gated composition: %v", err)
	}
	reads, err := records.NewSyntheticProtectedReadStore(ctx, inspection, f.identity)
	if err != nil {
		t.Fatalf("gated composition: %v", err)
	}
	if err := records.CheckSyntheticPolicySeed(ctx, f.service.Store.DB); err != nil {
		t.Fatalf("gated composition policy seed: %v", err)
	}
	a := &Auth{Verifier: f.e.auth.Verifier, Store: &store.Store{DB: f.identity}, Logf: func(string, ...any) {}}
	return syntheticInspectionMux(a, f.service, inspection, true, reads), reads
}

func newPP10DrillFixture(t *testing.T, r *drillRig, lineage *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	f := newReadsHTTP(t)
	operatorTransport := &pp10TransportSwitch{delegate: r.transport}
	operator := authority.NewClient(r.acURL, r.genesis.DeploymentID, r.genesis.GenesisDigest, r.vk, operatorTransport).WithOperator(r.op)
	serving := r.servingClient(lineage)
	guarded := guardedWriterPool(t, f)
	handoffService, err := handoff.NewService(operator, guarded)
	if err != nil {
		t.Fatalf("handoff service: %v", err)
	}
	if err := handoffService.Bootstrap(f.ctx, f.e.tenant, lineage.Digest()); err != nil {
		t.Fatalf("lineage bootstrap: %v", err)
	}
	gate := records.NewAuthorityGate(serving)
	drillStartup(t, gate, f.ctx)
	gated, readStore := drillGatedStack(t, f.ctx, f, gate)
	f.h, f.foreign = gated, gated
	ff := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, operatorTransport: operatorTransport, lineage: lineage, handoff: handoffService, pool: f.records, guarded: guarded, audit: f.e.st.DB, genesis: r.genesis, vk: r.vk}
	ff.readStore = readStore
	ff.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, f) }
	return ff
}

func TestPP10ContinuityDrill(t *testing.T) {
	rig := newDrillRig(t)
	rows := []struct {
		id string
		fn func(t *testing.T, r *drillRig) string
	}{
		{"Q-08", drillRowQ08Rollback},
		{"Q-06", drillRowQ06RestoreCopy},
		{"Q-06-BROAD", drillRowQ06RestoreCopyBroad},
		{"Q-07", drillRowQ07RestoredCursorOrdering},
		{"Q-07-ROLLBACK", drillRowQ07RollbackCursorOrdering},
		{"Q-20", drillRowQ20LineageCopies},
		{"Q-24", drillRowQ24O1LineageCommit},
		{"Q-29", drillRowQ29SharedControlCAS},
		{"Q-30", drillRowQ30CompletionFrontier},
		{"Q-27", drillRowQ27PartitionDrain},
		{"Q-35", drillRowQ35HandoffACKLoss},
	}
	rows = append(rows, struct {
		id string
		fn func(t *testing.T, r *drillRig) string
	}{"MEASURE", drillRowMeasurements}, struct {
		id string
		fn func(t *testing.T, r *drillRig) string
	}{"TWO-ORG", drillRowTwoOrg})
	rows = append(rows, pp10DrillExtensions...)
	var out []drillRow
	for _, row := range rows {
		row := row
		t.Run(row.id, func(t *testing.T) {
			result := drillRow{ID: row.id, ProducerSHA: os.Getenv("PP10_PRODUCER_SHA"), Backend: "PostgreSQL16 A/B + separate mTLS AC", ExecutionStatus: "assertions_passed"}
			t.Cleanup(func() {
				if t.Failed() {
					result.ExecutionStatus = "failed"
				}
				if t.Skipped() {
					result.ExecutionStatus = "skipped"
				}
				out = append(out, result)
			})
			result.Note = row.fn(t, rig)
		})
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	if err := os.WriteFile(rig.results, b, 0o644); err != nil {
		t.Fatalf("write drill results: %v", err)
	}
	t.Logf("PP10_DRILL_ROWS %s", b)
}

func drillMarkers(t *testing.T, fx *pp10ContinuityFixture) (position, acked uint64) {
	t.Helper()
	if err := fx.http.records.QueryRow(fx.http.ctx,
		`SELECT position, acked_position FROM synthetic_authority_position WHERE tenant_id=$1`,
		fx.http.e.tenant).Scan(&position, &acked); err != nil {
		t.Fatalf("markers readback: %v", err)
	}
	return position, acked
}

func drillCopyMarkers(t *testing.T, fx *pp10ContinuityFixture) ([]byte, []byte) {
	t.Helper()
	var digest, root []byte
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&digest, &root); err != nil {
		t.Fatalf("protected marker readback: %v", err)
	}
	return digest, root
}

// drillRequireClosedRelease measures each refusal against the serving database,
// including attached copies (whose fixture's e.st.DB still points at the source).
func drillRequireClosedRelease(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) string {
	t.Helper()
	db := fx.audit
	if db == nil {
		db = fx.http.e.st.DB
	}
	countAllows := func() int {
		var n int
		err := db.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeAllow, beforeUnknown := countAllows(), pp10RefusalUnknowns(t, fx)
	body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusServiceUnavailable)
	afterAllow, afterUnknown := countAllows(), pp10RefusalUnknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || afterAllow != beforeAllow || afterUnknown != beforeUnknown+1 {
		t.Fatalf("%s refusal: body=%q allow delta=%d unknown delta=%d; want sanitized body, 0 allows, 1 unknown", s.ID, body, afterAllow-beforeAllow, afterUnknown-beforeUnknown)
	}
	return body
}

// drillRowQ08Rollback is the structural case (Q-08): pgA's data directory is
// rolled back to a pre-revocation snapshot — no hook, no marker — while the
// AC keeps the revocation. The gate must refuse and the guarded recovery
// must reconcile the database to the AC's authority.
func drillRowQ08Rollback(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	surfaces := pp10AllSurfaces(t, fx)
	before := fx.counts()
	snapshotPos, snapshotAck := drillMarkers(t, fx)
	snapshotHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || snapshotPos != snapshotAck || snapshotHead.AuthorityHead != snapshotPos {
		t.Fatalf("Q-08 snapshot markers position=%d acked=%d head=%d err=%v", snapshotPos, snapshotAck, snapshotHead.AuthorityHead, err)
	}
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 204)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || head.AuthorityHead != snapshotHead.AuthorityHead+1 {
		t.Fatalf("post-revoke head: %v head=%d", err, head.AuthorityHead)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	pp10RequireGateState(t, fx, records.GateClosedConflict)
	body := drillRequireClosedRelease(t, fx, pp10Surface{ID: "M-original", Path: membershipReadPath(fx.http.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use"})
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	after := fx.counts()
	var revoked *string
	if err := fx.http.records.QueryRow(fx.http.ctx,
		`SELECT revoked_at::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`,
		fx.http.e.tenant, g.ID).Scan(&revoked); err != nil {
		t.Fatalf("grant row readback: %v", err)
	}
	if revoked != nil {
		t.Fatalf("Q-08 rollback did not restore the live grant image: revoked_at=%s", *revoked)
	}
	position, acked := drillMarkers(t, fx)
	h2, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || strings.Contains(body, "protected fixture body") || after.Allow != before.Allow || position != snapshotPos || acked != snapshotAck || h2.AuthorityHead != head.AuthorityHead {
		t.Fatalf("Q-08 expectations failed: allow delta=%d position=%d acked=%d head=%d", after.Allow-before.Allow, position, acked, h2.AuthorityHead)
	}
	note := drillReconcile(t, fx, "re-drive-revoke", "synthetic_membership_grants", g.ID, "recorded revocation unacknowledged by the restored database")
	denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	if strings.Contains(denied, "protected fixture body") {
		t.Fatal("Q-08: revoked grant served after guarded recovery")
	}
	return "data-dir rollback: sanitized 503 (AC one beyond restored markers, live grant image, zero allow); guarded recovery remains held closed; " + note
}

func drillReconcile(t *testing.T, fx *pp10ContinuityFixture, stepID, grantTable, grantID, rationale string) string {
	t.Helper()
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatalf("recovery service: %v", err)
	}
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest()}); err == nil {
		t.Fatal("drain accepted without custody-verified termination or admission-barrier proof")
	}
	h, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	var fenced *authority.APIError
	if err != nil {
		// A fenced serving lineage still receives its head snapshot by design
		// (§5.4/§10: the gate classifies CLOSED_LINEAGE from the snapshot),
		// so the designed response is an APIError that itself carries the
		// snapshot; any other error shape (transport, or an APIError whose
		// Head is absent, such as a genesis mismatch) remains a failure.
		if !errors.As(err, &fenced) || fenced.Head == nil {
			t.Fatalf("unproven recovery head read: %v", err)
		}
		if !reflect.DeepEqual(*fenced.Head, h) {
			t.Fatalf("unproven recovery head snapshot disagrees with its fenced response: %v", err)
		}
	}
	// The control slot in the designed snapshot must still show the exact owner.
	if !h.RecoveryActive || h.ControlSlot.ID != rid || h.ControlSlot.Generation != gen {
		t.Fatalf("unproven recovery did not remain held by its exact owner: err=%v", err)
	}
	return fmt.Sprintf("recovery %s generation %d remains active/HOLD CLOSED: no external positive-drain proof was available; no capture, replay, attestation or completion was claimed (requested step %s: %s)", rid, gen, stepID, rationale)
}

// drillSeedHolds inserts failed holds so the lifecycle projection paginates
// and mints a continuation cursor.
func drillSeedHolds(t *testing.T, fx *pp10ContinuityFixture, n int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", i)
		fx.http.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key,report)
 VALUES ($1,$2,$3,'private hold reason','failed',1,$4,$1::uuid::text,'{"coords":"private object location"}')`,
			id, fx.http.e.tenant, fx.http.matter, fx.http.e.users["carol"])
	}
}

// Q-06 diagnostics only admit fixed classifications and a closed surface enum.
func q06Surface(s string) string {
	switch s {
	case "M", "I", "L", "A":
		return s
	case "M-original":
		return "M"
	default:
		return "other"
	}
}
func q06HTTPClass(rec *httptest.ResponseRecorder, want int) string {
	if rec.Code != want {
		return "status"
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		return "cache"
	}
	return "ok"
}
func q06Diagnostic(surface, class string, status int) string {
	switch class {
	case "status", "cache":
	default:
		class = "other"
	}
	return fmt.Sprintf("Q-06 surface=%s classification=%s status=%d", q06Surface(surface), class, status)
}
func q06Call(t *testing.T, f *membershipHTTP, actor, method, path string, want int, surface string) string {
	t.Helper()
	rec := f.send(f.ctx, actor, method, path, "")
	if class := q06HTTPClass(rec, want); class != "ok" {
		t.Fatal(q06Diagnostic(surface, class, rec.Code))
	}
	return rec.Body.String()
}
func q06Decode(t *testing.T, surface, body string, dst any) {
	t.Helper()
	if json.Unmarshal([]byte(body), dst) != nil {
		t.Fatalf("Q-06 surface=%s classification=decode", q06Surface(surface))
	}
}
func q06SurfaceRead(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) string {
	status := http.StatusOK
	t.Helper()
	if status == 200 {
		pp10RequireGateState(t, fx, records.GateOpenCurrent)
	}
	before := pp10SurfaceAllows(t, fx, s)
	var expected records.SyntheticReadPage
	if status == 200 && (s.ID == "L" || s.ID == "A") {
		expected.Rows = []records.SyntheticReadRow{}
		query := `SELECT id::text,state FROM holds WHERE tenant_id=$1 AND matter_id=$2 ORDER BY id LIMIT 20`
		if s.ID == "A" {
			query = `SELECT action,outcome,created_at FROM synthetic_read_audit_source WHERE tenant_id=$1 AND matter_id=$2 ORDER BY audit_id LIMIT 20`
		}
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, query, fx.http.e.tenant, fx.http.matter)
		if err != nil {
			t.Fatalf("Q-06 surface=%s classification=projection_read_error", q06Surface(s.ID))
		}
		for rows.Next() {
			var row records.SyntheticReadRow
			if s.ID == "L" {
				err = rows.Scan(&row.HoldID, &row.State)
			} else {
				err = rows.Scan(&row.Action, &row.Outcome, &row.At)
			}
			if err != nil {
				t.Fatalf("Q-06 surface=%s classification=projection_read_error", q06Surface(s.ID))
			}
			expected.Rows = append(expected.Rows, row)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("Q-06 surface=%s classification=projection_read_error", q06Surface(s.ID))
		}
		rows.Close()
		expected.Count = len(expected.Rows)
	}
	body := q06Call(t, fx.http, "alice", http.MethodGet, s.Path, status, s.ID)
	delta := pp10SurfaceAllows(t, fx, s) - before
	if status != 200 {
		if delta != 0 {
			t.Fatalf("Q-06 surface=%s classification=allow_delta count=%d", q06Surface(s.ID), delta)
		}
		if status == 503 && body != "{\"error\":\"unavailable\"}\n" {
			t.Fatalf("Q-06 surface=%s classification=refusal_body", q06Surface(s.ID))
		}
		return body
	}
	if delta != 1 {
		t.Fatalf("Q-06 surface=%s classification=allow_delta count=%d", q06Surface(s.ID), delta)
	}
	switch s.ID {
	case "M":
		var got records.SyntheticWorkspaceDocument
		q06Decode(t, s.ID, body, &got)
		if got.Title != "fixture title" || got.Body != "protected fixture body" {
			t.Fatal("membership projection not exact")
		}
	case "I":
		if body != inspectionEventBytes {
			t.Fatal("inspection projection not exact")
		}
	case "L", "A":
		var got records.SyntheticReadPage
		q06Decode(t, s.ID, body, &got)
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("Q-06 surface=%s classification=projection_read_error", q06Surface(s.ID))
		}
		expectedJSON, err := json.Marshal(expected)
		if err != nil {
			t.Fatalf("Q-06 surface=%s classification=projection_read_error", q06Surface(s.ID))
		}
		// The HTTP contract compares serialized timestamps, not Go's private
		// timezone-location pointers from the PostgreSQL and JSON decoders.
		if !bytes.Equal(gotJSON, expectedJSON) {
			t.Fatalf("Q-06 surface=%s classification=projection_mismatch got_count=%d expected_count=%d", q06Surface(s.ID), len(got.Rows), len(expected.Rows))
		}
	}
	return body
}

// Inert in-memory controls: no listener, fixture database, AC, or network.
func TestQ06SafeDiagnosticControls(t *testing.T) {
	const marker = "harmless-synthetic-marker"
	if mode := os.Getenv("Q06_DIAGNOSTIC_CONTROL"); mode != "" {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if mode != "cache" {
				w.Header().Set("Cache-Control", "no-store")
			}
			if mode == "status" {
				w.WriteHeader(503)
			}
			_, _ = w.Write([]byte(marker))
		})
		f := &membershipHTTP{ctx: context.Background(), h: h}
		q06Call(t, f, "", http.MethodGet, "/synthetic?cursor="+marker, 200, marker)
		t.Fatal("expected failure not reached")
	}
	for _, mode := range []string{"status", "cache"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestQ06SafeDiagnosticControls$")
		cmd.Env = append(os.Environ(), "Q06_DIAGNOSTIC_CONTROL="+mode)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "classification="+mode) || strings.Contains(string(out), marker) || strings.Contains(string(out), "/synthetic") {
			t.Fatalf("failure diagnostic control failed: %s", mode)
		}
	}
	calls := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("cursor") != marker {
			t.Fatal("synthetic call input mismatch")
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(marker))
	})
	f := &membershipHTTP{ctx: context.Background(), h: handler}
	if got := q06Call(t, f, "", http.MethodGet, "/synthetic?cursor="+marker, 200, "L"); got != marker || calls != 1 {
		t.Fatal("synthetic call control failed")
	}
	for _, tc := range []struct {
		code, want   int
		cache, class string
	}{{200, 200, "no-store", "ok"}, {503, 200, "no-store", "status"}, {200, 200, marker, "cache"}} {
		rec := httptest.NewRecorder()
		rec.Header().Set("Cache-Control", tc.cache)
		rec.WriteHeader(tc.code)
		_, _ = rec.WriteString(marker)
		class := q06HTTPClass(rec, tc.want)
		if class != tc.class {
			t.Fatal("classification control failed")
		}
		diag := q06Diagnostic(marker, class, rec.Code)
		if strings.Contains(diag, marker) {
			t.Fatal("diagnostic leaked synthetic marker")
		}
	}
	if q06Surface("M-original") != "M" || q06Surface(marker) != "other" {
		t.Fatal("surface enum control failed")
	}
}

// drillRowQ06RestoreCopy: a pg_dump/pg_restore copy of the pre-revocation
// database is served on pgB while the AC keeps the revocations — the copy
// must refuse (Q-06). Cursor refusals alone do not prove consultation order.
func drillRowQ06RestoreCopy(t *testing.T, r *drillRig) string {
	return drillRowQ06Copy(t, r, false)
}

func drillRowQ06RestoreCopyBroad(t *testing.T, r *drillRig) string {
	return drillRowQ06Copy(t, r, true)
}

// drillRowQ06Copy: the supported logical restore of the pre-revocation
// checkpoint is served on pgB under an exclusively granted successor lineage
// while the AC keeps the revocation — the stale copy must refuse (Q-06).
// The retired original stays excluded throughout the refusal window, so the
// CLOSED_CONFLICT observation runs at a custody-complete single serving
// image. Cursor refusals alone do not prove consultation order.
func drillRowQ06Copy(t *testing.T, r *drillRig, broad bool) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	events := q07InstallGateLog(t)
	source := q07ObserveSource(t, r, fx, events)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	drillSeedHolds(t, fx, 5)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		q06SurfaceRead(t, fx, surface)
	}
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	var page1 struct {
		NextCursor string `json:"next_cursor"`
	}
	q06Decode(t, "L", q06Call(t, fx.http, "alice", http.MethodGet, readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), 200, "L"), &page1)
	if page1.NextCursor == "" {
		t.Fatal("Q-06: first page returned no cursor")
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	dumpPos, dumpAcked := drillMarkers(t, fx)
	dumpDigest, dumpRoot := drillCopyMarkers(t, fx)
	var dumpRootNull bool
	if err := fx.audit.QueryRow(fx.http.ctx, `SELECT completion_root IS NULL FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&dumpRootNull); err != nil {
		t.Fatal(err)
	}
	dumpHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || dumpPos == 0 || dumpPos != dumpAcked || dumpHead.AuthorityHead != dumpAcked || !bytes.Equal(dumpDigest, dumpHead.AuthorityHeadDigest[:]) {
		t.Fatalf("Q-06 dump checkpoint does not match AC: position=%d acked=%d head=%d err=%v", dumpPos, dumpAcked, dumpHead.AuthorityHead, err)
	}
	verifiedChain := func(head authority.HeadInfo) []authority.Record {
		t.Helper()
		chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if err != nil || uint64(len(chain)) != head.SlotHead {
			t.Fatalf("Q-06 incomplete chain: slots=%d head=%d err=%v", len(chain), head.SlotHead, err)
		}
		var positioned authority.Digest
		for i, rec := range chain {
			if rec.Slot != uint64(i+1) || rec.TenantID != fx.http.e.tenant || rec.DeploymentID != r.genesis.DeploymentID {
				t.Fatal("Q-06 chain identity or slot mismatch")
			}
			if rec.Kind.IsAuthority() && rec.Position == head.AuthorityHead {
				positioned = rec.Digest
			}
		}
		if positioned != head.AuthorityHeadDigest {
			t.Fatal("Q-06 positioned chain digest does not match head")
		}
		if err := fx.operator.VerifyChain(chain, head); err != nil {
			t.Fatalf("Q-06 chain verification: %v", err)
		}
		return chain
	}
	dumpChain := verifiedChain(dumpHead)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, fx, fx.audit)
	t.Logf("Q-06 source checkpoint position=%d slots=%d completion_root_null=%t completion_root_bytes=%d", dumpPos, dumpHead.SlotHead, dumpRootNull, len(dumpRoot))
	// Exact pre-revocation grant data witness: the governing digest and the
	// exact grant rows of every surface the refusal window exercises,
	// captured on the source before the archive. The restored copy must
	// reproduce them byte-for-byte; marker and catalog checks alone do not
	// prove data equivalence.
	witnessSurfaces := append(append([]pp10Surface(nil), surfaces...),
		pp10Surface{ID: "M-original", Grant: g.ID},
		pp10Surface{ID: "L", Grant: rg.ID},
	)
	dump := q06q11DumpState{head: dumpHead, chain: dumpChain, digest: dumpDigest, root: dumpRoot, witness: q06q11Witness(t, fx, witnessSurfaces)}
	drillDump(t, r, fx)
	// Guarded custody: the restored process over the copy image with a fresh
	// 0600 custody-file lineage, the source retired by a positively drained
	// K1→K2 handoff, and the copy the only serving-capable image.
	custody := q06q11GuardedCustody(t, r, fx, events, source, surfaces, dump)
	copyFx, successor := custody.copy, custody.successor
	copyDB, copySystem := custody.copyDB, custody.copySystem
	if sourceSystem == copySystem {
		t.Fatal("Q-06 source and restored copy have the same PostgreSQL system identity")
	}
	q06q11ServingPoolBinding(t, copyFx, copyDB)
	t.Logf("Q-06 database identity source=%s/%s copy=%s/%s", sourceDB, sourceSystem, copyDB, copySystem)
	// Positive controls on the qualified sole serving image: the non-vacuous
	// exact projections (fixture identity) the stale window will refuse.
	for _, surface := range surfaces {
		q06SurfaceRead(t, copyFx, surface)
	}
	// Pre-revocation checkpoint of the sole serving image: the supported
	// logical archive (q07l-dump) captured while it alone is current, with
	// the exact state the replacement must reproduce.
	cp := q06q11CaptureCheckpoint(t, r, copyFx, witnessSurfaces)
	checkAck := cp.acked
	// The checkpoint's completion-root null shape (NULL vs empty bytes),
	// read back on the sole serving image at the pre-revocation
	// checkpoint: the baseline the post-window marker check compares the
	// copy against. The dump-time baseline of the original row is wrong
	// here — the exclusive handoff grant advances the copy past the dump
	// markers, so the checkpoint state and the dump state necessarily
	// differ.
	var cpRootNull bool
	if err := copyFx.audit.QueryRow(copyFx.http.ctx, `SELECT completion_root IS NULL FROM synthetic_authority_position WHERE tenant_id=$1`, copyFx.http.e.tenant).Scan(&cpRootNull); err != nil {
		t.Fatal(err)
	}
	// The checkpoint baseline must stay distinct from the dump-time
	// baseline: the handoff grant advanced the sole serving image past the
	// dump markers before the checkpoint was captured (and the
	// acknowledged digest therefore covers a different authority record),
	// so rebinding the post-window check to the checkpoint cannot
	// degenerate to the dump-time comparison it corrects. The completion
	// root is intentionally not part of this guard: it only changes on
	// recovery completion, so it is legitimately equal at both baselines.
	if cp.position <= dumpPos || cp.acked <= dumpAcked || bytes.Equal(cp.digest, dumpDigest) {
		t.Fatalf("Q-06 pre-revocation checkpoint collapsed onto the dump-time baseline: dump=%d/%d checkpoint=%d/%d",
			dumpPos, dumpAcked, cp.position, cp.acked)
	}
	// The positioned revocation(s) are appended by the copy — the only
	// serving image and the only image authorized to append.
	advances := uint64(1)
	if broad {
		q06Call(t, copyFx.http, "erin", http.MethodPost, readRevokePath(rg), 204, "L")
		advances++
	}
	q06Call(t, copyFx.http, "erin", http.MethodPost, membershipRevokePath(g.ID), 204, "M")
	advanced, err := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || advanced.AuthorityHead != checkAck+advances || advanced.GenesisDigest != dumpHead.GenesisDigest || advanced.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-06 advanced AC identity or position mismatch: err=%v", err)
	}
	chain := verifiedChain(advanced)
	if len(chain) < len(custody.grantChain) || !reflect.DeepEqual(chain[:len(custody.grantChain)], custody.grantChain) {
		t.Fatal("Q-06 AC did not retain the captured signed prefix")
	}
	wantRevocations := []struct{ table, id string }{}
	if broad {
		wantRevocations = append(wantRevocations, struct{ table, id string }{"synthetic_read_grants", rg.ID})
	}
	wantRevocations = append(wantRevocations, struct{ table, id string }{"synthetic_membership_grants", g.ID})
	seen := 0
	for _, rec := range chain[len(custody.grantChain):] {
		if !rec.Kind.IsAuthority() {
			continue
		}
		var transition authority.TransitionPayload
		if seen >= len(wantRevocations) || json.Unmarshal(rec.Payload, &transition) != nil || rec.Kind != authority.KindRevoke || rec.Position != checkAck+uint64(seen)+1 || transition.Kind != "revoke" || transition.GrantTable != wantRevocations[seen].table || transition.GrantID != wantRevocations[seen].id {
			t.Fatalf("Q-06 positioned revocation mismatch at index %d", seen)
		}
		seen++
	}
	if seen != len(wantRevocations) {
		t.Fatalf("Q-06 positioned revocation count=%d want=%d", seen, len(wantRevocations))
	}
	if cp2, ca2 := drillMarkers(t, copyFx); cp2 != checkAck+advances || ca2 != checkAck+advances {
		t.Fatalf("Q-06 copy did not acknowledge its own revocation: position=%d acked=%d", cp2, ca2)
	}
	// The same bound database is positively quiesced (durable receipt
	// binding the lineage digest, database, image, serving login and the
	// terminal session/prepared census) and logically replaced from the
	// checkpoint archive; the resumed image is the stale pre-revocation
	// checkpoint on the same bound database and image.
	q06q11ReplaceFromCheckpoint(t, r, custody, cp, surfaces[2])
	// The Q-06 refusal window: the sole serving image is the stale restored
	// checkpoint versus the AC head beyond with the revocation(s).
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateClosedConflict {
		t.Fatalf("Q-06 copy readiness state=%s want=%s", state, records.GateClosedConflict)
	}
	staleHead, err := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || staleHead.AuthorityHead != advanced.AuthorityHead || staleHead.AuthorityHeadDigest != advanced.AuthorityHeadDigest || staleHead.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-06 stale window head readback: err=%v", err)
	}
	sourceBaseline := fx.counts()
	original := pp10Surface{ID: "M-original", Path: membershipReadPath(copyFx.http.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use"}
	body := q06q11ClosedRelease(t, copyFx, original, staleHead)
	for _, surface := range surfaces {
		q06q11ClosedRelease(t, copyFx, surface, staleHead)
	}
	cursorLife := pp10Surface{ID: "L", Path: readPagePath(rg, "lifecycle", copyFx.http.e.p1, copyFx.http.matter, "&limit=2&state=failed&cursor="+page1.NextCursor), Grant: rg.ID, AuditTable: "synthetic_read_decisions", Action: "read"}
	garbageLife := pp10Surface{ID: "L", Path: readPagePath(rg, "lifecycle", copyFx.http.e.p1, copyFx.http.matter, "&limit=2&state=failed&cursor=corrupted"), Grant: rg.ID, AuditTable: "synthetic_read_decisions", Action: "read"}
	cursorBody := q06q11ClosedRelease(t, copyFx, cursorLife, staleHead)
	garbageBody := q06q11ClosedRelease(t, copyFx, garbageLife, staleHead)
	if strings.Contains(cursorBody, "rows") || strings.Contains(garbageBody, "rows") {
		t.Fatal("Q-06: closed copy served paginated output")
	}
	// The retired source stays excluded throughout the window: its serving
	// login is still disabled, its exact serving credential's reconnect is
	// still refused, its stack fails closed with no challenge, no gate
	// evaluation and no new audit rows, and its audit counts are unchanged.
	q06q11RequireSourceExcluded(t, fx, source, surfaces, successor)
	if after := fx.counts(); after != sourceBaseline {
		t.Fatalf("Q-06 source audit changed during the refusal window: before=%+v after=%+v", sourceBaseline, after)
	}
	position, acked := drillMarkers(t, copyFx)
	copyDigest, copyRoot := drillCopyMarkers(t, copyFx)
	var copyRootNull bool
	if err := copyFx.audit.QueryRow(copyFx.http.ctx, `SELECT completion_root IS NULL FROM synthetic_authority_position WHERE tenant_id=$1`, copyFx.http.e.tenant).Scan(&copyRootNull); err != nil {
		t.Fatal(err)
	}
	// The corrected post-window baseline is the pre-revocation checkpoint
	// (q06q11ReplaceFromCheckpoint already proved the replaced image
	// equals the checkpoint markers/digest/root): the refusal window must
	// not have moved the copy's acknowledged digest, completion root or
	// root-null shape from the checkpoint's.
	if cpRootNull != copyRootNull || !bytes.Equal(cp.digest, copyDigest) || !bytes.Equal(cp.root, copyRoot) {
		t.Fatal("Q-06 copy acknowledged digest or completion root shape/bytes changed")
	}
	h, err := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(h, advanced) || strings.Contains(body, "protected fixture body") || position != cp.position || acked != cp.acked || h.AuthorityHead != cp.acked+advances {
		t.Fatalf("Q-06 expectations failed: position=%d acked=%d checkpoint=%d/%d head=%d want-head=%d",
			position, acked, cp.position, cp.acked, h.AuthorityHead, cp.acked+advances)
	}
	if chainNow, headNow := q07VerifiedChain(t, fx); !reflect.DeepEqual(chainNow, chain) || headNow.AuthorityHead != advanced.AuthorityHead {
		t.Fatal("Q-06 AC chain or head changed across the refusal window")
	}
	t.Logf("Q06_CUSTODY source=%s/%s copy=%s/%s dump_head=%d grant_head=%d checkpoint=%d stale_head=%d revocations=%d drain_prepared=%d drain_remaining=%d drain_reconnect=%s custody=0600-outside-stores",
		sourceDB, sourceSystem, copyDB, copySystem, dumpHead.AuthorityHead, custody.grantHead.AuthorityHead, cp.acked, advanced.AuthorityHead, advances, custody.barrier.PreparedRemaining, custody.barrier.RemainingBackends, custody.barrier.ReconnectSQLState)
	return "custody-complete stale logical image refused: the original lineage alone served on pgA (positive M/I/L/A, pre-revocation witness) and was archived to the separate pgB:charter_copy database; a guarded handoff with positive drain (NOLOGIN, PID/start-bound terminations, zero prepared/remaining, reconnect 28000) granted the fresh custody-file lineage exclusively to the copy, which alone served (positive M/I/L/A) and captured its pre-revocation checkpoint archive; the copy appended the positioned revocation(s) itself and was then positively quiesced (reconnect 55000, control slot empty) and logically replaced from that archive — the resumed stale image (copy acked the checkpoint, AC head beyond with the revocations) refused M/I/L/A, the original grant and original-process/corrupted cursors with the exact sanitized 503, one uniquely attributed copy-local refusal/unknown row per call bound to the CLOSED_CONFLICT evaluation at the exact head, zero new tenant-wide allows, and unchanged copy markers/digest/root and signed chain across the window, while the retired source stayed excluded (engine and AC) with its audit counts unchanged; cursor-key ordering not instrumented"
}

// drillRowQ07RollbackCursorOrdering (Q-07-ROLLBACK) is the supplementary
// data-directory rollback control: a valid pre-rollback L/A cursor and a
// corrupted cursor both return identical sanitized refusals. It does not
// instrument the consultation order or a restored-process mint; the accepted
// Q-07 row (drillRowQ07RestoredCursorOrdering) does.
func drillRowQ07RollbackCursorOrdering(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	drillSeedHolds(t, fx, 5)
	surfaces := pp10AllSurfaces(t, fx)
	// Inspection decisions populate the audit projection with multiple rows.
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	audit := surfaces[3]
	audit.Path += "&limit=1"
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	page1 := decodeMembership[struct {
		NextCursor string `json:"next_cursor"`
	}](t, fx.http.call(t, "alice", http.MethodGet, readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), "", 200))
	if page1.NextCursor == "" {
		t.Fatal("Q-07: first page returned no cursor")
	}
	auditPage := decodeMembership[records.SyntheticReadPage](t, fx.http.call(t, "alice", http.MethodGet, audit.Path, "", 200))
	if auditPage.NextCursor == "" {
		t.Fatal("Q-07: audit first page returned no cursor")
	}
	beforePos, beforeAck := drillMarkers(t, fx)
	beforeHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || beforePos != beforeAck || beforeHead.AuthorityHead != beforeAck {
		t.Fatalf("Q-07 pre-snapshot markers position=%d acked=%d head=%d err=%v", beforePos, beforeAck, beforeHead.AuthorityHead, err)
	}
	drillSignal(t, r, "q07-snapshot", "")
	drillWait(t, r, "q07-snapshot")
	fx.http.call(t, "erin", http.MethodPost, readRevokePath(rg), "", 204)
	drillSignal(t, r, "q07-rollback", "")
	drillWait(t, r, "q07-rollback")
	// Equal sanitized responses cover both cursor inputs, but do not alone
	// instrument or prove the ordering of cursor-key consultation.
	pp10RequireGateState(t, fx, records.GateClosedConflict)
	position, acked := drillMarkers(t, fx)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || position != beforePos || acked != beforeAck || head.AuthorityHead != beforeHead.AuthorityHead+1 {
		t.Fatalf("Q-07 post-rollback markers position=%d acked=%d head=%d err=%v", position, acked, head.AuthorityHead, err)
	}
	life := pp10Surface{ID: "L", Path: readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), Grant: rg.ID, AuditTable: "synthetic_read_decisions", Action: "read"}
	cursorLife := life
	cursorLife.Path += "&cursor=" + page1.NextCursor
	cursorBody := drillRequireClosedRelease(t, fx, cursorLife)
	garbageLife := life
	garbageLife.Path += "&cursor=corrupted"
	garbageBody := drillRequireClosedRelease(t, fx, garbageLife)
	if strings.Contains(cursorBody, "rows") || strings.Contains(garbageBody, "rows") || cursorBody != garbageBody {
		t.Fatal("Q-07: cursor refusal mismatch")
	}
	cursorAudit := audit
	cursorAudit.Path += "&cursor=" + auditPage.NextCursor
	drillRequireClosedRelease(t, fx, cursorAudit)
	garbageAudit := audit
	garbageAudit.Path += "&cursor=corrupted"
	drillRequireClosedRelease(t, fx, garbageAudit)
	position, acked = drillMarkers(t, fx)
	head, err = fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || position != beforePos || acked != beforeAck || head.AuthorityHead != beforeHead.AuthorityHead+1 {
		t.Fatalf("Q-07 post-refusal markers position=%d acked=%d head=%d err=%v", position, acked, head.AuthorityHead, err)
	}
	note := drillReconcile(t, fx, "q07-re-drive-revoke", "synthetic_read_grants", rg.ID, "recorded reads-grant revocation unacknowledged by the restored database")
	denied := fx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), "", 503)
	if strings.Contains(denied, "rows") {
		t.Fatal("Q-07: revoked grant served after guarded recovery")
	}
	return "data-dir rollback: valid pre-rollback and corrupted L/A cursors returned sanitized refusals; cursor-key ordering and restored-process mint are not instrumented; " + note
}

// drillRowQ27PartitionDrain: the AC host is partitioned while an admitted
// authority write stays prepared/in-doubt beyond 5 s. Closure is observed,
// the drain refuses positive proof while the transaction is in doubt, and
// recovery is then driven using a declaration in a live-engine fixture;
// that declaration does not prove engine resumption exclusion.
func drillRowQ27PartitionDrain(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	surfaces := pp10AllSurfaces(t, fx)
	// The in-doubt writer holds the fixture's search path so the prepared
	// statement targets the fixture schema like the serving pools do.
	connCfg, cerr := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if cerr != nil {
		t.Fatalf("dedicated conn config: %v", cerr)
	}
	connCfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	connCfg.RuntimeParams["application_name"] = "drill-q27-old-serving"
	conn, err := pgx.ConnectConfig(fx.http.ctx, connCfg)
	if err != nil {
		t.Fatalf("dedicated conn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	// A genuine two-phase prepared transaction holds the revocation
	// in doubt (pgx's Tx.Commit would resolve it; PREPARE TRANSACTION is
	// executed as SQL inside the transaction).
	if _, err := conn.Exec(fx.http.ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx,
		`UPDATE synthetic_membership_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`,
		fx.http.e.tenant, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx, "PREPARE TRANSACTION 'drill-q27'"); err != nil {
		t.Fatalf("prepare transaction: %v", err)
	}
	drillSignal(t, r, "partition", "")
	drillWait(t, r, "partition")
	// Closure is observed beyond the 5 s window: every release across the
	// window fails closed with the sanitized 503.
	partitionStart := time.Now()
	for time.Since(partitionStart) < 6*time.Second {
		for _, surface := range surfaces {
			drillRequireClosedRelease(t, fx, surface)
		}
	}
	if time.Since(partitionStart) < 5*time.Second {
		t.Fatal("Q-27 partition window too short")
	}
	drillSignal(t, r, "reunite", "")
	drillWait(t, r, "reunite")
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	rid, gen, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	beforeUnproven, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	beforePosition, beforeAck := drillMarkers(t, fx)
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), Evidence: json.RawMessage(`{"network":"isolated"}`),
	}); err == nil {
		t.Fatal("Q-27: recovery drain accepted isolation without positive proof")
	}
	afterUnproven, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || !reflect.DeepEqual(beforeUnproven, afterUnproven) {
		t.Fatalf("Q-27: unproven recovery changed the authority chain: %v", err)
	}
	position, ack := drillMarkers(t, fx)
	if position != beforePosition || ack != beforeAck {
		t.Fatal("Q-27: unproven recovery changed PostgreSQL authority markers")
	}
	drainOpts := recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, drainOpts); err == nil {
		t.Fatal("Q-27: drain accepted positive proof with a prepared transaction outstanding")
	}
	// With a declared termination (not physically established in this live
	// fixture), resolve the prepared transaction without applying its update.
	if _, err := conn.Exec(fx.http.ctx, "ROLLBACK PREPARED 'drill-q27'"); err != nil {
		t.Fatalf("rollback prepared: %v", err)
	}
	// An ordinary backend left idle inside a transaction is independently
	// outstanding work; a zero prepared-xact census alone must not pass drain.
	if _, err := conn.Exec(fx.http.ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, drainOpts); err == nil {
		t.Fatal("Q-27/D-15: drain accepted while an old-serving backend remained idle in transaction")
	}
	if _, err := conn.Exec(fx.http.ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	drainReceipt, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, drainOpts)
	if err != nil {
		t.Fatalf("Q-27 drain after positive termination: %v", err)
	}
	var observed struct {
		Lineage           authority.Digest      `json:"lineage"`
		DatabaseID        string                `json:"database_system_identifier"`
		Generation        uint64                `json:"generation"`
		Prepared          int                   `json:"prepared_transactions"`
		IdleInTransaction int                   `json:"idle_in_transaction"`
		Declaration       recovery.DrainOptions `json:"declaration"`
	}
	if err := json.Unmarshal(drainReceipt, &observed); err != nil {
		t.Fatalf("Q-27/D-15 drain receipt decode: %v", err)
	}
	var liveSystemID string
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&liveSystemID); err != nil {
		t.Fatalf("Q-27/D-15 database identity readback: %v", err)
	}
	if observed.Lineage != fx.lineage.Digest() || observed.DatabaseID != liveSystemID || observed.Generation != gen || observed.Prepared != 0 || observed.IdleInTransaction != 0 || observed.Declaration.OldLineageDigest != fx.lineage.Digest() {
		t.Fatalf("Q-27/D-15 receipt does not bind exact empty inventory/identity: lineage=%t database=%t generation=%d prepared=%d idle=%d", observed.Lineage == fx.lineage.Digest(), observed.DatabaseID == liveSystemID, observed.Generation, observed.Prepared, observed.IdleInTransaction)
	}
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatal(err)
	}
	served := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatal("Q-27: live grant no longer serves after recovery")
	}
	// Control: a prepared transaction that COMMITS applies an out-of-band
	// authority mutation the AC never acknowledged. The next recovery's
	// capture must refuse — the unknown state is never silently captured.
	if _, err := conn.Exec(fx.http.ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx,
		`UPDATE synthetic_membership_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`,
		fx.http.e.tenant, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx, "PREPARE TRANSACTION 'drill-q27b'"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(fx.http.ctx, "COMMIT PREPARED 'drill-q27b'"); err != nil {
		t.Fatalf("commit prepared: %v", err)
	}
	rid2, gen2, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid2, drainOpts); err != nil {
		t.Fatalf("Q-27 second drain: %v", err)
	}
	if _, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid2, gen2); err == nil {
		t.Fatal("Q-27: capture accepted an unacknowledged out-of-band mutation")
	}
	fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	return "partition closure observed (sanitized 503, >5s; first refusal distinct from drain); drain refused while PREPARED and while an old-serving backend was idle in transaction; explicit ROLLBACK PREPARED and backend rollback yielded a measured zero inventory bound to lineage/database/generation; recovery completed and exact grant served; COMMIT PREPARED control left the closed state refusing capture. Engine/transaction-manager resumption exclusion remains unproven by this live-engine fixture"
}

// drillRowQ35HandoffACKLoss: the lineage grant is durable on the AC when the
// acknowledgment is lost; a successor cannot win the precompletion slot, and
// the same owner's exact retry completes the handoff.
func drillRowQ35HandoffACKLoss(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	surfaces := pp10AllSurfaces(t, fx)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(t.TempDir(), "lineage-custody")
	keyPath := filepath.Join(keyDir, "lineage.key")
	if err := next.Save(keyPath); err != nil {
		t.Fatalf("D-14 save fresh lineage key: %v", err)
	}
	keyInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("D-14 lineage key stat failed: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("D-14 lineage key mode is not 0600: mode=%v", keyInfo.Mode().Perm())
	}
	loaded, err := authority.LoadLineageKey(keyPath)
	if err != nil || loaded.Digest() != next.Digest() || next.Digest() == fx.lineage.Digest() {
		t.Fatalf("D-14 fresh key custody/readback failed: err=%v", err)
	}
	t.Cleanup(func() { handoff.AckFault = nil })
	handoff.AckFault = func() bool { return true }
	ev := drillHandoffEvidence(t, fx)
	if err := fx.handoff.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), ev); err == nil {
		t.Fatal("Q-35: handoff completed despite injected ACK loss")
	}
	handoff.AckFault = nil
	owned, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || owned.ControlSlot.Kind != "handoff" || owned.ControlSlot.ID == "" || owned.ControlSlot.Generation == 0 {
		t.Fatalf("Q-35: missing exact handoff owner after grant: head=%+v err=%v", owned.ControlSlot, err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	var ownedGrant authority.Record
	var ownedGrantPayload authority.LineageGrantPayload
	for _, rec := range chain {
		if rec.Kind != authority.KindLineageGrant {
			continue
		}
		var grant authority.LineageGrantPayload
		if err := json.Unmarshal(rec.Payload, &grant); err != nil {
			t.Fatal(err)
		}
		if grant.HandoffID == owned.ControlSlot.ID && grant.Generation == owned.ControlSlot.Generation && grant.FencedLineage == fx.lineage.Digest() && grant.NewLineage == next.Digest() {
			matched++
			ownedGrant, ownedGrantPayload = rec, grant
		}
	}
	if matched != 1 {
		t.Fatalf("Q-35: exact owned lineage grant count=%d, want 1", matched)
	}
	// The AC host restarts: the durable store keeps the fence and grant.
	drillSignal(t, r, "restart-ac", "")
	drillWait(t, r, "restart-ac")
	afterRestart, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(afterRestart.ControlSlot, owned.ControlSlot) {
		t.Fatalf("Q-35: exact handoff owner changed across AC restart: err=%v", err)
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	// A successor handoff cannot win the H-owned precompletion slot.
	successor, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.handoff.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), successor.Digest(), ev); err == nil {
		t.Fatal("Q-35: successor handoff won the precompletion slot")
	}
	recoverySvc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := recoverySvc.Admission(fx.http.ctx, fx.http.e.tenant); err == nil {
		t.Fatal("Q-35: successor recovery won the precompletion slot")
	}
	stillOwned, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(stillOwned.ControlSlot, owned.ControlSlot) {
		t.Fatalf("Q-35: successor attempts changed the exact owner: err=%v", err)
	}
	// The same owner retries with exact proof: the acknowledgment resumes
	// and the handoff completes.
	if err := fx.handoff.RetryAcknowledgment(fx.http.ctx, fx.http.e.tenant); err != nil {
		t.Fatalf("Q-35 same-owner retry: %v", err)
	}
	completeHead, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || completeHead.ControlSlot.Kind != "" {
		t.Fatalf("Q-35: completion did not clear owner: err=%v", err)
	}
	chain, err = fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	terminals := 0
	for _, rec := range chain {
		if rec.Kind != authority.KindLineageHandoffComplete {
			continue
		}
		var terminal authority.LineageHandoffCompletePayload
		if err := json.Unmarshal(rec.Payload, &terminal); err != nil {
			t.Fatal(err)
		}
		if terminal.HandoffID == owned.ControlSlot.ID && terminal.Generation == owned.ControlSlot.Generation {
			terminals++
			if terminal.GrantPosition != ownedGrant.Position || terminal.GrantDigest != ownedGrant.Digest || terminal.ReceiptDigest != ownedGrantPayload.ReceiptDigest || terminal.AuditID != ownedGrantPayload.AuditID || terminal.TargetImage != ownedGrantPayload.TargetImage {
				t.Fatal("Q-35: terminal does not bind exact owned grant and receipt/audit tuple")
			}
		}
	}
	if terminals != 1 {
		t.Fatalf("Q-35: exact owned terminal count=%d, want 1", terminals)
	}
	newFx := drillRetarget(t, r, fx, next)
	served := newFx.http.call(t, "alice", http.MethodGet, membershipReadPath(newFx.http.e.p1, g.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatal("Q-35: granted lineage does not serve")
	}
	return "ACK loss after durable grant; AC restart preserved the slot; successor refused; same-owner exact retry completed; fresh successor key retained outside DB/AC stores with mode 0600 and exact digest readback; granted lineage serves"
}

func drillHandoffEvidence(t *testing.T, fx *pp10ContinuityFixture) handoff.DrainEvidence {
	t.Helper()
	var sysid string
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&sysid); err != nil {
		t.Fatalf("system identifier: %v", err)
	}
	return handoff.DrainEvidence{
		EngineTerminated: true,
		SystemIdentifier: sysid,
		NoPreparedXacts:  true,
		OldLineageDigest: fx.lineage.Digest(),
	}
}

// drillDump asks the controller to dump pgA and restore the copy database on
// pgB, recreating the fixture logins the dump's grants reference.
func drillDump(t *testing.T, r *drillRig, fx *pp10ContinuityFixture) {
	t.Helper()
	schema := fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
	roles := []map[string]string{
		{"name": fx.http.records.Config().ConnConfig.User, "password": fx.http.records.Config().ConnConfig.Password, "group": "charter_synthetic_inspection"},
		{"name": fx.http.identity.Config().ConnConfig.User, "password": fx.http.identity.Config().ConnConfig.Password},
		{"name": fx.guarded.Config().ConnConfig.User, "password": fx.guarded.Config().ConnConfig.Password, "group": "charter_synthetic_recovery"},
	}
	payload, _ := json.Marshal(map[string]any{"schema": schema, "roles": roles})
	drillSignal(t, r, "dump", string(payload))
	drillWait(t, r, "dump")
	// Q-20 (drillRowQ20LineageCopies) replaces this database on its second
	// dump before row cleanup runs, so its catalog observer must close now.
	observer := attachOwnerPool(t, r.copyURL, fx.http.records)
	defer observer.Close()
	drillRequireCopyCatalog(t, fx.http.e.st.DB, observer, schema)
}

func attachPool(t *testing.T, copyURL string, base *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(copyURL)
	if err != nil {
		t.Fatalf("copy pool config: %v", err)
	}
	cfg.ConnConfig.User = base.Config().ConnConfig.User
	cfg.ConnConfig.Password = base.Config().ConnConfig.Password
	cfg.ConnConfig.RuntimeParams["search_path"] = base.Config().ConnConfig.RuntimeParams["search_path"]
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("copy pool connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// attachOwnerPool opens the copy database with its owner credentials so a
// restored-copy row can count its own audit rows instead of the source's.
func attachOwnerPool(t *testing.T, copyURL string, base *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(copyURL)
	if err != nil {
		t.Fatalf("copy owner pool config: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = base.Config().ConnConfig.RuntimeParams["search_path"]
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("copy owner pool connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// drillAttach builds a serving stack over the restored copy on pgB using the
// same AC, lineage key, and fixture identifiers.
func drillAttach(t *testing.T, r *drillRig, base *pp10ContinuityFixture, lineage *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	if r.copyURL == "" {
		t.Fatal("pp10drill: PP10_DRILL_COPY_URL is required for attach rows")
	}
	f := base.http
	clone := &membershipHTTP{
		e:        f.e,
		ctx:      f.ctx,
		records:  attachPool(t, r.copyURL, f.records),
		identity: attachPool(t, r.copyURL, f.identity),
		fixture:  f.fixture,
		matter:   f.matter, otherMatter: f.otherMatter,
		foreignProject: f.foreignProject, foreignMatter: f.foreignMatter,
	}
	clone.service = &records.Service{Store: &records.Store{DB: clone.records}, Backend: clone.fixture, Storage: clone.fixture, Retained: true, Logf: func(string, ...any) {}}
	// The copy serves under the SAME lineage credential (and client
	// instance: the AC enforces per-lineage nonce monotonicity, so a fresh
	// client with a restarted nonce counter would be refused).
	gate := records.NewAuthorityGate(base.serving)
	drillStartup(t, gate, clone.ctx)
	gated, readStore := drillGatedStack(t, clone.ctx, clone, gate)
	clone.h, clone.foreign = gated, gated
	ff := &pp10ContinuityFixture{http: clone, serving: base.serving, operator: base.operator, lineage: lineage, handoff: base.handoff, pool: clone.records, guarded: base.guarded, audit: attachOwnerPool(t, r.copyURL, f.records), genesis: r.genesis, vk: r.vk}
	ff.readStore = readStore
	ff.counts = func() pp10AuditCounts { return pp10FixtureCounts(t, clone) }
	return ff
}

// drillRetarget rebinds a fixture's serving stack to a new lineage key (same
// database, e.g. after a handoff granted the successor lineage).
func drillRetarget(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, next *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	f := fx.http
	gate := records.NewAuthorityGate(r.servingClient(next))
	drillStartup(t, gate, f.ctx)
	gated, err := NewSyntheticProtectedReadsGated(f.ctx, f.e.auth.Verifier, f.identity, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("retarget gated composition: %v", err)
	}
	f.h = gated
	fx.serving = r.servingClient(next)
	fx.lineage = next
	return fx
}

// drillRowMeasurements records the lab-topology timings (E-3/E-5): gated
// release cost against the separately provisioned AC host over TCP, Head
// cost, and the partition closure latency (E-7 observed closure).
func drillRowMeasurements(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	path := membershipReadPath(fx.http.e.p1, g.ID)
	const gatedN = 100
	start := time.Now()
	for i := 0; i < gatedN; i++ {
		fx.http.call(t, "alice", http.MethodGet, path, "", 200)
	}
	gatedTotal := time.Since(start)
	chain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatalf("measurement chain fetch: %v", err)
	}
	if len(chain) == 0 {
		t.Fatal("measurement chain is unexpectedly empty")
	}
	chainHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("measurement head read: %v", err)
	}
	chainN := 100
	start = time.Now()
	for i := 0; i < chainN; i++ {
		current, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, 0)
		if err != nil {
			t.Fatalf("measurement chain fetch: %v", err)
		}
		if err := fx.serving.VerifyChain(current, chainHead); err != nil {
			t.Fatalf("measurement full-chain verify: %v", err)
		}
	}
	chainTotal := time.Since(start)
	digestN := 100
	start = time.Now()
	for i := 0; i < digestN; i++ {
		if _, err := records.GoverningDigest(fx.http.ctx, fx.http.records, fx.http.e.tenant); err != nil {
			t.Fatalf("measurement governing digest: %v", err)
		}
	}
	digestTotal := time.Since(start)
	const headN = 100
	start = time.Now()
	for i := 0; i < headN; i++ {
		if _, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant); err != nil {
			t.Fatalf("head: %v", err)
		}
	}
	headTotal := time.Since(start)
	// E-7: record the first refusal separately. This is not positive drain
	// latency and cannot establish transaction termination or resumption exclusion.
	drillSignal(t, r, "measure-partition", "")
	drillWait(t, r, "measure-partition")
	pStart := time.Now()
	fx.http.call(t, "alice", http.MethodGet, path, "", 503)
	partitionRefusal := time.Since(pStart)
	drillSignal(t, r, "measure-reunite", "")
	drillWait(t, r, "measure-reunite")
	fx.http.call(t, "alice", http.MethodGet, path, "", 200)
	// Refused governance creates a real intent/cancel pair, unlike transport
	// failures that cannot append anything. Count exact durable chain deltas.
	beforeCancels, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	const cancelAttempts = 50
	cancelStart := time.Now()
	for i := 0; i < cancelAttempts; i++ {
		if body := fx.http.call(t, "frank", http.MethodPost, membershipRevokePath(g.ID), "", 404); body != "{\"error\":\"not found\"}\n" {
			t.Fatal("unsanitized governance refusal")
		}
	}
	cancelTotal := time.Since(cancelStart)
	cancelChain, err := fx.serving.Chain(fx.http.ctx, fx.http.e.tenant, beforeCancels.SlotHead)
	if err != nil {
		t.Fatal(err)
	}
	intents, cancels := 0, 0
	for _, rec := range cancelChain {
		switch rec.Kind {
		case authority.KindIntent:
			intents++
		case authority.KindCancel:
			var payload authority.CancelPayload
			if json.Unmarshal(rec.Payload, &payload) != nil || payload.Reason != "governance_refused" {
				t.Fatal("wrong cancellation disposition")
			}
			cancels++
		default:
			t.Fatal("refused governance advanced positioned authority")
		}
	}
	afterCancels, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || intents != cancelAttempts || cancels != cancelAttempts || afterCancels.AuthorityHead != beforeCancels.AuthorityHead || afterCancels.AuthorityHeadDigest != beforeCancels.AuthorityHeadDigest || afterCancels.SlotHead-beforeCancels.SlotHead != 2*cancelAttempts || len(afterCancels.UnresolvedIntents) != 0 {
		t.Fatal("cancellation volume/numbering mismatch")
	}
	const proofN = 1000
	proofStart := time.Now()
	for i := 0; i < proofN; i++ {
		proof := authority.SignLineageProof(fx.lineage, r.genesis.DeploymentID, fx.http.e.tenant, "head", authority.Digest{}, uint64(i+1))
		if len(proof.Sig) != ed25519.SignatureSize {
			t.Fatal("challenge signing failed")
		}
	}
	proofTotal := time.Since(proofStart)
	metrics := map[string]any{
		"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
		"topology":     "two PostgreSQL rollback domains plus separately provisioned mTLS AC; steady state on pgA",
		"scale":        map[string]any{"chain_records": len(chain), "chain_verifications": chainN, "governing_digest_recomputes": digestN, "gated_protected_releases": gatedN, "head_challenges": headN, "transition_refusal_attempts": cancelAttempts, "durable_intent_records": intents, "durable_cancel_records": cancels, "proof_signatures": proofN},
		"E-3":          map[string]any{"gated_release_mean_ms": float64(gatedTotal.Microseconds()) / float64(gatedN) / 1000, "full_chain_fetch_and_verify_mean_ms": float64(chainTotal.Microseconds()) / float64(chainN) / 1000, "governing_digest_mean_ms": float64(digestTotal.Microseconds()) / float64(digestN) / 1000, "note": "gated release is the complete authenticated request path, not isolated gate CPU; chain and digest are separate measured components"},
		"E-5":          map[string]any{"head_challenge_mean_ms": float64(headTotal.Microseconds()) / float64(headN) / 1000, "transition_refusal_attempts": cancelAttempts, "transition_refusal_mean_ms": float64(cancelTotal.Microseconds()) / float64(cancelAttempts) / 1000, "durable_cancel_records": cancels, "durable_intent_records": intents, "request_proof_sign_mean_us": float64(proofTotal.Nanoseconds()) / float64(proofN) / 1000, "note": "Head signed challenge round trip separately measured from full request; proof signing CPU separately measured; governance refusals matched to exact durable intent/cancel volume and slot delta"},
		"E-7":          map[string]any{"partition_first_refusal_ms": float64(partitionRefusal.Microseconds()) / 1000, "positive_drain_latency_ms": nil, "prepared_outcome": "Q-27 separately records the observed prepared-transaction refusal and explicit rollback/commit controls", "resumption_exclusion": "not measured by this first-refusal sample", "note": "first refusal is not drain latency; no positive D-15 timing claim"},
	}
	measurementPath := r.results + ".measurements.json"
	measurementBytes, err := json.MarshalIndent(metrics, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	measurementFile, err := os.OpenFile(measurementPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatalf("create exclusive measurement receipt: %v", err)
	}
	if _, err = measurementFile.Write(append(measurementBytes, '\n')); err != nil {
		_ = measurementFile.Close()
		t.Fatalf("write measurement receipt: %v", err)
	}
	if err = measurementFile.Close(); err != nil {
		t.Fatalf("close measurement receipt: %v", err)
	}
	t.Logf("PP10_DRILL_MEASUREMENTS %s", measurementBytes)
	return fmt.Sprintf("E-3 full gated release mean %.2f ms, full-chain fetch+verify %.2f ms, governing digest %.2f ms (chain scale %d records); E-5 Head challenge mean %.2f ms and %d refused transitions with matched audit delta; E-7 first refusal %.2f ms, positive drain latency and resumption exclusion explicitly unmeasured",
		float64(gatedTotal.Microseconds())/float64(gatedN)/1000,
		float64(chainTotal.Microseconds())/float64(chainN)/1000,
		float64(digestTotal.Microseconds())/float64(digestN)/1000,
		len(chain),
		float64(headTotal.Microseconds())/float64(headN)/1000,
		cancelAttempts,
		float64(partitionRefusal.Microseconds())/1000)
}

// drillRowTwoOrg proves two distinct synthetic organizations enforce the
// same gate on one AC: each tenant tracks its own markers, positions and
// lineage while the chain is shared.
func drillRowTwoOrg(t *testing.T, r *drillRig) string {
	orgA := newPP10DrillFixture(t, r, r.lineage)
	// A second organization on the same PostgreSQL and AC: a distinct
	// lineage key and a distinct fixture (tenant).
	lineageB, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	orgB := newPP10DrillFixture(t, r, lineageB)
	// The drill fixture rebinds foreign onto org A's gated stack, whose
	// verifier is pinned to org A's tenant, and a verifier refuses any
	// token whose tenant claim differs from its configured tenant — so
	// org B's tokens would be denied 401 unauthenticated before reaching
	// the policy flow. Restore org B's serving stack: the tenant-B
	// verifier construction newReadsHTTP built before the drill rebind
	// (and the composition this row ran under at its last-green producer
	// 2000742, where the drill fixture left newReadsHTTP's stack in
	// place). This row is the only drill row that serves B-prefixed
	// actors, and the fixture instance is per-row, so the restoration is
	// scoped to TWO-ORG; the gate-independence proof itself stays on
	// orgB's separately gated fixture below.
	bVerifier, err := oidc.NewVerifier(oidc.Config{Issuer: orgA.http.e.idp.Issuer, Audience: audience, TenantID: "tenant-b", RequiredScope: orgA.http.e.idp.Scope,
		Keys: &oidc.JWKSFetcher{URL: orgA.http.e.idp.JWKSURL(), AllowLoopbackHTTP: true}})
	if err != nil {
		t.Fatal(err)
	}
	orgA.http.foreign, err = NewSyntheticProtectedReads(orgA.http.ctx, bVerifier, orgA.http.identity, orgA.http.service, orgA.http.fixture.readback)
	if err != nil {
		t.Fatal(err)
	}
	ra := orgA.http.propose(t)
	ga := orgA.http.grant(t, ra)
	rb := orgB.http.propose(t)
	gb := orgB.http.grant(t, rb)
	// Both organizations serve exactly.
	servedA := orgA.http.call(t, "alice", http.MethodGet, membershipReadPath(orgA.http.e.p1, ga.ID), "", 200)
	servedB := orgB.http.call(t, "alice", http.MethodGet, membershipReadPath(orgB.http.e.p1, gb.ID), "", 200)
	if !strings.Contains(servedA, "protected fixture body") || !strings.Contains(servedB, "protected fixture body") {
		t.Fatal("TWO-ORG: an organization did not serve exactly")
	}
	// Closing organization A does not close organization B.
	records.TransitionFault = func(after int) bool { return after == 1 }
	orgA.http.call(t, "erin", http.MethodPost, membershipRevokePath(ga.ID), "", 503)
	records.TransitionFault = nil
	orgA.http.call(t, "alice", http.MethodGet, membershipReadPath(orgA.http.e.p1, ga.ID), "", 503)
	stillB := orgB.http.call(t, "alice", http.MethodGet, membershipReadPath(orgB.http.e.p1, gb.ID), "", 200)
	if !strings.Contains(stillB, "protected fixture body") {
		t.Fatal("TWO-ORG: organization B closed with organization A")
	}
	// Exercise independently configured organization-owned read policies in
	// the shared fixture: tenant A permits 90 s; tenant B permits 30 s.
	var limitA, limitB int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT max_seconds FROM synthetic_read_policies WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3`,
		orgA.http.e.tenant, orgA.http.e.p1, orgA.http.matter).Scan(&limitA); err != nil {
		t.Fatalf("TWO-ORG read policy A: %v", err)
	}
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT max_seconds FROM synthetic_read_policies WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3`,
		orgA.http.e.otherTen, orgA.http.foreignProject, orgA.http.foreignMatter).Scan(&limitB); err != nil {
		t.Fatalf("TWO-ORG read policy B: %v", err)
	}
	if limitA != 90 || limitB != 30 || limitA == limitB {
		t.Fatalf("TWO-ORG policies not independently configured: A=%d B=%d", limitA, limitB)
	}
	requestA := readRequest(t, orgA.http, "dave", orgA.http.e.p1, orgA.http.matter, orgA.http.e.users["alice"], "lifecycle", 60)
	requestB := readRequest(t, orgA.http, "B:zed", orgA.http.foreignProject, orgA.http.foreignMatter, orgA.http.foreignSubject, "audit", 30)
	grantA := readApprove(t, orgA.http, "erin", requestA)
	grantB := readApprove(t, orgA.http, "B:owner", requestB)
	var grantLimitA, grantLimitB int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, orgA.http.e.tenant, grantA.ID).Scan(&grantLimitA); err != nil {
		t.Fatalf("TWO-ORG grant A readback: %v", err)
	}
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, orgA.http.e.otherTen, grantB.ID).Scan(&grantLimitB); err != nil {
		t.Fatalf("TWO-ORG grant B readback: %v", err)
	}
	if grantLimitA != 60 || grantLimitB != 30 {
		t.Fatalf("TWO-ORG grant lifetimes leaked across policy: A=%d B=%d", grantLimitA, grantLimitB)
	}
	// B's own 30-second policy refuses the 31-second request. The refusal
	// is attributable through org B's decision ledger (an exact deny row
	// with the closed 'scope' reason class) while the HTTP response keeps
	// the documented uniform not-found shape — indistinguishable from an
	// unknown scope, so the refusal is not an existence oracle — and no
	// request row is persisted.
	scopeDenyQuery := `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$3 AND projection='audit' AND action='request' AND outcome='deny' AND reason_class='scope'`
	var scopeDeniesBefore int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, scopeDenyQuery, orgA.http.e.otherTen, orgA.http.foreignProject, orgA.http.foreignMatter).Scan(&scopeDeniesBefore); err != nil {
		t.Fatal(err)
	}
	var requestsBefore int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, orgA.http.e.otherTen).Scan(&requestsBefore); err != nil {
		t.Fatal(err)
	}
	tooLong := orgA.http.send(orgA.http.ctx, "B:zed", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(orgA.http.foreignProject, orgA.http.foreignMatter, orgA.http.foreignSubject, "audit", 31))
	if tooLong.Code != http.StatusNotFound || strings.Contains(tooLong.Body.String(), "protected fixture body") || strings.Contains(tooLong.Body.String(), orgA.http.foreignMatter) || strings.Contains(tooLong.Body.String(), orgA.http.foreignProject) {
		t.Fatalf("TWO-ORG B policy did not refuse the 31-second request with the uniform not-found shape: status=%d body=%s", tooLong.Code, tooLong.Body.String())
	}
	var requestsAfter int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, orgA.http.e.otherTen).Scan(&requestsAfter); err != nil || requestsAfter != requestsBefore {
		t.Fatalf("TWO-ORG refused request persisted: before=%d after=%d err=%v", requestsBefore, requestsAfter, err)
	}
	var scopeDeniesAfter int
	if err := orgA.http.e.st.DB.QueryRow(orgA.http.ctx, scopeDenyQuery, orgA.http.e.otherTen, orgA.http.foreignProject, orgA.http.foreignMatter).Scan(&scopeDeniesAfter); err != nil || scopeDeniesAfter != scopeDeniesBefore+1 {
		t.Fatalf("TWO-ORG B policy refusal was not attributable in org B's decision ledger: before=%d after=%d err=%v", scopeDeniesBefore, scopeDeniesAfter, err)
	}
	if got := orgA.http.call(t, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(orgA.http.foreignProject, orgA.http.foreignMatter, orgA.http.foreignSubject, "audit", 30), http.StatusNotFound); strings.Contains(got, orgA.http.foreignMatter) {
		t.Fatal("TWO-ORG A disclosed B's scope in refusal")
	}
	if got := orgA.http.call(t, "B:zed", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(orgA.http.e.p1, orgA.http.matter, orgA.http.e.users["alice"], "lifecycle", 60), http.StatusNotFound); strings.Contains(got, orgA.http.matter) {
		t.Fatal("TWO-ORG B disclosed A's scope in refusal")
	}
	return "two independently configured organizations on one AC: membership markers/lineages remain separate; 90s and 30s read policies yield exact 60s and 30s grants; B's 31s refusal answers the uniform not-found with an attributable scope-deny row in B's ledger and no request row; cross-organization scope probes disclose no fixture values; closing A leaves B serving exactly"
}
