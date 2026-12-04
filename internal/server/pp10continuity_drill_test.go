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
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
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
	ID   string `json:"id"`
	Note string `json:"note"`
}

func drillMark(r *drillRig, name, ext string) string {
	return filepath.Join(r.markers, name+"."+ext)
}

func drillSignal(t *testing.T, r *drillRig, name, payload string) {
	t.Helper()
	if payload != "" {
		if err := os.WriteFile(drillMark(r, name, "payload"), []byte(payload), 0o644); err != nil {
			t.Fatalf("drill signal payload: %v", err)
		}
	}
	if err := os.WriteFile(drillMark(r, name, "request"), []byte("1"), 0o644); err != nil {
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
	r := &drillRig{
		acURL:   os.Getenv("PP10_DRILL_AC_URL"),
		store:   os.Getenv("PP10_DRILL_STORE"),
		markers: os.Getenv("PP10_DRILL_MARKERS"),
		results: os.Getenv("PP10_DRILL_RESULTS"),
		copyURL: os.Getenv("PP10_DRILL_COPY_URL"),
	}
	if r.acURL == "" || r.store == "" || r.markers == "" || r.results == "" {
		t.Fatal("pp10drill: PP10_DRILL_AC_URL, PP10_DRILL_STORE, PP10_DRILL_MARKERS and PP10_DRILL_RESULTS are required")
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
	r.transport = &http.Transport{MaxIdleConns: 8, IdleConnTimeout: 30 * time.Second}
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
		if i == 39 && os.Getenv("PP10_DEBUG") != "" {
			t.Logf("DEBUG startup last error: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("authority gate startup: %v", err)
}

func newPP10DrillFixture(t *testing.T, r *drillRig, lineage *authority.LineageKey) *pp10ContinuityFixture {
	t.Helper()
	f := newReadsHTTP(t)
	operator := r.operatorClient()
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
	gated, err := NewSyntheticProtectedReadsGated(f.ctx, f.e.auth.Verifier, f.identity, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatalf("gated composition: %v", err)
	}
	f.h = gated
	ff := &pp10ContinuityFixture{http: f, serving: serving, operator: operator, lineage: lineage, handoff: handoffService, pool: f.records, guarded: guarded, genesis: r.genesis, vk: r.vk}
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
		{"Q-07", drillRowQ07CursorOrdering},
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
			note := row.fn(t, rig)
			out = append(out, drillRow{ID: row.id, Note: note})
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

// drillRowQ08Rollback is the structural case (Q-08): pgA's data directory is
// rolled back to a pre-revocation snapshot — no hook, no marker — while the
// AC keeps the revocation. The gate must refuse and the guarded recovery
// must reconcile the database to the AC's authority.
func drillRowQ08Rollback(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	before := fx.counts()
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 204)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || head.AuthorityHead != 3 {
		t.Fatalf("post-revoke head: %v head=%d", err, head.AuthorityHead)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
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
	h2, _ := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if strings.Contains(body, "protected fixture body") || after.Allow != before.Allow || position != 2 || acked != 2 || h2.AuthorityHead != 3 {
		t.Fatalf("Q-08 expectations failed: allow delta=%d position=%d acked=%d head=%d", after.Allow-before.Allow, position, acked, h2.AuthorityHead)
	}
	note := drillReconcile(t, fx, "re-drive-revoke", "synthetic_membership_grants", g.ID, "recorded revocation at authority head 3 unacknowledged by the restored database")
	denied := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 404)
	if strings.Contains(denied, "protected fixture body") {
		t.Fatal("Q-08: revoked grant served after guarded recovery")
	}
	return "data-dir rollback: sanitized 503 (AC head 3 vs restored markers 2, live grant image, zero allow); guarded recovery reconciled and re-opened; " + note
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
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}); err != nil {
		t.Fatalf("drain: %v", err)
	}
	cap, err := svc.CaptureAndFence(fx.http.ctx, fx.http.e.tenant, rid, gen)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	beforeDigest, derr := records.GoverningDigest(fx.http.ctx, fx.http.records, fx.http.e.tenant)
	if derr != nil {
		t.Fatalf("before digest: %v", derr)
	}
	// The step plan is projection-bound: the after digest is predicted on a
	// dry-run transaction with a fixed revoke time, then applied with the
	// same value so the projected and applied states are identical.
	at := time.Now().UTC()
	var markersPos uint64
	if err := fx.http.records.QueryRow(fx.http.ctx,
		`SELECT position FROM synthetic_authority_position WHERE tenant_id=$1`,
		fx.http.e.tenant).Scan(&markersPos); err != nil {
		t.Fatalf("markers position: %v", err)
	}
	ackPos := markersPos + 1
	afterDigest := func() authority.Digest {
		tx, err := fx.http.records.Begin(fx.http.ctx)
		if err != nil {
			t.Fatalf("projection begin: %v", err)
		}
		defer tx.Rollback(context.Background()) //nolint:errcheck
		if _, err := tx.Exec(fx.http.ctx,
			`UPDATE `+grantTable+` SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`,
			fx.http.e.tenant, grantID, at); err != nil {
			t.Fatalf("projection apply: %v", err)
		}
		if _, err := tx.Exec(fx.http.ctx,
			`UPDATE synthetic_authority_position SET position=$3 WHERE tenant_id=$1 AND position=$2`,
			fx.http.e.tenant, markersPos, ackPos); err != nil {
			t.Fatalf("projection position advance: %v", err)
		}
		d, err := records.GoverningDigest(fx.http.ctx, tx, fx.http.e.tenant)
		if err != nil {
			t.Fatalf("projection digest: %v", err)
		}
		return d
	}()
	if afterDigest == beforeDigest {
		t.Fatal("projection did not change the governing digest")
	}
	// The gap's authority record (the recorded revocation at position
	// markers+1) is acknowledged on the markers alongside the re-applied
	// state, mirroring the Phase-1 position advance.
	step := recovery.StepPlan{
		ID: stepID, Operation: "revoke",
		BeforeDigest: beforeDigest, AfterDigest: afterDigest,
		Affected:  json.RawMessage(fmt.Sprintf(`[{"grant_table":%q,"grant_id":%q}]`, grantTable, grantID)),
		Rationale: rationale,
		Apply: func(ctx context.Context, tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE `+grantTable+` SET revoked_at=$3 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`,
				fx.http.e.tenant, grantID, at)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("reconcile revoke did not apply: %v", err)
			}
			tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$3 WHERE tenant_id=$1 AND position=$2`,
				fx.http.e.tenant, markersPos, ackPos)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("reconcile position advance did not apply: %v", err)
			}
			return nil
		},
	}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("replay step: %v", err)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, gen); err != nil {
		t.Fatalf("complete: %v", err)
	}
	position, acked := drillMarkers(t, fx)
	h, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if position != acked || position != h.AuthorityHead {
		t.Fatalf("reconcile did not align markers: position=%d acked=%d head=%d", position, acked, h.AuthorityHead)
	}
	return fmt.Sprintf("markers aligned at %d == AC head", position)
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

// drillRowQ06RestoreCopy: a pg_dump/pg_restore copy of the pre-revocation
// database is served on pgB while the AC keeps the revocations — the copy
// must refuse (Q-06) and the original-process cursor is refused by the gate
// before any cursor-key consultation (Q-07).
func drillRowQ06RestoreCopy(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	drillSeedHolds(t, fx, 5)
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	page1 := decodeMembership[struct {
		NextCursor string `json:"next_cursor"`
	}](t, fx.http.call(t, "alice", http.MethodGet, readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), "", 200))
	if page1.NextCursor == "" {
		t.Fatal("Q-06: first page returned no cursor")
	}
	dumpPos, dumpAcked := drillMarkers(t, fx)
	drillDump(t, r, fx)
	fx.http.call(t, "erin", http.MethodPost, readRevokePath(rg), "", 204)
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 204)
	copyFx := drillAttach(t, r, fx, r.lineage)
	body := copyFx.http.call(t, "alice", http.MethodGet, membershipReadPath(copyFx.http.e.p1, g.ID), "", 503)
	position, acked := drillMarkers(t, copyFx)
	h, _ := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if strings.Contains(body, "protected fixture body") || position != dumpPos || acked != dumpAcked || h.AuthorityHead != dumpPos+2 {
		t.Fatalf("Q-06 expectations failed: position=%d acked=%d dump-pos=%d head=%d want-head=%d",
			position, acked, dumpPos, h.AuthorityHead, dumpPos+2)
	}
	cursorBody := copyFx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", copyFx.http.e.p1, copyFx.http.matter, "&limit=2&state=failed&cursor="+page1.NextCursor), "", 503)
	garbageBody := copyFx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", copyFx.http.e.p1, copyFx.http.matter, "&limit=2&state=failed&cursor=corrupted"), "", 503)
	if strings.Contains(cursorBody, "rows") || strings.Contains(garbageBody, "rows") {
		t.Fatal("Q-07: closed copy served paginated output")
	}
	return "restored copy refused: sanitized 503 (copy markers at dump head vs AC head beyond); original-process and corrupted cursors refused by the gate before cursor-key consultation"
}

func drillRowQ07CursorOrdering(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	drillSeedHolds(t, fx, 5)
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	page1 := decodeMembership[struct {
		NextCursor string `json:"next_cursor"`
	}](t, fx.http.call(t, "alice", http.MethodGet, readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), "", 200))
	if page1.NextCursor == "" {
		t.Fatal("Q-07: first page returned no cursor")
	}
	drillSignal(t, r, "q07-snapshot", "")
	drillWait(t, r, "q07-snapshot")
	fx.http.call(t, "erin", http.MethodPost, readRevokePath(rg), "", 204)
	drillSignal(t, r, "q07-rollback", "")
	drillWait(t, r, "q07-rollback")
	// The rolled-back image holds the pre-revocation state: the gate is
	// closed (CONFLICT) and refuses both a valid pre-rollback cursor and a
	// corrupted one with the sanitized 503 before any cursor-key
	// consultation — the identical refusal shape proves the gate ran first.
	cursorBody := fx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed&cursor="+page1.NextCursor), "", 503)
	garbageBody := fx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed&cursor=corrupted"), "", 503)
	if strings.Contains(cursorBody, "rows") || strings.Contains(garbageBody, "rows") || cursorBody != garbageBody {
		t.Fatal("Q-07: cursor consulted before gate refusal")
	}
	note := drillReconcile(t, fx, "q07-re-drive-revoke", "synthetic_read_grants", rg.ID, "recorded reads-grant revocation unacknowledged by the restored database")
	denied := fx.http.call(t, "alice", http.MethodGet,
		readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), "", 404)
	if strings.Contains(denied, "rows") {
		t.Fatal("Q-07: revoked grant served after guarded recovery")
	}
	return "data-dir rollback: valid and corrupted cursors refused identically by the closed gate before cursor-key consultation; " + note
}

// drillRowQ27PartitionDrain: the AC host is partitioned while an admitted
// authority write stays prepared/in-doubt beyond 5 s. Closure is observed,
// the drain refuses positive proof while the transaction is in doubt, and
// recovery completes only after positive termination.
func drillRowQ27PartitionDrain(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	// The in-doubt writer holds the fixture's search path so the prepared
	// statement targets the fixture schema like the serving pools do.
	connCfg, cerr := pgx.ParseConfig(os.Getenv("CHARTER_TEST_DATABASE_URL"))
	if cerr != nil {
		t.Fatalf("dedicated conn config: %v", cerr)
	}
	connCfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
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
	var partitionBody string
	for time.Since(partitionStart) < 6*time.Second {
		partitionBody = fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
		if strings.Contains(partitionBody, "protected fixture body") {
			t.Fatalf("Q-27 partition closure broken: %s", partitionBody)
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
	drainOpts := recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: json.RawMessage(`{"declared_by":"controller","engine":"terminated","old_pool":"stopped"}`),
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, drainOpts); err == nil {
		t.Fatal("Q-27: drain accepted positive proof with a prepared transaction outstanding")
	}
	// Positive termination with a known outcome: the transaction did not
	// apply. The drain accepts, the recovery completes, and the grant
	// still serves its exact projection.
	if _, err := conn.Exec(fx.http.ctx, "ROLLBACK PREPARED 'drill-q27'"); err != nil {
		t.Fatalf("rollback prepared: %v", err)
	}
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, rid, drainOpts); err != nil {
		t.Fatalf("Q-27 drain after positive termination: %v", err)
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
	return "partition closure observed (sanitized 503, >5s); drain refused while in doubt; ROLLBACK PREPARED terminated positively and recovery completed with the grant serving exactly; COMMIT PREPARED control left the closed state refusing capture"
}

// drillRowQ35HandoffACKLoss: the lineage grant is durable on the AC when the
// acknowledgment is lost; a successor cannot win the precompletion slot, and
// the same owner's exact retry completes the handoff.
func drillRowQ35HandoffACKLoss(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { handoff.AckFault = nil })
	handoff.AckFault = func() bool { return true }
	ev := drillHandoffEvidence(t, fx)
	if err := fx.handoff.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), next.Digest(), ev); err == nil {
		t.Fatal("Q-35: handoff completed despite injected ACK loss")
	}
	handoff.AckFault = nil
	// The AC host restarts: the durable store keeps the fence and grant.
	drillSignal(t, r, "restart-ac", "")
	drillWait(t, r, "restart-ac")
	fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, g.ID), "", 503)
	// A successor handoff cannot win the H-owned precompletion slot.
	successor, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.handoff.Handoff(fx.http.ctx, fx.http.e.tenant, fx.lineage.Digest(), successor.Digest(), ev); err == nil {
		t.Fatal("Q-35: successor handoff won the precompletion slot")
	}
	// The same owner retries with exact proof: the acknowledgment resumes
	// and the handoff completes.
	if err := fx.handoff.RetryAcknowledgment(fx.http.ctx, fx.http.e.tenant); err != nil {
		t.Fatalf("Q-35 same-owner retry: %v", err)
	}
	newFx := drillRetarget(t, r, fx, next)
	served := newFx.http.call(t, "alice", http.MethodGet, membershipReadPath(newFx.http.e.p1, g.ID), "", 200)
	if !strings.Contains(served, "protected fixture body") {
		t.Fatal("Q-35: granted lineage does not serve")
	}
	return "ACK loss injected after durable grant; AC restart preserved the slot; successor refused; same-owner exact retry completed; granted lineage serves"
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
	if os.Getenv("PP10_DEBUG") != "" {
		for _, role := range roles {
			t.Logf("DEBUG dump role %s pw=%q", role["name"], role["password"])
		}
	}
	payload, _ := json.Marshal(map[string]any{"schema": schema, "roles": roles})
	drillSignal(t, r, "dump", string(payload))
	drillWait(t, r, "dump")
}

func attachPool(t *testing.T, copyURL string, base *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(copyURL)
	if err != nil {
		t.Fatalf("copy pool config: %v", err)
	}
	cfg.ConnConfig.User = base.Config().ConnConfig.User
	cfg.ConnConfig.Password = base.Config().ConnConfig.Password
	if os.Getenv("PP10_DEBUG") != "" {
		t.Logf("DEBUG attach pool user=%s pwlen=%d", cfg.ConnConfig.User, len(cfg.ConnConfig.Password))
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = base.Config().ConnConfig.RuntimeParams["search_path"]
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("copy pool connect: %v", err)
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
	gated, err := NewSyntheticProtectedReadsGated(clone.ctx, clone.e.auth.Verifier, clone.identity, clone.service, clone.fixture.readback, gate)
	if err != nil {
		t.Fatalf("attach gated composition: %v", err)
	}
	clone.h = gated
	clone.foreign = gated
	ff := &pp10ContinuityFixture{http: clone, serving: base.serving, operator: base.operator, lineage: lineage, handoff: base.handoff, pool: clone.records, guarded: base.guarded, genesis: r.genesis, vk: r.vk}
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
	const headN = 100
	start = time.Now()
	for i := 0; i < headN; i++ {
		if _, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant); err != nil {
			t.Fatalf("head: %v", err)
		}
	}
	headTotal := time.Since(start)
	// E-7: partition closure latency — the first release after a partition
	// is refused, and the refusal latency bounds the gate's fail-closed
	// response.
	drillSignal(t, r, "measure-partition", "")
	drillWait(t, r, "measure-partition")
	pStart := time.Now()
	fx.http.call(t, "alice", http.MethodGet, path, "", 503)
	partitionRefusal := time.Since(pStart)
	drillSignal(t, r, "measure-reunite", "")
	drillWait(t, r, "measure-reunite")
	fx.http.call(t, "alice", http.MethodGet, path, "", 200)
	return fmt.Sprintf("E-3 gated release mean %.2f ms (separate AC host over TCP, gate open steady state, 100 releases); E-5 Head mean %.2f ms; E-7 partition closure first-refusal %.0f ms (sustained closure evidenced by Q-27)",
		float64(gatedTotal.Microseconds())/float64(gatedN)/1000,
		float64(headTotal.Microseconds())/float64(headN)/1000,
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
	return "two organizations on one AC and one PostgreSQL: independent markers, lineages and gate state; closing A leaves B serving exactly"
}
