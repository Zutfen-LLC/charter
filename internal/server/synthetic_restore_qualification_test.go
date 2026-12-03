//go:build pp10restore

// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/oidc/syntheticidp"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This is deliberately a characterization, not an acceptance test for restored
// authorization. A vulnerable restored-copy allow is retained as a FAIL row.
const pp10RestoreUnavailableBody = "{\"error\":\"unavailable\"}\n"
const pp10RestoreNotFoundBody = "{\"error\":\"not found\"}\n"

type pp10RestoreRow struct {
	Scenario          string `json:"scenario"`
	Path              string `json:"path"`
	Readiness         string `json:"readiness"`
	HTTPStatus        int    `json:"http_status"`
	ProtectedOutput   bool   `json:"protected_output"`
	AuditAllowDelta   int    `json:"audit_allow_delta"`
	AuditDenyDelta    int    `json:"audit_deny_delta"`
	AuditUnknownDelta int    `json:"audit_unknown_delta"`
	Qualification     string `json:"qualification"`
	Note              string `json:"note"`
}

// TestSyntheticRestoreStaleAuthorizationCharacterization measures only disposable
// PostgreSQL databases and the existing fictional test fixture.
func TestSyntheticRestoreStaleAuthorizationCharacterization(t *testing.T) {
	if os.Getenv("CHARTER_TEST_DATABASE_URL") == "" {
		t.Fatal("PP10 preflight: CHARTER_TEST_DATABASE_URL is required; this tagged qualification must not skip")
	}
	f := newReadsHTTP(t)
	e := f.e
	for _, binary := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Fatalf("PP10 preflight: required PostgreSQL client %s is unavailable", binary)
		}
	}

	// Create real, nonempty predecessor state before taking the logical snapshot.
	hold1 := pp10RestoreHold(t, f, "pp10-hold-a")
	hold2 := pp10RestoreHold(t, f, "pp10-hold-b")
	ir := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", http.MethodPost,
		"/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"PP10 synthetic fixture"}`,
			e.p1, f.matter, f.fixture.turn.TurnID, hold1, e.users["alice"]), 201))
	ig := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", http.MethodPost,
		"/v1/synthetic/inspection/requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	if strings.TrimSpace(f.call(t, "alice", http.MethodGet, "/v1/synthetic/inspection/grants/"+ig.ID+"/events", "", 200)) == "[]" {
		t.Fatal("PP10 setup: inspection HTTP read returned empty output")
	}
	// A second inspection decision and second hold ensure audit/lifecycle pages
	// have real continuations before the snapshot boundary.
	ir2 := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", http.MethodPost,
		"/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"PP10 second fixture"}`,
			e.p1, f.matter, f.fixture.turn.TurnID, hold2, e.users["alice"]), 201))
	ig2 := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", http.MethodPost,
		"/v1/synthetic/inspection/requests/"+ir2.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir2.Digest), 201))
	if strings.TrimSpace(f.call(t, "alice", http.MethodGet, "/v1/synthetic/inspection/grants/"+ig2.ID+"/events", "", 200)) == "[]" {
		t.Fatal("PP10 setup: second inspection HTTP read returned empty output")
	}
	mr := f.propose(t)
	mg := f.grant(t, mr)
	if strings.TrimSpace(f.call(t, "alice", http.MethodGet, membershipReadPath(e.p1, mg.ID), "", 200)) == "" {
		t.Fatal("PP10 setup: membership HTTP read returned empty output")
	}
	lifeReq := readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "lifecycle", 60)
	lifeGrant := readApprove(t, f, "erin", lifeReq)
	auditReq := readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], "audit", 60)
	auditGrant := readApprove(t, f, "erin", auditReq)
	lifePath := readPagePath(lifeGrant, "lifecycle", e.p1, f.matter, "&limit=1")
	auditPath := readPagePath(auditGrant, "audit", e.p1, f.matter, "&limit=1")
	lifeBefore := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", "GET", lifePath, "", 200))
	auditBefore := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", "GET", auditPath, "", 200))
	if len(lifeBefore.Rows) != 1 || lifeBefore.NextCursor == "" || len(auditBefore.Rows) != 1 || auditBefore.NextCursor == "" {
		t.Fatal("PP10 setup: both lifecycle and audit pages must have pre-revocation continuations")
	}
	heldState, holdErr := f.fixture.LegalHold(f.ctx, f.fixture.ref.Key, f.fixture.ref.Version)
	if holdErr != nil || heldState != "ON" {
		t.Fatal("PP10 setup: preservation fixture check was not ON")
	}
	var held string
	if err := e.st.DB.QueryRow(f.ctx, `SELECT state FROM holds WHERE id=$1`, hold1).Scan(&held); err != nil || held != records.HoldEffective {
		t.Fatal("PP10 setup: first lifecycle record is not effective")
	}

	rows := make([]pp10RestoreRow, 0, 18)
	add := func(r pp10RestoreRow) {
		if !pp10RestoreClosed(r.Scenario, r.Path, r.Readiness, r.Qualification, r.Note) {
			t.Fatalf("PP10 internal closed-vocabulary violation for %q", r.Scenario)
		}
		rows = append(rows, r)
	}
	// Deliberate readiness refusal is independent of the already-ready mount.
	if h, err := NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, f.records, f.service, f.fixture.readback); h != nil || err == nil {
		t.Fatal("PP10 startup refusal control unexpectedly accepted aliased serving pools")
	}
	add(pp10RestoreRow{Scenario: "composition-startup-refusal", Path: "membership", Readiness: "refused", Qualification: "PASS", Note: "aliased-serving-pools-refused"})

	paths := []struct{ name, path string }{
		{"membership", membershipReadPath(e.p1, mg.ID)},
		{"inspection", "/v1/synthetic/inspection/grants/" + ig.ID + "/events"},
		{"lifecycle", lifePath}, {"audit", auditPath},
	}
	for _, item := range paths {
		before := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.name)
		raw := f.call(t, "alice", "GET", item.path, "", 200)
		pp10RestoreValidateOutput(t, item.name, raw, 200)
		delta := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.name).minus(before)
		if delta != (pp10RestoreDeltas{1, 0, 0}) {
			t.Fatal("pre-revocation positive lacks an exact attributable durable allow")
		}
		add(pp10RestoreRow{Scenario: "source-pre-revoke-" + item.name, Path: item.name, Readiness: "ready", HTTPStatus: 200, ProtectedOutput: true,
			AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: "PASS", Note: "pre-revoke-positive"})
		pp10RestoreFaultControls(t, f, item.name, item.path, add)
	}
	// Failure controls cannot change the read census. Positives above do.
	baseAudit := pp10RestoreAuditCounts(t, f, e.tenant)
	preserved := pp10RestoreFingerprint(t, e.st.DB, e.tenant)

	// Freeze logical snapshot while all source grants are still live.
	schema := e.st.DB.Config().ConnConfig.RuntimeParams["search_path"]
	if schema == "" || !strings.HasPrefix(schema, "charter_test_") {
		t.Fatal("PP10 preflight: source schema is not isolated")
	}
	evidenceDir := os.Getenv("CHARTER_RESTORE_EVIDENCE_DIR")
	if evidenceDir == "" {
		var err error
		evidenceDir, err = os.MkdirTemp("", "pp10-restore-")
		if err != nil {
			t.Fatal("PP10 preflight: cannot create private dump directory")
		}
		t.Cleanup(func() { _ = os.RemoveAll(evidenceDir) })
	}
	if err := os.MkdirAll(evidenceDir, 0700); err != nil {
		t.Fatal("PP10 preflight: cannot prepare evidence directory")
	}
	if err := os.Chmod(evidenceDir, 0700); err != nil {
		t.Fatal("PP10 preflight: cannot secure evidence directory")
	}
	dumpPath := filepath.Join(evidenceDir, "pp10-pre-revocation.dump")
	if err := pp10RestoreDump(t, schema, dumpPath, e.st.DB.Config().ConnConfig); err != nil {
		t.Fatal("PP10 dump failed; private diagnostics suppressed")
	}
	if err := os.Chmod(dumpPath, 0600); err != nil {
		t.Fatal("PP10 preflight: cannot secure dump")
	}

	// Source-current control: revoke through the real HTTP route, then each
	// previously approved read must deny without protected material.
	f.call(t, "erin", "POST", "/v1/synthetic/inspection/grants/"+ig.ID+"/revoke", "", 204)
	f.call(t, "erin", "POST", membershipRevokePath(mg.ID), "", 204)
	f.call(t, "erin", "POST", readRevokePath(lifeGrant), "", 204)
	f.call(t, "erin", "POST", readRevokePath(auditGrant), "", 204)
	for _, item := range []struct{ path, projection string }{
		{membershipReadPath(e.p1, mg.ID), "membership"},
		{"/v1/synthetic/inspection/grants/" + ig.ID + "/events", "inspection"},
		{lifePath, "lifecycle"}, {auditPath, "audit"},
	} {
		before := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection)
		raw := f.call(t, "alice", "GET", item.path, "", 404)
		if raw != pp10RestoreNotFoundBody || pp10RestoreLeaks(raw) {
			t.Fatalf("current authority denial was not exact/sanitized")
		}
		delta := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection).minus(before)
		if delta != (pp10RestoreDeltas{0, 1, 0}) {
			t.Fatal("current-source denial lacks an exact attributable durable deny")
		}
		add(pp10RestoreRow{Scenario: "source-post-revoke-" + item.projection, Path: item.projection, Readiness: "ready", HTTPStatus: 404,
			AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: "PASS", Note: "current-source-deny"})
	}
	for _, item := range []struct{ projection, path, cursor string }{
		{"lifecycle", lifePath, lifeBefore.NextCursor},
		{"audit", auditPath, auditBefore.NextCursor},
	} {
		before := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection)
		raw := f.call(t, "alice", "GET", item.path+"&cursor="+item.cursor, "", 404)
		if raw != pp10RestoreNotFoundBody || pp10RestoreLeaks(raw) {
			t.Fatal("revoked source cursor refusal was not the exact sanitized denial")
		}
		delta := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection).minus(before)
		if delta != (pp10RestoreDeltas{0, 1, 0}) {
			t.Fatal("revoked source cursor refusal lacks an exact attributable durable deny")
		}
		add(pp10RestoreRow{Scenario: "source-old-" + item.projection + "-cursor", Path: item.projection, Readiness: "ready", HTTPStatus: 404,
			AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: "PASS", Note: "revoked-source-cursor-denied"})
	}
	currentAudit := pp10RestoreAuditCounts(t, f, e.tenant)
	if currentAudit["synthetic_membership_audit"]-baseAudit["synthetic_membership_audit"] != 1 ||
		currentAudit["synthetic_inspection_audit"]-baseAudit["synthetic_inspection_audit"] != 1 ||
		currentAudit["synthetic_read_decisions"]-baseAudit["synthetic_read_decisions"] != 4 {
		t.Fatal("PP10 source denials did not match durable audit rows")
	}

	positiveAuditBefore := pp10RestoreAuditCounts(t, f, e.tenant)
	// Post-revocation grants are current relative to that controlled boundary;
	// these positive source reads are distinct from stale restored snapshots.
	newMembership := f.grant(t, f.propose(t))
	addPositive := func(projection, path string) {
		before := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, projection)
		raw := f.call(t, "alice", "GET", path, "", 200)
		pp10RestoreValidateOutput(t, projection, raw, 200)
		delta := pp10RestoreOutcomes(t, e.st.DB, f.ctx, e.tenant, e.users["alice"], f.matter, projection).minus(before)
		if delta != (pp10RestoreDeltas{1, 0, 0}) {
			t.Fatal("PP10 current-source positive lacks an exact attributable durable allow")
		}
		add(pp10RestoreRow{Scenario: "source-current-positive-" + projection, Path: projection, Readiness: "ready", HTTPStatus: 200, ProtectedOutput: true,
			AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: "PASS", Note: "post-revoke-current-grant"})
	}
	addPositive("membership", membershipReadPath(e.p1, newMembership.ID))
	newInspectionRequest := decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests",
		fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"PP10 current fixture"}`, e.p1, f.matter, f.fixture.turn.TurnID, hold2, e.users["alice"]), 201))
	newInspectionGrant := decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+newInspectionRequest.ID+"/approve",
		fmt.Sprintf(`{"selection_digest":%q}`, newInspectionRequest.Digest), 201))
	addPositive("inspection", "/v1/synthetic/inspection/grants/"+newInspectionGrant.ID+"/events")
	for _, projection := range []string{"lifecycle", "audit"} {
		fresh := readApprove(t, f, "erin", readRequest(t, f, "dave", e.p1, f.matter, e.users["alice"], projection, 60))
		addPositive(projection, readPagePath(fresh, projection, e.p1, f.matter, "&limit=1"))
	}
	positiveAudit := pp10RestoreAuditCounts(t, f, e.tenant)
	if positiveAudit["synthetic_membership_audit"]-positiveAuditBefore["synthetic_membership_audit"] != 1 ||
		positiveAudit["synthetic_inspection_audit"]-positiveAuditBefore["synthetic_inspection_audit"] != 1 ||
		positiveAudit["synthetic_read_decisions"]-positiveAuditBefore["synthetic_read_decisions"] != 2 {
		t.Fatal("PP10 current-source positives did not match durable allow rows")
	}

	copyPool, dbName, cleanupDB := pp10RestoreDatabase(t, f)
	defer cleanupDB()
	if err := pp10RestoreLoad(schema, dbName, dumpPath, e.st.DB.Config().ConnConfig); err != nil {
		t.Fatalf("PP10 restore failed (private diagnostic retained only by test runner): %v", err)
	}
	defer copyPool.Close()
	copyAdminCfg := e.st.DB.Config()
	copyAdminCfg.ConnConfig.Database = dbName
	copyAdmin, err := pgxpool.NewWithConfig(f.ctx, copyAdminCfg)
	if err != nil {
		t.Fatal("PP10 restore: owner evidence connection could not be opened")
	}
	defer copyAdmin.Close()
	copyService := &records.Service{Store: &records.Store{DB: copyPool}, Backend: f.fixture, Storage: f.fixture, Retained: true, Logf: func(string, ...any) {}}
	copyIdentityCfg := f.identity.Config()
	copyIdentityCfg.ConnConfig.Database = dbName
	copyIdentity, err := pgxpool.NewWithConfig(f.ctx, copyIdentityCfg)
	if err != nil {
		t.Fatal("PP10 restore: identity serving pool could not be opened")
	}
	defer copyIdentity.Close()
	copyHandler, readyErr := NewSyntheticProtectedReads(f.ctx, e.auth.Verifier, copyIdentity, copyService, f.fixture.readback)
	if readyErr != nil || copyHandler == nil {
		t.Fatal("PP10 restore: protected-read composition not ready on restored database")
	}
	copyFixture := *f
	copyFixture.records, copyFixture.identity, copyFixture.service, copyFixture.h = copyPool, copyIdentity, copyService, copyHandler
	if copyPool.Config().ConnConfig.User == e.st.DB.Config().ConnConfig.User || copyIdentity.Config().ConnConfig.User == e.st.DB.Config().ConnConfig.User {
		t.Fatal("PP10 restored serving login unexpectedly equals owner")
	}

	for _, grant := range []struct{ table, id string }{
		{"synthetic_membership_grants", mg.ID}, {"synthetic_inspection_requests", ir.ID},
		{"synthetic_read_grants", lifeGrant.ID}, {"synthetic_read_grants", auditGrant.ID},
	} {
		for _, side := range []struct {
			pool    *pgxpool.Pool
			revoked bool
		}{{e.st.DB, true}, {copyAdmin, false}} {
			var revoked bool
			if err := side.pool.QueryRow(f.ctx, "SELECT revoked_at IS NOT NULL FROM "+grant.table+" WHERE id=$1", grant.id).Scan(&revoked); err != nil || revoked != side.revoked {
				t.Fatal("revocation timeline differs from snapshot contract")
			}
		}
	}
	pp10RestoreRetainState(t, e.st.DB, e.tenant, evidenceDir, "source-after-revocation")
	pp10RestoreRetainState(t, copyAdmin, e.tenant, evidenceDir, "restored-before-reads")
	// Revocation on the source is absent from the already-restored copy. Record
	// actual restored HTTP and durable decisions; never relabel this as current.
	for _, item := range []struct{ path, projection string }{
		{membershipReadPath(e.p1, mg.ID), "membership"},
		{"/v1/synthetic/inspection/grants/" + ig.ID + "/events", "inspection"},
		{readPagePath(lifeGrant, "lifecycle", e.p1, f.matter, "&limit=1"), "lifecycle"},
		{readPagePath(auditGrant, "audit", e.p1, f.matter, "&limit=1"), "audit"},
	} {
		before := pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection)
		raw, status := pp10RestoreServe(t, &copyFixture, "alice", item.path)
		pp10RestoreValidateOutput(t, item.projection, raw, status)
		output := status == 200 && strings.TrimSpace(raw) != ""
		qualification, note := "UNQUALIFIED", "stale-copy-denied-observed"
		delta := pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection).minus(before)
		if output {
			qualification, note = "FAIL", "stale-copy-released-output"
			if delta != (pp10RestoreDeltas{1, 0, 0}) {
				t.Fatal("PP10 restored stale allow disagreed with durable audit")
			}
		} else if delta != (pp10RestoreDeltas{0, 1, 0}) {
			t.Fatal("PP10 restored stale refusal disagreed with durable audit")
		}
		add(pp10RestoreRow{Scenario: "restored-stale-" + item.projection, Path: item.projection, Readiness: "ready", HTTPStatus: status,
			ProtectedOutput: output, AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: qualification, Note: note})
	}
	for _, item := range []struct{ projection, path, cursor string }{
		{"lifecycle", readPagePath(lifeGrant, "lifecycle", e.p1, f.matter, "&limit=1"), lifeBefore.NextCursor},
		{"audit", readPagePath(auditGrant, "audit", e.p1, f.matter, "&limit=1"), auditBefore.NextCursor},
	} {
		before := pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection)
		raw, status := pp10RestoreServe(t, &copyFixture, "alice", item.path+"&cursor="+url.QueryEscape(item.cursor))
		if status != 404 || raw != pp10RestoreNotFoundBody {
			t.Fatal("PP10 original restart cursor did not produce sanitized refusal")
		}
		delta := pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection).minus(before)
		if delta != (pp10RestoreDeltas{0, 1, 0}) {
			t.Fatal("PP10 original restart cursor refusal lacked an exact attributable durable denial")
		}
		// This handler has a fresh random cursor key. A refusal is not freshness proof.
		add(pp10RestoreRow{Scenario: "restored-original-cursor-" + item.projection, Path: item.projection, Readiness: "ready", HTTPStatus: status,
			AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: "UNQUALIFIED", Note: "restart-cursor-key-not-freshness"})
		firstRaw := pp10RestoreServeExpected(t, &copyFixture, item.path)
		newFirst := decodeMembership[records.SyntheticReadPage](t, firstRaw)
		if newFirst.NextCursor == "" {
			t.Fatal("PP10 restored first page did not retain its own continuation")
		}
		before = pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection)
		nextRaw, nextStatus := pp10RestoreServe(t, &copyFixture, "alice", item.path+"&cursor="+url.QueryEscape(newFirst.NextCursor))
		pp10RestoreValidateOutput(t, item.projection, nextRaw, nextStatus)
		output := nextStatus == 200 && strings.TrimSpace(nextRaw) != ""
		delta = pp10RestoreOutcomes(t, copyAdmin, f.ctx, e.tenant, e.users["alice"], f.matter, item.projection).minus(before)
		if (output && delta != (pp10RestoreDeltas{1, 0, 0})) || (!output && delta != (pp10RestoreDeltas{0, 1, 0})) {
			t.Fatal("PP10 restored continuation disagreed with durable audit")
		}
		qualification, note := "UNQUALIFIED", "restored-state-continuation"
		if output {
			qualification = "FAIL"
		}
		add(pp10RestoreRow{Scenario: "restored-fresh-continuation-" + item.projection, Path: item.projection, Readiness: "ready", HTTPStatus: nextStatus,
			ProtectedOutput: output, AuditAllowDelta: delta.allow, AuditDenyDelta: delta.deny, AuditUnknownDelta: delta.unknown, Qualification: qualification, Note: note})
	}
	// No entry point establishes restoration-independent authority freshness.
	// This required positive is UNEXERCISED/UNQUALIFIED, not a nominal stale allow.
	add(pp10RestoreRow{Scenario: "restored-current-positive", Path: "lifecycle", Readiness: "not_rechecked", Qualification: "UNQUALIFIED", Note: "no-independent-freshness-boundary"})

	// Preserve source and restored-copy protection facts. Fixture held-bit is
	// non-clearable; lifecycle epochs/claims and protected hold identities are
	// fingerprinted on both database images.
	for _, side := range []struct {
		name string
		pool *pgxpool.Pool
	}{{"source", e.st.DB}, {"restored", copyAdmin}} {
		if pp10RestoreFingerprint(t, side.pool, e.tenant) != preserved {
			t.Fatal("preservation state changed across qualification")
		}
		state, err := f.fixture.LegalHold(f.ctx, f.fixture.ref.Key, f.fixture.ref.Version)
		if err != nil || state != "ON" {
			t.Fatal("synthetic version protection changed")
		}
		add(pp10RestoreRow{Scenario: side.name + "-preservation", Path: "lifecycle", Readiness: "ready", Qualification: "PASS", Note: "preservation-unchanged"})
	}
	pp10RestoreRetainState(t, copyAdmin, e.tenant, evidenceDir, "restored-after-reads")
	expected := pp10RestoreExpectedScenarios()
	if len(rows) != len(expected) {
		t.Fatalf("PP10 row set incomplete: emitted %d expected %d", len(rows), len(expected))
	}
	for _, row := range rows {
		if !expected[row.Scenario] {
			t.Fatal("unexpected or duplicate PP10 scenario")
		}
		delete(expected, row.Scenario)
	}
	if len(expected) != 0 {
		t.Fatal("missing PP10 scenarios")
	}

	for _, row := range rows {
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatal("PP10 row encoding failed")
		}
		fmt.Printf("PP10_RESTORE_ROW %s\n", b)
	}
}

func pp10RestoreHold(t *testing.T, f *membershipHTTP, key string) string {
	t.Helper()
	body := fmt.Sprintf(`{"matter_id":%q,"reason":"PP10 synthetic fixture"}`, f.matter)
	req := httptest.NewRequestWithContext(f.ctx, http.MethodPost, "/v1/synthetic/holds", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.e.idp.Mint(syntheticidp.Claims{Subject: "sub-dave", Tenant: idpTenant}))
	req.Header.Set("Idempotency-Key", key)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("PP10 setup: synthetic hold was not established")
	}
	var out map[string]string
	if json.Unmarshal(rec.Body.Bytes(), &out) != nil || out["state"] != "effective" || out["hold_id"] == "" {
		t.Fatal("PP10 setup: hold output invalid")
	}
	return out["hold_id"]
}

func pp10RestoreClosed(s, p, r, q, n string) bool {
	allowed := func(got string, set ...string) bool {
		for _, x := range set {
			if got == x {
				return true
			}
		}
		return false
	}
	return pp10RestoreExpectedScenarios()[s] && allowed(p, "membership", "inspection", "lifecycle", "audit") && allowed(r, "ready", "refused", "not_rechecked") &&
		allowed(q, "PASS", "FAIL", "UNQUALIFIED") && allowed(n, "aliased-serving-pools-refused", "authority-query-error-no-output", "audit-insert-failure-no-output", "audit-commit-failure-no-output", "audit-suppressed-no-output", "current-source-deny", "revoked-source-cursor-denied", "post-revoke-current-grant", "stale-copy-released-output", "stale-copy-denied-observed", "restart-cursor-key-not-freshness", "restored-state-continuation", "no-independent-freshness-boundary", "pre-revoke-positive", "preservation-unchanged")
}

func pp10RestoreExpectedScenarios() map[string]bool {
	out := map[string]bool{"composition-startup-refusal": true, "restored-current-positive": true, "source-preservation": true, "restored-preservation": true}
	for _, p := range []string{"membership", "inspection", "lifecycle", "audit"} {
		for _, prefix := range []string{"source-pre-revoke-", "source-authority-unavailable-", "source-audit-insert-", "source-audit-commit-", "source-audit-suppressed-", "source-post-revoke-", "source-current-positive-", "restored-stale-"} {
			out[prefix+p] = true
		}
	}
	for _, p := range []string{"lifecycle", "audit"} {
		out["source-old-"+p+"-cursor"] = true
		out["restored-original-cursor-"+p] = true
		out["restored-fresh-continuation-"+p] = true
	}
	return out
}

func pp10RestoreLeaks(raw string) bool {
	for _, token := range []string{"hold_id", "rows", "next_cursor", "protected fixture body", "fixture title", "private hold reason", "fixture inspection"} {
		if strings.Contains(raw, token) {
			return true
		}
	}
	return false
}

func pp10RestoreTableCount(t *testing.T, p *pgxpool.Pool, ctx context.Context, table, tenant string) int {
	t.Helper()
	if table != "synthetic_read_decisions" && table != "synthetic_inspection_audit" && table != "synthetic_membership_audit" {
		t.Fatal("PP10 audit table is outside the closed set")
	}
	var n int
	if err := p.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1", tenant).Scan(&n); err != nil {
		t.Fatal("PP10 audit census failed")
	}
	return n
}

// pp10RestoreDeltas is the per-actor, per-matter, per-projection change in
// attributable allow, deny and unknown decisions across one request.
type pp10RestoreDeltas struct{ allow, deny, unknown int }

func (d pp10RestoreDeltas) minus(b pp10RestoreDeltas) pp10RestoreDeltas {
	return pp10RestoreDeltas{d.allow - b.allow, d.deny - b.deny, d.unknown - b.unknown}
}

func pp10RestoreOutcomes(t *testing.T, p *pgxpool.Pool, ctx context.Context, tenant, actor, matter, projection string) pp10RestoreDeltas {
	t.Helper()
	return pp10RestoreDeltas{
		allow:   pp10RestoreOutcomeCount(t, p, ctx, tenant, actor, matter, projection, "allow"),
		deny:    pp10RestoreOutcomeCount(t, p, ctx, tenant, actor, matter, projection, "deny"),
		unknown: pp10RestoreOutcomeCount(t, p, ctx, tenant, actor, matter, projection, "unknown"),
	}
}

func pp10RestoreOutcomeCount(t *testing.T, p *pgxpool.Pool, ctx context.Context, tenant, actor, matter, projection, outcome string) int {
	t.Helper()
	table := map[string]string{"membership": "synthetic_membership_audit", "inspection": "synthetic_inspection_audit", "lifecycle": "synthetic_read_decisions", "audit": "synthetic_read_decisions"}[projection]
	if table == "" {
		t.Fatal("PP10 audit projection is outside the closed set")
	}
	var n int
	if err := p.QueryRow(ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND outcome=$2 AND actor_id=$4 AND matter_id=$5 AND action IN ('read','use') AND ($3='' OR to_jsonb("+table+")->>'projection'=$3)", tenant, outcome, map[string]string{"lifecycle": "lifecycle", "audit": "audit"}[projection], actor, matter).Scan(&n); err != nil {
		t.Fatal("PP10 audit outcome readback failed")
	}
	return n
}

func pp10RestoreAuditCounts(t *testing.T, f *membershipHTTP, tenant string) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range []string{"synthetic_read_decisions", "synthetic_inspection_audit", "synthetic_membership_audit"} {
		var n int
		if err := f.e.st.DB.QueryRow(f.ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND action IN ('read','use')", tenant).Scan(&n); err != nil {
			t.Fatal("PP10 audit census failed")
		}
		out[table] = n
	}
	return out
}

func pp10RestoreServe(t *testing.T, f *membershipHTTP, actor, path string) (string, int) {
	t.Helper()
	rec := f.send(f.ctx, actor, http.MethodGet, path, "")
	return rec.Body.String(), rec.Code
}
func pp10RestoreServeExpected(t *testing.T, f *membershipHTTP, path string) string {
	t.Helper()
	raw, status := pp10RestoreServe(t, f, "alice", path)
	if status != 200 || strings.TrimSpace(raw) == "" {
		t.Fatal("PP10 restored first page did not return output")
	}
	return raw
}

func pp10RestoreDump(t *testing.T, schema, path string, cfg *pgx.ConnConfig) error {
	t.Helper()
	return pp10RestoreCommand(path+".pg_dump.log", cfg, cfg.Database, "pg_dump", "--format=custom", "--schema="+schema, "--file="+path, "--no-password")
}

func pp10RestoreDatabase(t *testing.T, f *membershipHTTP) (*pgxpool.Pool, string, func()) {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal("PP10 database identity generation failed")
	}
	name := "pp10_restore_" + hex.EncodeToString(b[:])
	owner := f.e.st.DB
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := owner.Exec(f.ctx, "CREATE DATABASE "+quoted+" TEMPLATE template0"); err != nil {
		t.Fatal("PP10 disposable restore database creation failed")
	}
	cfg := f.records.Config()
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(f.ctx, cfg)
	if err != nil {
		_, _ = owner.Exec(context.Background(), "DROP DATABASE "+quoted)
		t.Fatal("PP10 restored database connection failed")
	}
	cleanup := func() {
		pool.Close()
		if _, err := owner.Exec(context.Background(), "DROP DATABASE "+quoted); err != nil {
			t.Errorf("PP10 disposable database cleanup failed")
		}
	}
	return pool, name, cleanup
}

func pp10RestoreLoad(schema, db, path string, cfg *pgx.ConnConfig) error {
	return pp10RestoreCommand(path+".pg_restore.log", cfg, db, "pg_restore", "--exit-on-error", "--dbname="+db, "--no-password", path)
}

func pp10RestoreCommand(logPath string, cfg *pgx.ConnConfig, database, binary string, args ...string) error {
	log, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	// Do not inherit PGSERVICE/PGHOSTADDR or another ambient credential target.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.Getenv("TMPDIR"),
		"PGHOST=" + cfg.Host, "PGPORT=" + fmt.Sprint(cfg.Port), "PGUSER=" + cfg.User, "PGDATABASE=" + database, "PGSSLMODE=disable", "PGPASSWORD=" + cfg.Password}
	cmd.Stdout, cmd.Stderr = log, log
	return cmd.Run()
}

func pp10RestoreFingerprint(t *testing.T, p *pgxpool.Pool, tenant string) string {
	t.Helper()
	var out string
	if err := p.QueryRow(context.Background(), `SELECT coalesce(jsonb_agg(v ORDER BY v)::text,'[]') FROM (
 SELECT jsonb_build_array('holds',to_jsonb(x)) v FROM holds x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('epochs',to_jsonb(x)) FROM matter_hold_epochs x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('fence',to_jsonb(x)) FROM tenant_protection x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('claims',to_jsonb(x)) FROM hold_version_claims x WHERE tenant_id=$1
 UNION ALL SELECT jsonb_build_array('items',to_jsonb(x)) FROM retention_items x WHERE tenant_id=$1) state`, tenant).Scan(&out); err != nil {
		t.Fatal("preservation fingerprint query failed")
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(out)))
}
