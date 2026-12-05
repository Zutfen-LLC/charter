//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"D-05-PER-RELEASE-GOVERNING-DRIFT", drillRowD05GoverningDrift}, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"D-15-DRAIN-HOLD-CLOSED", drillRowD15DrainHoldClosed})
}

func drillWriteDecisionReceipt(t *testing.T, r *drillRig, row string, fields map[string]any) {
	t.Helper()
	fields["row_id"] = row
	fields["producer_sha"] = os.Getenv("PP10_PRODUCER_SHA")
	data, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		t.Fatalf("encode decision receipt: %v", err)
	}
	if r == nil {
		t.Logf("PP10_DECISION_NATIVE %s", data)
		return
	}
	path := filepath.Join(filepath.Dir(r.results), "measurement-"+strings.ToLower(strings.ReplaceAll(row, "/", "-"))+".json")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatalf("create exclusive decision receipt: %v", err)
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		t.Fatalf("write decision receipt: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close decision receipt: %v", err)
	}
}

// A marker-only match must not mask out-of-band drift in an authority-bearing
// row. This checks the governing digest at every protected release, without
// changing the position/acknowledgment tuple.
func drillRowD05GoverningDrift(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	request := fx.http.propose(t)
	grant := fx.http.grant(t, request)
	path := membershipReadPath(fx.http.e.p1, grant.ID)
	positive := fx.http.call(t, "alice", http.MethodGet, path, "", http.StatusOK)
	if !strings.Contains(positive, "protected fixture body") {
		t.Fatal("D-05 baseline did not return its exact protected document")
	}
	position, acknowledged := drillMarkers(t, fx)
	beforeDigest, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("D-05 baseline governing digest: %v", err)
	}
	baselineAllows := fx.counts().Allow
	var refusalBefore int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, fx.http.e.tenant).Scan(&refusalBefore); err != nil {
		t.Fatalf("D-05 refusal baseline: %v", err)
	}
	// The epoch trigger deliberately neutralizes direct counter assignments.
	// Change real authority-bearing metadata for another principal instead;
	// keep the actual reader active and preserve all normal trigger protections.
	tag, err := fx.http.e.st.DB.Exec(fx.http.ctx, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, fx.http.e.tenant, fx.http.e.users["erin"])
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("D-05 fixture did not mutate one active authority row: %v", err)
	}
	afterDigest, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("D-05 changed governing digest: %v", err)
	}
	positionAfter, acknowledgedAfter := drillMarkers(t, fx)
	if beforeDigest == afterDigest || positionAfter != position || acknowledgedAfter != acknowledged {
		t.Fatalf("D-05 did not isolate governing-row drift: digest_changed=%t markers=%d/%d -> %d/%d", beforeDigest != afterDigest, position, acknowledged, positionAfter, acknowledgedAfter)
	}
	const unavailable = "{\"error\":\"unavailable\"}\n"
	for i := 0; i < 2; i++ {
		body := fx.http.call(t, "alice", http.MethodGet, path, "", http.StatusServiceUnavailable)
		if body != unavailable || strings.Contains(body, "protected fixture body") {
			t.Fatalf("D-05 refusal body was not exact sanitized unavailable response")
		}
		p, a := drillMarkers(t, fx)
		if p != position || a != acknowledged {
			t.Fatalf("D-05 refusal changed markers: got %d/%d want %d/%d", p, a, position, acknowledged)
		}
	}
	var refusalAfter int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, fx.http.e.tenant).Scan(&refusalAfter); err != nil {
		t.Fatalf("D-05 refusal readback: %v", err)
	}
	if refusalAfter-refusalBefore != 2 {
		t.Fatalf("D-05 attributable per-release refusal delta=%d, want 2", refusalAfter-refusalBefore)
	}
	counts := fx.counts()
	if baselineAllows < 1 || counts.Allow != baselineAllows {
		t.Fatal("D-05 changed release allow counts or lost its actual positive control")
	}
	return "D-05: actual out-of-band principal disable changed the canonical governing digest while position/acked markers stayed byte-identical; two exact sanitized refusals produced two measured unknown/refusal rows and no protected output"
}

// D-15 requires positive proof; a clear PostgreSQL snapshot or elapsed
// timeout alone is not enough. Verify missing proof holds the tenant closed.
func drillRowD15DrainHoldClosed(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	request := fx.http.propose(t)
	grant := fx.http.grant(t, request)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	recoveryID, generation, err := svc.Admission(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatalf("D-15 admission: %v", err)
	}
	position, acknowledged := drillMarkers(t, fx)
	before := fx.counts()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.ID != recoveryID || head.ControlSlot.Generation != generation {
		t.Fatalf("D-15 barrier owner readback mismatch: err=%v active=%t id_match=%t generation=%d", err, head.RecoveryActive, head.ControlSlot.ID == recoveryID, head.ControlSlot.Generation)
	}
	// Do not set a declaration boolean: this lane has no custody verifier for
	// engine termination or storage boot exclusion. No positive drain claim.
	if _, err := svc.Drain(fx.http.ctx, fx.http.e.tenant, recoveryID, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest()}); err == nil {
		t.Fatal("D-15 accepted drain without a verified positive proof")
	}
	body := fx.http.call(t, "alice", http.MethodGet, membershipReadPath(fx.http.e.p1, grant.ID), "", http.StatusServiceUnavailable)
	if body != "{\"error\":\"unavailable\"}\n" || strings.Contains(body, "protected fixture body") {
		t.Fatal("D-15 active admission did not hold the old serving lineage closed")
	}
	after := fx.counts()
	positionAfter, acknowledgedAfter := drillMarkers(t, fx)
	if positionAfter != position || acknowledgedAfter != acknowledged || after.Allow != before.Allow || after.Recovery-before.Recovery != 2 {
		t.Fatalf("D-15 no-proof refusal changed authority or missed audits: markers=%d/%d -> %d/%d allow=%d/%d recovery_delta=%d", position, acknowledged, positionAfter, acknowledgedAfter, before.Allow, after.Allow, after.Recovery-before.Recovery)
	}
	var prepared, idleInTransaction int
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_prepared_xacts`).Scan(&prepared); err != nil {
		t.Fatal(err)
	}
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_stat_activity WHERE state='idle in transaction' AND pid<>pg_backend_pid() AND application_name NOT LIKE 'charter_test_%'`).Scan(&idleInTransaction); err != nil {
		t.Fatal(err)
	}
	var databaseID string
	if err := fx.guarded.QueryRow(fx.http.ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&databaseID); err != nil {
		t.Fatal(err)
	}
	drillWriteDecisionReceipt(t, r, "D-15-DRAIN-HOLD-CLOSED", map[string]any{
		"recovery_id": recoveryID, "generation": generation, "lineage_digest": fx.lineage.Digest().String(),
		"database_system_identifier": databaseID, "prepared_transactions": prepared,
		"idle_in_transaction": idleInTransaction, "barrier_active": head.RecoveryActive,
		"old_lineage_http_status": http.StatusServiceUnavailable, "allow_before": before.Allow,
		"allow_after": after.Allow, "recovery_audit_delta": after.Recovery - before.Recovery,
		"drain_latency_ms": nil, "positive_drain_status": "UNMEASURED_NO_AUTHENTICATED_EXTERNAL_PROOF",
		"resumption_exclusion": "AC admission refusal observed; engine/storage resume exclusion not exercised",
	})
	return fmt.Sprintf("D-15: admission owner/generation read back; no-proof drain refused; old-lineage request returned sanitized 503; markers/allow unchanged with two measured recovery audit writes; prepared=%d idle-in-transaction=%d census observed but not treated as termination proof; positive drain latency and engine/storage resumption exclusion remain unmeasured", prepared, idleInTransaction)
}
