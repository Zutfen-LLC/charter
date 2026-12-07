//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-11-PHYSICAL-COPY", pp10Q11PhysicalCopy})
}

// q11DatabaseIdentity reads the actual connection rather than trusting the DSN.
func q11DatabaseIdentity(t *testing.T, fx *pp10ContinuityFixture, pool *pgxpool.Pool) (string, string) {
	t.Helper()
	var db, system string
	if err := pool.QueryRow(fx.http.ctx, `SELECT current_database(), system_identifier::text FROM pg_control_system()`).Scan(&db, &system); err != nil {
		t.Fatalf("Q-11 pool identity: %v", err)
	}
	return db, system
}

func pp10Q11PhysicalCopy(t *testing.T, r *drillRig) string {
	source := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, source)
	pp10SeedHolds(t, source, 5)
	pp10SeedAudit(t, source, 5)
	membership, inspection, lifecycle, audit := surfaces[0], surfaces[1], surfaces[2], surfaces[3]
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	pagePath := readPagePath(records.SyntheticReadGrant{ID: lifecycle.Grant}, "lifecycle", source.http.e.p1, source.http.matter, "&limit=2&state=failed")
	page := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, pagePath, "", http.StatusOK))
	auditPath := readPagePath(records.SyntheticReadGrant{ID: audit.Grant}, "audit", source.http.e.p1, source.http.matter, "&limit=2")
	auditPage := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, auditPath, "", http.StatusOK))
	if page.NextCursor == "" || auditPage.NextCursor == "" {
		t.Fatal("Q-11 pre-restore cursors missing")
	}
	// The first denial is already present in the dump; only the inspection
	// revocation below advances authority after the image was taken.
	source.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	position, ack := drillMarkers(t, source)
	drillDump(t, r, source)
	source.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(inspection), "", http.StatusNoContent)
	sourceAuditBefore := source.counts()
	copyFx := drillAttach(t, r, source, r.lineage)
	// Never pass source-owner or source-guarded connections to recovery helpers.
	clonedEnv := *copyFx.http.e
	clonedStore := *clonedEnv.st
	clonedStore.DB = copyFx.audit
	clonedEnv.st = &clonedStore
	copyFx.http.e = &clonedEnv
	copyFx.guarded = attachPool(t, r.copyURL, source.guarded)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, source, source.audit)
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, copyFx.audit)
	if sourceSystem == copySystem {
		t.Fatal("Q-11 source and restored copy share system identity")
	}
	for name, pool := range map[string]*pgxpool.Pool{"owner": copyFx.audit, "identity": copyFx.http.identity, "records": copyFx.http.records, "guarded": copyFx.guarded} {
		db, system := q11DatabaseIdentity(t, copyFx, pool)
		if db != copyDB || system != copySystem {
			t.Fatalf("Q-11 %s points outside copy: %s/%s vs %s/%s", name, db, system, copyDB, copySystem)
		}
	}
	t.Logf("Q-11 database identities source=%s/%s copy=%s/%s", sourceDB, sourceSystem, copyDB, copySystem)
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateClosedConflict {
		t.Fatalf("Q-11 stale gate %s", state)
	}
	svc := replayRecovery(t, copyFx)
	rid, generation, err := svc.Admission(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest()}); err == nil {
		t.Fatal("Q-11 accepted a drain without positive evidence")
	}
	sourceBarrier := pp10PositiveBarrier(t, source, rid, generation)
	copyBarrier := pp10PositiveBarrier(t, copyFx, rid, generation)
	proof := mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarrier})
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatal(err)
	}
	capture, err := svc.CaptureAndFence(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation)
	if err != nil {
		t.Fatal(err)
	}
	if position != ack || capture.ImagePosition != ack || len(capture.Gap) != 1 {
		t.Fatalf("Q-11 gap image=%d ack=%d gap=%d", capture.ImagePosition, ack, len(capture.Gap))
	}
	step := pp10ReplayExactRevoke(t, copyFx, capture.Gap[0], "q11-copy-revoke", "", 0)
	if err := svc.Step(copyFx.http.ctx, copyFx.http.e.tenant, rid, capture.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, copyFx, rid, generation, capture.FenceID, step, true, true)
	if err := svc.Invalidate(copyFx.http.ctx, copyFx.http.e.tenant, rid, capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: inspection.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	if pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_id=$2 AND recovery_id=$3 AND reason='gap_touched'`, copyFx.http.e.tenant, inspection.Grant, rid) != 1 {
		t.Fatal("Q-11 missing gap-touched invalidation")
	}
	if err := svc.Attest(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, copyFx, rid, generation, capture.Gap)
	pp10ReopenAfterQualification(t, copyFx, copyBarrier)
	for _, s := range []pp10Surface{membership, inspection} {
		pp10Q11Audit(t, copyFx, s.AuditTable, s.Order, "alice", "use", "deny", func() { copyFx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusNotFound) })
	}
	for _, item := range []struct {
		s            pp10Surface
		path, cursor string
	}{{lifecycle, pagePath, page.NextCursor}, {audit, auditPath, auditPage.NextCursor}} {
		pp10Q11Audit(t, copyFx, item.s.AuditTable, item.s.Order, "alice", "read", "deny", func() {
			copyFx.http.call(t, "alice", http.MethodGet, item.path+"&cursor="+item.cursor, "", http.StatusNotFound)
		})
	}
	var request records.SyntheticMembershipRequest
	pp10Q11Audit(t, copyFx, membership.AuditTable, membership.Order, "carol", "request", "allow", func() { request = copyFx.http.propose(t) })
	var fresh records.SyntheticMembershipGrant
	pp10Q11Audit(t, copyFx, membership.AuditTable, membership.Order, "erin", "approve", "allow", func() { fresh = copyFx.http.grant(t, request) })
	if fresh.ID == membership.Grant {
		t.Fatal("Q-11 fresh membership grant reused old identity")
	}
	pp10Q11Audit(t, copyFx, membership.AuditTable, membership.Order, "alice", "use", "allow", func() {
		body := copyFx.http.call(t, "alice", http.MethodGet, membershipReadPath(copyFx.http.e.p1, fresh.ID), "", http.StatusOK)
		if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
			t.Fatalf("Q-11 unexpected membership output %q", body)
		}
	})
	f := copyFx.http
	var holdID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT hold_id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, f.e.tenant, inspection.Grant).Scan(&holdID); err != nil {
		t.Fatal(err)
	}
	var ir records.SyntheticRequestResult
	pp10Q11Audit(t, copyFx, inspection.AuditTable, inspection.Order, "dave", "request", "allow", func() {
		ir = decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"surface qualification"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, holdID, f.e.users["alice"]), 201))
	})
	var ig records.SyntheticGrant
	pp10Q11Audit(t, copyFx, inspection.AuditTable, inspection.Order, "erin", "approve", "allow", func() {
		ig = decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	})
	if ig.ID == "" || ig.ID == inspection.Grant {
		t.Fatal("Q-11 inspection grant identity not fresh")
	}
	freshInspection := inspection
	freshInspection.Grant = ig.ID
	freshInspection.Path = "/v1/synthetic/inspection/grants/" + ig.ID + "/events"
	pp10Q11Audit(t, copyFx, inspection.AuditTable, inspection.Order, "alice", "use", "allow", func() { pp10SurfaceRead(t, copyFx, freshInspection, http.StatusOK) })
	for _, old := range []pp10Surface{lifecycle, audit} {
		projection := "lifecycle"
		if old.ID == "A" {
			projection = "audit"
		}
		var rr records.SyntheticReadRequest
		pp10Q11Audit(t, copyFx, old.AuditTable, old.Order, "dave", "request", "allow", func() { rr = readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, 90) })
		var rg records.SyntheticReadGrant
		pp10Q11Audit(t, copyFx, old.AuditTable, old.Order, "erin", "approve", "allow", func() { rg = readApprove(t, f, "erin", rr) })
		if rg.ID == "" || rg.ID == old.Grant {
			t.Fatalf("Q-11 %s grant identity not fresh", old.ID)
		}
		s := old
		s.Grant = rg.ID
		s.Path = readPagePath(rg, projection, f.e.p1, f.matter, "")
		pp10Q11Audit(t, copyFx, s.AuditTable, s.Order, "alice", "read", "allow", func() { pp10SurfaceRead(t, copyFx, s, http.StatusOK) })
	}
	if after := source.counts(); after != sourceAuditBefore {
		t.Fatalf("Q-11 source audit changed during copy recovery and use: before=%+v after=%+v", sourceAuditBefore, after)
	}
	return fmt.Sprintf("physical copy guarded recovery completed with one gap revoke, gap-touched invalidation, old grants/cursors denied and fresh M/I/L/A request/approve/use; source=%s copy=%s; other Q-11 clauses not claimed", sourceSystem, copySystem)
}
