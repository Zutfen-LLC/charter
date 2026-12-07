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
	request := source.http.propose(t)
	grant := source.http.grant(t, request)
	position, ack := drillMarkers(t, source)
	drillDump(t, r, source)
	source.http.call(t, "erin", http.MethodPost, membershipRevokePath(grant.ID), "", http.StatusNoContent)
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
	if err := svc.Attest(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, copyFx, rid, generation, capture.Gap)
	pp10ReopenAfterQualification(t, copyFx, copyBarrier)
	copyFx.http.call(t, "alice", http.MethodGet, membershipReadPath(copyFx.http.e.p1, grant.ID), "", http.StatusNotFound)
	return fmt.Sprintf("physical copy guarded recovery completed, one exact replay and revoked grant refused; source=%s copy=%s; remaining Q-11 clauses not claimed", sourceSystem, copySystem)
}
