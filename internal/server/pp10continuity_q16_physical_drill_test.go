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
	}{"Q-16-PHYSICAL-COPY", pp10Q16PhysicalCopy})
}

func pp10Q16PhysicalCopy(t *testing.T, r *drillRig) string {
	source := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, source)
	pp10SeedPreservationWitness(t, source)
	baseline := pp10PreservationSnapshot(t, source)
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	_, ack := drillMarkers(t, source)
	drillDump(t, r, source)
	source.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(surfaces[1]), "", http.StatusNoContent)
	copyFx := drillAttach(t, r, source, r.lineage)
	clonedEnv := *copyFx.http.e
	clonedStore := *clonedEnv.st
	clonedStore.DB = copyFx.audit
	clonedEnv.st = &clonedStore
	copyFx.http.e = &clonedEnv
	copyFx.guarded = attachPool(t, r.copyURL, source.guarded)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, source, source.audit)
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, copyFx.audit)
	if sourceSystem == copySystem {
		t.Fatal("source and restored copy share system identity")
	}
	for name, pool := range map[string]*pgxpool.Pool{"owner": copyFx.audit, "identity": copyFx.http.identity, "records": copyFx.http.records, "guarded": copyFx.guarded} {
		db, system := q11DatabaseIdentity(t, copyFx, pool)
		if db != copyDB || system != copySystem {
			t.Fatalf("%s pool outside copy", name)
		}
	}
	if got := pp10PreservationSnapshot(t, copyFx); got != baseline {
		t.Fatal("restored preservation baseline differs from source")
	}
	sourceCheck := pp10NewPreservationWitness(t, source)
	copyCheck := pp10NewPreservationWitness(t, copyFx)
	check := func(phase string) { sourceCheck("source " + phase); copyCheck("restored " + phase) }
	check("witness controls")
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateClosedConflict {
		t.Fatalf("stale gate %s", state)
	}
	for _, s := range surfaces {
		allows := pp10SurfaceAllows(t, copyFx, s)
		if body := pp10SurfaceRead(t, copyFx, s, http.StatusServiceUnavailable); body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, copyFx, s) != allows {
			t.Fatalf("stale %s refusal", s.ID)
		}
		check("stale refusal " + s.ID)
	}
	svc := replayRecovery(t, copyFx)
	id, generation, err := svc.Admission(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	check("admission")
	for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
		for _, s := range surfaces {
			allows := pp10SurfaceAllows(t, fx, s)
			if body := pp10SurfaceRead(t, fx, s, http.StatusServiceUnavailable); body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, s) != allows {
				t.Fatalf("admitted %s refusal", s.ID)
			}
			check("admitted refusal " + s.ID)
		}
	}
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest()}); err == nil {
		t.Fatal("drain without evidence accepted")
	}
	check("refused drain")
	sourceBarrier := pp10PositiveBarrier(t, source, id, generation)
	copyBarrier := pp10PositiveBarrier(t, copyFx, id, generation)
	proof := mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarrier})
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatal(err)
	}
	check("drain")
	capture, err := svc.CaptureAndFence(copyFx.http.ctx, copyFx.http.e.tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture.ImagePosition != ack || len(capture.Gap) != 1 {
		t.Fatalf("unexpected recovery gap: image=%d ack=%d length=%d", capture.ImagePosition, ack, len(capture.Gap))
	}
	check("capture")
	step := pp10ReplayExactRevoke(t, copyFx, capture.Gap[0], "q16-copy-revoke", "", 0)
	if err := svc.Step(copyFx.http.ctx, copyFx.http.e.tenant, id, capture.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, copyFx, id, generation, capture.FenceID, step, true, true)
	check("replay")
	if err := svc.Invalidate(copyFx.http.ctx, copyFx.http.e.tenant, id, capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: surfaces[1].Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	check("invalidation")
	if err := svc.Attest(copyFx.http.ctx, copyFx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	check("attestation")
	if err := svc.Complete(copyFx.http.ctx, copyFx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, copyFx, id, generation, capture.Gap)
	check("S6 and completion")
	pp10ReopenAfterQualification(t, copyFx, copyBarrier)
	for _, s := range []pp10Surface{surfaces[0], surfaces[2], surfaces[3]} {
		pp10SurfaceRead(t, copyFx, s, http.StatusOK)
		check("reopened " + s.ID)
	}
	return fmt.Sprintf("source-preservation and restored-preservation eight-family exact equality with write witnesses across stale/admission refusals and physical copy recovery; source=%s/%s copy=%s/%s; storage operation counters not observed", sourceDB, sourceSystem, copyDB, copySystem)
}
