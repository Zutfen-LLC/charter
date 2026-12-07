//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// Coverage-first Q-16 supplement: canonical preservation rows remain identical
// through each refusal and recovery phase. Custodian scope and retention policy
// are included as preservation-related state in addition to the §7.5/Q-16 list.
// The drain is protocol-only; physical D-15 custody is qualified separately.
func TestPP10PreservationAcrossRecovery(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	f := fx.http
	pp10SeedPreservationWitness(t, fx)
	check := pp10NewPreservationWitness(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
		check("initial read " + surface.ID)
	}
	svc := replayRecovery(t, fx)
	id, generation, err := svc.Admission(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatalf("recovery admission: %v", err)
	}
	check("admission")
	for _, surface := range surfaces {
		allows := pp10SurfaceAllows(t, fx, surface)
		body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
		if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, surface) != allows {
			t.Fatalf("%s closed refusal was not sanitized or committed an allow", surface.ID)
		}
		check("closed refusal " + surface.ID)
	}
	if _, err := svc.Drain(f.ctx, f.e.tenant, id, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: replayJSON(t, map[string]any{"fixture_assumption": "protocol-only; physical D-15 proof is outside this in-process row", "executor": "declared-terminated"}),
	}); err != nil {
		t.Fatalf("fixture drain: %v", err)
	}
	check("drain")
	capture, err := svc.CaptureAndFence(f.ctx, f.e.tenant, id, generation)
	if err != nil {
		t.Fatalf("recovery capture/fence: %v", err)
	}
	check("capture")
	if err := svc.Attest(f.ctx, f.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	check("attestation")
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
		check("pre-S6 refusal " + surface.ID)
	}
	if err := svc.Complete(f.ctx, f.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	check("S6 completion before reopening")
	pp10AssertCompletedRecovery(t, fx, id, generation, capture.Gap)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
		check("reopened read " + surface.ID)
	}
}
