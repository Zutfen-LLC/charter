//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"net/http"
	"testing"
)

// Coverage-first Q-16 supplement: real committed preservation rows remain byte
// identical through closed refusals and a complete guarded recovery. Positive
// physical drain custody is qualified separately by D-15, not asserted here.
func TestPP10PreservationAcrossRecovery(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	before := pp10PreservationSnapshot(t, fx)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	svc, id, generation, capture, _ := pp10RecoverySetup(t, fx, surfaces)
	if got := pp10PreservationSnapshot(t, fx); got != before {
		t.Fatal("closed refusals/admission/drain/capture changed preservation rows")
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertClosedSurfaces(t, fx, surfaces)
	if got := pp10PreservationSnapshot(t, fx); got != before {
		t.Fatal("attestation or pre-S6 refusals changed preservation rows")
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, fx, id, generation, capture.Gap)
	for _, surface := range surfaces {
		pp10SurfaceRead(t, fx, surface, http.StatusOK)
	}
	if got := pp10PreservationSnapshot(t, fx); got != before {
		t.Fatal("S6/completion/reopened protected reads changed preservation rows")
	}
}
