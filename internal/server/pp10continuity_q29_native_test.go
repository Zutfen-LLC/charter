//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"errors"
	"os"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func TestPP10Q29ResolutionFirstNative(t *testing.T) {
	pp10Q29ResolutionFirst(t, newPP10NativeDrillRig(t))
}

// A single owned database tests the real authenticated CAS producers and
// credential classes; this does not claim A/B rollback or physical drain.
func TestPP10Q29MixedAdmissionCASNative(t *testing.T) {
	for _, winner := range []authority.Kind{authority.KindRecoveryAdmission, authority.KindLineageFence} {
		t.Run(string(winner), func(t *testing.T) {
			r := newPP10NativeDrillRig(t)
			r.copyURL = os.Getenv("CHARTER_TEST_DATABASE_URL")
			fx := newPP10DrillFixture(t, r, r.lineage)
			pp10AllSurfaces(t, fx)
			next, err := authority.GenerateLineageKey()
			if err != nil {
				t.Fatal(err)
			}
			target := lineageDrillCopy(t, r, fx, next)
			rid, gen, recoveryErr, handoffErr, _, _ := pp10RaceAdmissionCAS(t, r, fx, target, next, winner)
			head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			loser := handoffErr
			if winner == authority.KindRecoveryAdmission {
				if recoveryErr != nil || rid == "" || gen == 0 || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != rid || head.ControlSlot.Generation != gen {
					t.Fatalf("recovery winner mismatch: %v", recoveryErr)
				}
			} else {
				loser = recoveryErr
				if handoffErr == nil || head.ControlSlot.Kind != "handoff" {
					t.Fatalf("handoff fence/no-proof result mismatch: %v", handoffErr)
				}
			}
			var api *authority.APIError
			if !errors.As(loser, &api) || api.Code != "cas_stale" {
				t.Fatalf("losing authenticated request did not reach exact CAS refusal: %v", loser)
			}
			lineageDrillCloseCopy(target)
		})
	}
}
