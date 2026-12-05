//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10Q29ResolutionFirstNative(t *testing.T) {
	pp10Q29ResolutionFirst(t, newPP10NativeDrillRig(t))
}

// TestPP10Q29RecoveryFirstResolverNative is the native mirror of the
// physical Q-29 recovery-first slice: with a recovery admission already
// the winning control owner, a refused protected read must still trigger
// the §7.1.1 ordinary resolver, whose cancel append is the designed CAS
// loser — the AC refuses the fenced lineage's append and the recovery
// owner and unresolved intent are unchanged.
func TestPP10Q29RecoveryFirstResolverNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fenced := pp10SupplementFixture(t, r)
	fencedSurfaces := pp10AllSurfaces(t, fenced)
	fencedIntent := "q29-recovery-first"
	pp10AppendSyntheticIntent(t, fenced, fencedIntent, "00000000-0000-4000-8000-00000000002a")
	fencedSvc, err := recovery.NewService(fenced.operator, fenced.guarded)
	if err != nil {
		t.Fatal(err)
	}
	fencedID, fencedGen, err := fencedSvc.Admission(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pause := pp10InstallAppendPause(t, fenced, r, authority.KindCancel)
	refusal := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		refusal <- fenced.http.send(fenced.http.ctx, "alice", http.MethodGet, fencedSurfaces[0].Path, "")
	}()
	var delayed authority.AppendRequest
	select {
	case delayed = <-pause.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 recovery-first ordinary resolver did not reach cancel CAS")
	}
	if delayed.Kind != authority.KindCancel || delayed.Admission != nil {
		t.Fatal("Q-29 resolver did not capture the expected ordinary cancel request")
	}
	close(pause.release)
	var refusalResponse *httptest.ResponseRecorder
	select {
	case refusalResponse = <-refusal:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 stale resolver request did not terminate")
	}
	if refusalResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("Q-29 recovery-first losing release status=%d", refusalResponse.Code)
	}
	select {
	case status := <-pause.result:
		if status != http.StatusForbidden {
			t.Fatalf("Q-29 fenced-lineage cancel append was not refused by the AC: status=%d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 fenced-lineage cancel append did not receive the AC refusal")
	}
	owner, err := fenced.operator.Head(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != fencedID || owner.ControlSlot.Generation != fencedGen || len(owner.UnresolvedIntents) != 1 || owner.UnresolvedIntents[0] != fencedIntent {
		t.Fatalf("Q-29 losing ordinary resolver changed recovery owner or intent: %v", err)
	}
	fencedCapture := pp10CompleteEmptyRecovery(t, fenced, fencedSvc, fencedID, fencedGen)
	pp10ResolveByRecovery(t, fenced, fencedSvc, fencedIntent, fencedGen, fencedCapture)
	if err := fencedSvc.Attest(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}
	if err := fencedSvc.Complete(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}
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
