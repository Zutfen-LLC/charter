//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"E-34-PRIOR-ATTESTATION-AMBIGUOUS-IMAGE", drillRowE34AmbiguousImage})
}

func drillRowE34AmbiguousImage(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	pos, ack, digest, root := pp10ImageMarkers(t, fx)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	source, markers, completed, _, firstID := pp10Q33FirstRecovery(t, fx, surfaces, "e-q34-physical-prior")
	if !reflect.DeepEqual(markers, [4]any{pos, ack, digest, root}) {
		t.Fatal("first recovery did not start from snapshotted markers")
	}
	if pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, firstID) == 0 {
		t.Fatal("first recovery has no durable step")
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	p2, a2, d2, r2 := pp10ImageMarkers(t, fx)
	if !reflect.DeepEqual(markers, [4]any{p2, a2, d2, r2}) || pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, fx.http.e.tenant, firstID) != 0 {
		t.Fatal("physical restore did not return to the earlier image")
	}
	svc, rid, _, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	historical := pp10Q33GapAttestation(t, cap, completed.AttestationPosition)
	if historical == nil {
		t.Fatal("prior attestation missing from repeated-recovery gap")
	}
	gov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	proof := recovery.NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: pp10Q33AbsentGrant}
	step := recovery.StepPlan{ID: "e-q34-physical-replay-omission", Index: 0, Operation: "no_op", BeforeDigest: gov, AfterDigest: gov, Affected: replayJSON(t, proof), Rationale: "omitted_approval"}
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatal(err)
	}
	fx.http.exec(t, `UPDATE users SET disabled_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, fx.http.e.users["bob"])
	changed, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil || changed == gov {
		t.Fatalf("projected-state change missing: %v", err)
	}
	before := pp10DelayedState(t, fx, pp10SurfaceByID(t, surfaces, "M").Grant)
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	steps := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1`, fx.http.e.tenant)
	err = svc.ReplayHistorical(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, historical.Position)
	if err == nil || !strings.Contains(err.Error(), "historical post-state differs from the current projected image") {
		t.Fatalf("ambiguous historical image refused at wrong boundary: %v", err)
	}
	after := pp10DelayedState(t, fx, pp10SurfaceByID(t, surfaces, "M").Grant)
	next, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if before != after || !reflect.DeepEqual(head, next) || steps != pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1`, fx.http.e.tenant) {
		t.Fatal("refused historical replay changed observed state")
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	return "physical data-directory restore; prior attestation in gap; projected-state ambiguity refused exactly, state and AC head unchanged; all four surfaces sanitized 503 with durable refusal and no allows"
}
