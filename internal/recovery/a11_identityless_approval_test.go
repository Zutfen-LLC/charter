// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestA11HistoricalIdentitylessApprovalRefuses(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	source := appendProjectedTransition(t, ac, tenant, "historical-identityless", "approve", "")
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = svc.Drain(ctx, tenant, id, DrainOptions{OldLineageDigest: head.ActiveLineage, EngineTerminated: true, TerminationVerified: true, Evidence: raw(map[string]string{"custody_receipt": "historical-control"})}); err != nil {
		t.Fatal(err)
	}
	cap, err := svc.CaptureAndFence(ctx, tenant, id, gen)
	if err != nil {
		t.Fatal(err)
	}
	before, err := records.GoverningDigest(ctx, svc.PG, tenant)
	if err != nil {
		t.Fatal(err)
	}
	step := StepPlan{ID: "historical-identityless", Index: 0, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: raw(NoOpSource{SourcePosition: source.Position, SourceDigest: source.Digest, GrantTable: "synthetic_read_grants", GrantID: "11111111-1111-4111-8111-111111111111"}), Rationale: "omitted_approval"}
	err = svc.Step(ctx, tenant, id, cap.FenceID, step)
	if err == nil || !strings.Contains(err.Error(), "projected no-op does not identify its source transition") {
		t.Fatalf("expected identity refusal, got %v", err)
	}
	var n int
	if err = svc.PG.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2`, tenant, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected receipt count=%d err=%v", n, err)
	}
}
