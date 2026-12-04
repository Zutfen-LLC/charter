// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
)

func TestCompletionTupleBindsFenceAndImageGeneration(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	head, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	run := startRecoveryThroughStep(t, svc, head.ActiveLineage, tenant)
	if err := svc.Attest(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatal(err)
	}
	chain, err := ac.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, record := range chain {
		if record.Kind != authority.KindRecoveryComplete {
			continue
		}
		var complete authority.RecoveryCompletePayload
		if err := json.Unmarshal(record.Payload, &complete); err != nil {
			t.Fatal(err)
		}
		if complete.RecoveryID != run.id {
			continue
		}
		found = true
		if complete.Generation != run.generation || complete.FenceID != run.capture.FenceID || complete.ImageGeneration == "" {
			t.Fatalf("completion tuple lacks exact fence/image binding: generation_match=%t fence_match=%t image_present=%t", complete.Generation == run.generation, complete.FenceID == run.capture.FenceID, complete.ImageGeneration != "")
		}
	}
	if !found {
		t.Fatal("completion absent")
	}
}

func TestOldCompletionCannotBypassFreshOwner(t *testing.T) {
	ctx := context.Background()
	svc, ac, tenant := recoveryProtocolFixture(t)
	h, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	run := startRecoveryThroughStep(t, svc, h.ActiveLineage, tenant)
	if err := svc.Attest(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, run.id, run.generation); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Admission(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, run.id, run.generation); err == nil {
		t.Fatal("old completion claimed success while fresh recovery owns control slot")
	}
}
