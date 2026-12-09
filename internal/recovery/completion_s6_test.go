// SPDX-License-Identifier: Apache-2.0
package recovery

import (
	"context"
	"testing"
)

func TestS6RetryRequiresActualCommittedAudit(t *testing.T) {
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
	CompleteFault = func() bool { return true }
	t.Cleanup(func() { CompleteFault = nil })
	if err := svc.Complete(ctx, tenant, run.id, run.generation); err == nil {
		t.Fatal("S6 fault did not interrupt completion")
	}
	CompleteFault = nil
	if _, err := svc.PG.Exec(ctx, `ALTER TABLE synthetic_recovery_audit DISABLE TRIGGER recovery_audit_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PG.Exec(ctx, `DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PG.Exec(ctx, `ALTER TABLE synthetic_recovery_audit ENABLE TRIGGER recovery_audit_immutable`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, run.id, run.generation); err == nil {
		t.Fatal("S6 retry appended completion without the actual committed audit")
	}
	after, err := ac.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !after.RecoveryActive || after.ControlSlot.ID != run.id {
		t.Fatal("missing-audit retry cleared admission")
	}
}
