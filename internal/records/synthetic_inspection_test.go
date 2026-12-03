package records_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestSyntheticPreserveDutyCommitsFenceWithoutInspectionPolicy(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, f.tenant, f.m1, f.u["carol"]); err != nil {
		t.Fatal(err)
	}
	h, err := f.svc.PlaceSynthetic(ctx, f.principal("carol"), records.Scope{MatterID: f.m1}, "urgent synthetic preservation", "synthetic-preserve-1")
	if err != nil {
		t.Fatalf("preservation should not require an inspection policy or approver: %v", err)
	}
	if h.State != records.HoldEffective {
		t.Fatalf("hold state = %q, want effective", h.State)
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE tenant_id=$1 AND id=$2 AND state IN ('pending','effective','failed')`, f.tenant, h.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("durable protective fence count = %d, want 1", count)
	}
}

func TestSyntheticPreserveDutyDeniesRecordsRoleWithoutDuty(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	_, err := f.svc.PlaceSynthetic(ctx, f.principal("erin"), records.Scope{MatterID: f.m1}, "not appointed", "synthetic-preserve-denied")
	if err == nil {
		t.Fatal("records_officer role alone must not authorize synthetic preservation")
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE tenant_id=$1 AND idempotency_key=$2`, f.tenant, "synthetic-preserve-denied").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("denied placement left %d hold rows", count)
	}
}

func TestSyntheticPreserveReadbackFailureRemainsFenced(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	f.seedTurn("synthetic-failed-readback", f.p1, f.m1, f.u["alice"])
	if _, err := f.pool.Exec(ctx, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, f.tenant, f.m1, f.u["carol"]); err != nil {
		t.Fatal(err)
	}
	readbackCalled := false
	f.svc.Hooks.StorageFault = func(stage string) error {
		if stage == "readback" {
			readbackCalled = true
			return errors.New("synthetic readback unavailable")
		}
		return nil
	}
	_, err := f.svc.PlaceSynthetic(ctx, f.principal("carol"), records.Scope{MatterID: f.m1}, "preserve despite outage", "synthetic-preserve-failed")
	if err == nil {
		t.Fatal("unverified protection must not report success")
	}
	var state string
	if err := f.pool.QueryRow(ctx, `SELECT state FROM holds WHERE tenant_id=$1 AND idempotency_key=$2`, f.tenant, "synthetic-preserve-failed").Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != records.HoldFailed {
		t.Fatalf("failed readback state = %q, want failed", state)
	}
	var active bool
	if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM holds WHERE tenant_id=$1 AND matter_id=$2 AND state IN ('pending','effective','failed'))`, f.tenant, f.m1).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if !active {
		t.Fatal("failed preservation must keep the matter fenced")
	}
	if !readbackCalled {
		t.Fatal("test failed to inject the intended readback failure")
	}
}

func TestSyntheticPreservePendingFenceVisibleBeforeReadback(t *testing.T) {
	f := newRfx(t)
	ctx := context.Background()
	f.seedTurn("synthetic-pending-readback", f.p1, f.m1, f.u["alice"])
	if _, err := f.pool.Exec(ctx, `INSERT INTO synthetic_preserve_duties(tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, f.tenant, f.m1, f.u["carol"]); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	f.svc.Hooks.StorageFault = func(stage string) error {
		if stage == "readback" {
			select {
			case <-entered:
			default:
				close(entered)
			}
			<-release
		}
		return nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.svc.PlaceSynthetic(ctx, f.principal("carol"), records.Scope{MatterID: f.m1}, "pending fence", "synthetic-preserve-pending")
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("placement completed before readback barrier (err=%v)", err)
	case <-time.After(5 * time.Second):
		t.Fatal("placement did not reach readback")
	}
	var state string
	if err := f.pool.QueryRow(ctx, `SELECT state FROM holds WHERE tenant_id=$1 AND idempotency_key=$2`, f.tenant, "synthetic-preserve-pending").Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != records.HoldPending {
		t.Fatalf("state during paused readback = %q, want pending", state)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
