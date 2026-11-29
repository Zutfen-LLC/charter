package records_test

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

func TestRecoveryInventoryPreservesPlanAndKnownIdentities(t *testing.T) {
	f := newRfx(t)
	ctx := f.ctx()
	turn := f.seedTurn("disposal-owner", f.p1, f.m1, f.u["alice"], "recovery-shared")
	sibling := f.seedTurn("shared-sibling", f.p1, f.m1, f.u["alice"], "recovery-shared")
	f.sweepAs("carol")
	officer := f.principal("erin")
	if got, err := f.rs.BeginPurge(ctx, officer, turn, nil); err != nil || got != "purging" {
		t.Fatalf("begin: %q %v", got, err)
	}
	if got, _, err := f.svc.FinishPurge(ctx, &officer, turn); err != nil || got != "disposed" {
		t.Fatalf("finish: %q %v", got, err)
	}
	id := evidence.TurnRef{TenantID: f.tenant, TurnID: turn}
	siblingID := evidence.TurnRef{TenantID: f.tenant, TurnID: sibling}
	plan, err := f.rs.PlanOf(ctx, f.tenant, turn)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := f.rs.RecoveryInventory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owner := inventory[id]
	if !owner.Disposed || owner.CatalogMissing || len(plan) == 0 || len(owner.Plan) != len(plan) {
		t.Fatal("historical disposal was not attributed to its exact catalog identity")
	}
	if other, ok := inventory[siblingID]; !ok || other.Disposed || other.CatalogMissing || len(other.Plan) != 0 {
		t.Fatal("undisposed sibling must remain in the recovery census without disposal authority")
	}
	shared := 0
	for _, row := range plan {
		ref := evidence.VersionRef{Key: row.Key, Version: row.Version}
		fact, ok := owner.Plan[ref]
		if !ok || fact.Shared == fact.Gone {
			t.Fatal("completed plan must distinguish exact gone and retained-shared versions")
		}
		if fact.Shared {
			shared++
			if f.fs.isDeleted(ref.Key, ref.Version) {
				t.Fatal("shared bytes did not survive")
			}
		}
	}
	if shared != 1 {
		t.Fatalf("shared versions=%d, want 1", shared)
	}
	orphan := evidence.TurnRef{TenantID: f.tenant, TurnID: evidence.NewUUID()}
	if _, err := f.pool.Exec(ctx, `INSERT INTO disposal_plans(tenant_id,turn_id,key,version) VALUES($1,$2,'synthetic','v1')`, orphan.TenantID, orphan.TurnID); err != nil {
		t.Fatal(err)
	}
	inventory, err = f.rs.RecoveryInventory(ctx)
	if err != nil || !inventory[orphan].CatalogMissing {
		t.Fatalf("unattributed plan disappeared: %v", err)
	}
}

// Only the list path is needed: an unreadable plan must be reported before
// recovery attempts to read, append, or dispose any evidence.
type recoveryInventoryTransport struct{ *s3transport.Client }

func (recoveryInventoryTransport) Bucket() string { return "archive" }
func (recoveryInventoryTransport) Versions(context.Context, string) ([]s3transport.Ref, error) {
	return nil, nil
}

func TestRecoveryInventoryReportsUnreadablePlanWithoutPanic(t *testing.T) {
	f := newRfx(t)
	ctx := f.ctx()
	turn := f.seedTurn("plan-unreadable", f.p1, f.m1, f.u["alice"])
	f.sweepAs("carol")
	// A synthetic malformed read of an already known identity, using the
	// same fixture seam as the legacy plan-read regressions.
	const key = "synthetic-plan-row"
	if _, err := f.pool.Exec(ctx, `INSERT INTO disposal_plans(tenant_id,turn_id,key,version) VALUES($1,$2,$3,'v1')`, f.tenant, turn, key); err != nil {
		t.Fatal(err)
	}
	corruptPlanRow(f, turn, key)
	b, err := evidence.NewRetentionBackend(evidence.RetentionOptions{Store: recoveryInventoryTransport{}, Deployment: "fixture", Bucket: "archive", TrustedCommitKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)})
	if err != nil {
		t.Fatal(err)
	}
	rec := &evidence.Recorder{Backend: b, RecoveryCatalog: f.rs.RecoveryInventory}
	n, err := rec.Recover(ctx, time.Time{})
	if n != 0 || err == nil || !strings.Contains(err.Error(), "storage_unknown ("+f.tenant+"/"+turn+")") {
		t.Fatalf("unreadable plan did not block recovery by identity: count=%d err=%v", n, err)
	}
}
