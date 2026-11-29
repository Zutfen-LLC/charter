package records_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
)

// PP02 maintainer review (PR #41): invalid historical obligations must not
// reach irreversible deletion through ANY disposition entrypoint.

type invalidKind struct {
	name  string
	plant string // SQL planting the invalid historical obligation
	undo  string // SQL reconciling it explicitly
}

var invalidKinds = []invalidKind{
	{"expiry_not_after_recorded",
		`UPDATE retention_items SET retention_expires_at = recorded_at - interval '1 day'`,
		`UPDATE retention_items SET retention_expires_at = recorded_at + interval '1 second'`},
	{"expiry_infinity",
		`UPDATE retention_items SET retention_expires_at = 'infinity'`,
		`UPDATE retention_items SET retention_expires_at = recorded_at + interval '1 second'`},
	{"retention_policy_over_max",
		`UPDATE retention_policies SET retention_seconds = 9223372036854775807`,
		`UPDATE retention_policies SET retention_seconds = 1`},
	{"grace_policy_over_max",
		`UPDATE retention_policies SET grace_seconds = 9223372036854775807`,
		`UPDATE retention_policies SET grace_seconds = 0`},
}

// purgingFixture returns a fixture with one item in state purging, optionally
// with a committed (partial) disposal plan, and a deletion-call counter.
func purgingFixture(t *testing.T, planned bool) (*rfx, *int, string) {
	f := newRfx(t)
	calls := 0
	f.svc.Hooks.BeforeStorageDelete = func(string, string) { calls++ }
	f.seedTurn("T-G", f.p1, f.m1, f.u["alice"])
	f.sweepAs("carol")
	if outcome, err := f.rs.BeginPurge(f.ctx(), f.principal("erin"), f.turnID("T-G"), nil); err != nil || outcome != "purging" {
		t.Fatalf("begin: %s %v", outcome, err)
	}
	if planned {
		// A failed delete rolls the delete transaction back but the plan
		// phase has already committed: an existing partial plan.
		f.fs.failDelete = errors.New("transient storage failure")
		if _, _, err := f.svc.FinishPurge(f.ctx(), ptrPrincipal(f.principal("erin")), f.turnID("T-G")); err == nil {
			t.Fatal("expected injected delete failure")
		}
		f.fs.failDelete = nil
		calls = 0
	}
	// Historical rows predate migration 0011: drop its NOT VALID constraints
	// to plant them (a migration cannot reject what it does not validate).
	for _, q := range []string{
		`ALTER TABLE retention_policies DROP CONSTRAINT retention_policies_retention_bounds`,
		`ALTER TABLE retention_policies DROP CONSTRAINT retention_policies_grace_bounds`,
		`ALTER TABLE retention_items DROP CONSTRAINT retention_items_expiry_sane`,
	} {
		if _, err := f.rs.DB.Exec(f.ctx(), q); err != nil {
			t.Fatal(err)
		}
	}
	return f, &calls, f.turnID("T-G")
}

func planState(t *testing.T, f *rfx, turn string) (n, done int) {
	t.Helper()
	if err := f.rs.DB.QueryRow(f.ctx(), `SELECT count(*), count(*) FILTER (WHERE disposition <> 'planned') FROM disposal_plans WHERE turn_id=$1`, turn).Scan(&n, &done); err != nil {
		t.Fatal(err)
	}
	return
}

func TestInvalidObligationBlocksIrreversibleDeletion(t *testing.T) {
	for _, k := range invalidKinds {
		for _, planned := range []bool{false, true} {
			name := k.name + "/unplanned"
			if planned {
				name = k.name + "/planned"
			}
			t.Run(name, func(t *testing.T) {
				f, calls, turn := purgingFixture(t, planned)
				n0, d0 := planState(t, f, turn)
				if _, err := f.rs.DB.Exec(f.ctx(), k.plant); err != nil {
					t.Fatal(err)
				}
				deletedBefore := len(f.fs.deleted)

				// Entrypoint 1: explicit purge completion.
				_, _, err := f.svc.FinishPurge(f.ctx(), ptrPrincipal(f.principal("erin")), turn)
				if !errors.Is(err, records.ErrInvalidObligation) {
					t.Fatalf("FinishPurge err=%v, want ErrInvalidObligation", err)
				}
				// Entrypoint 2: startup recovery/resumption (no actor).
				if err := f.svc.Recover(f.ctx()); err != nil {
					t.Fatal(err)
				}
				if *calls != 0 {
					t.Fatalf("irreversible deletion calls = %d, want 0", *calls)
				}
				if len(f.fs.deleted) != deletedBefore {
					t.Fatalf("surviving evidence changed: deleted %d -> %d", deletedBefore, len(f.fs.deleted))
				}
				if got := f.itemByID(turn).State; got != records.ItemPurging {
					t.Fatalf("item state %s, want purging (unchanged)", got)
				}
				// Existing plans intact; no plan created for invalid items.
				n, d := planState(t, f, turn)
				if planned && (n != n0 || d != d0 || n == 0) {
					t.Fatalf("existing plan altered: %d/%d -> %d/%d", d0, n0, d, n)
				}
				if !planned && n != 0 {
					t.Fatalf("invalid obligation created plan authority: %d rows", n)
				}

				// Explicit reconciliation unblocks the valid completion.
				if _, err := f.rs.DB.Exec(f.ctx(), k.undo); err != nil {
					t.Fatal(err)
				}
				outcome, _, err := f.svc.FinishPurge(f.ctx(), ptrPrincipal(f.principal("erin")), turn)
				if err != nil || outcome != "disposed" {
					t.Fatalf("after reconcile: %s %v", outcome, err)
				}
				if *calls == 0 {
					t.Fatal("valid purge performed no deletion")
				}
			})
		}
	}
}

// Valid obligations still recover through startup recovery.
func TestValidPurgeStillRecovers(t *testing.T) {
	f, calls, turn := purgingFixture(t, true)
	if err := f.svc.Recover(f.ctx()); err != nil {
		t.Fatal(err)
	}
	if got := f.itemByID(turn).State; got != records.ItemDisposed || *calls == 0 {
		t.Fatalf("state %s calls %d", got, *calls)
	}
}

// Protective hold operations stay available for invalid historical data: a
// hold placed over an invalid purging item restores it to active and nothing
// is deleted.
func TestInvalidObligationDoesNotBlockProtectiveHold(t *testing.T) {
	for _, k := range invalidKinds[:2] { // item-level invalidity (listings must still scan)
		t.Run(k.name, func(t *testing.T) {
			f, calls, turn := purgingFixture(t, false)
			if _, err := f.rs.DB.Exec(f.ctx(), k.plant); err != nil {
				t.Fatal(err)
			}
			f.placeHold("carol", f.m1, "protect-invalid")
			// Hold establishment itself restores the purging item (listings
			// scan the invalid row); a later finish is a no-op, never a delete.
			if _, _, err := f.svc.FinishPurge(f.ctx(), ptrPrincipal(f.principal("erin")), turn); err != nil {
				t.Fatalf("finish after protective hold: %v", err)
			}
			if *calls != 0 || f.itemByID(turn).State != records.ItemActive {
				t.Fatalf("calls %d state %s", *calls, f.itemByID(turn).State)
			}
		})
	}
}

// The policy read inside the deletion transaction is share-locked, so an
// authorized SetPolicy cannot commit across the deletion boundary.
func TestPolicyUpdateSerializedAcrossDeletion(t *testing.T) {
	f, _, turn := purgingFixture(t, false)
	done := make(chan error, 1)
	started := make(chan struct{})
	f.svc.Hooks.BeforeStorageDelete = func(string, string) {
		select {
		case <-started:
		default:
			close(started)
			go func() { done <- f.rs.SetPolicy(f.ctx(), f.principal("carol"), 1, 5) }()
			// SetPolicy must block until the deletion transaction ends.
			select {
			case err := <-done:
				t.Errorf("SetPolicy committed during deletion: %v", err)
			case <-timeAfterShort():
			}
		}
	}
	if outcome, _, err := f.svc.FinishPurge(f.ctx(), ptrPrincipal(f.principal("erin")), turn); err != nil || outcome != "disposed" {
		t.Fatalf("finish: %s %v", outcome, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("SetPolicy after deletion: %v", err)
	}
}

func timeAfterShort() <-chan time.Time { return time.After(500 * time.Millisecond) }
