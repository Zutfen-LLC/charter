package records_test

import (
	"testing"

	"github.com/Zutfen-LLC/charter/internal/migrate"
	"github.com/Zutfen-LLC/charter/internal/records"
)

// PP02 re-review (PR #41): protective hold operations must keep working over
// REAL migrated historical rows. These tests plant invalid rows BEFORE the
// actual 0011/0012 migrations run and keep every migrated constraint and
// trigger installed throughout.

// rewindPP02 removes only the PP02 guards and their ledger entries. Later,
// unrelated migrations stay applied rather than replaying over live DDL.
func rewindPP02(t *testing.T, f *rfx) {
	t.Helper()
	for _, q := range []string{
		`DROP TRIGGER IF EXISTS retention_items_expiry_guard ON retention_items`,
		`DROP FUNCTION IF EXISTS retention_items_expiry_guard()`,
		`ALTER TABLE retention_items DROP CONSTRAINT IF EXISTS retention_items_expiry_sane`,
		`ALTER TABLE retention_policies DROP CONSTRAINT IF EXISTS retention_policies_retention_bounds`,
		`ALTER TABLE retention_policies DROP CONSTRAINT IF EXISTS retention_policies_grace_bounds`,
		`DELETE FROM schema_migrations WHERE version IN ('0011_retention_bounds.sql','0012_retention_expiry_guard.sql')`,
	} {
		if _, err := f.rs.DB.Exec(f.ctx(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// migrateForward applies the real, embedded migrations over planted data.
func migrateForward(t *testing.T, f *rfx) {
	t.Helper()
	applied, err := migrate.Up(f.ctx(), f.rs.DB)
	if err != nil {
		t.Fatalf("migration over historical rows must succeed: %v", err)
	}
	if len(applied) != 2 || applied[0] != "0011_retention_bounds.sql" || applied[1] != "0012_retention_expiry_guard.sql" {
		t.Fatalf("expected exactly the pending PP02 migrations, applied %v", applied)
	}
}

type histCase struct {
	name  string
	plant string
}

var histCases = []histCase{
	{"expiry_before_recorded", `UPDATE retention_items SET retention_expires_at = recorded_at - interval '1 day'`},
	{"expiry_infinity", `UPDATE retention_items SET retention_expires_at = 'infinity'`},
	{"policy_retention_over_max", `UPDATE retention_policies SET retention_seconds = 9223372036854775807`},
	{"policy_grace_over_max", `UPDATE retention_policies SET grace_seconds = 9223372036854775807`},
}

func readExpiry(t *testing.T, f *rfx, turn string) string {
	t.Helper()
	var s string
	if err := f.rs.DB.QueryRow(f.ctx(), `SELECT retention_expires_at::text FROM retention_items WHERE turn_id=$1`, turn).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMigratedHistoricalRowsDoNotBlockProtectiveHolds(t *testing.T) {
	for _, c := range histCases {
		t.Run(c.name, func(t *testing.T) {
			f := newRfx(t)
			calls := 0
			f.svc.Hooks.BeforeStorageDelete = func(string, string) { calls++ }
			// Items in each lifecycle state a hold may have to rescue.
			f.seedTurn("T-A", f.p1, f.m1, f.u["alice"])
			f.seedTurn("T-B", f.p1, f.m1, f.u["bob"])
			f.sweepAs("carol") // both disposal_pending
			if _, err := f.rs.BeginPurge(f.ctx(), f.principal("erin"), f.turnID("T-B"), nil); err != nil {
				t.Fatal(err)
			}
			rewindPP02(t, f)
			if _, err := f.rs.DB.Exec(f.ctx(), c.plant); err != nil {
				t.Fatal(err)
			}
			before := map[string]string{"T-A": readExpiry(t, f, f.turnID("T-A")), "T-B": readExpiry(t, f, f.turnID("T-B"))}
			migrateForward(t, f) // actual migrations; constraints/triggers stay installed

			// Hold placement scoped to one custodian, then scope expansion.
			h, err := f.svc.Place(f.ctx(), f.principal("carol"), records.Scope{MatterID: f.m1, CustodianIDs: []string{f.u["alice"]}}, "hist-hold", "idem-hist")
			if err != nil {
				t.Fatalf("hold placement over historical invalid row: %v", err)
			}
			if h.State != records.HoldEffective {
				t.Fatalf("hold state %s, want effective (establishment must not abort)", h.State)
			}
			wide, err := f.rs.ChangeScope(f.ctx(), f.principal("carol"), h.ID, records.Scope{MatterID: f.m1, CustodianIDs: []string{f.u["alice"], f.u["bob"]}}, "expand")
			if err != nil {
				t.Fatalf("scope expansion: %v", err)
			}
			rep, err := f.svc.Reestablish(f.ctx(), wide)
			if err != nil {
				t.Fatalf("establishment after expansion: %v", err)
			}
			if len(rep.Items) != 2 {
				t.Fatalf("report items %d, want 2: %+v", len(rep.Items), rep.Items)
			}
			for _, it := range rep.Items {
				// Never a fabricated expiry: invalid/unknown is explicit.
				if c.name != "policy_retention_over_max" && c.name != "policy_grace_over_max" {
					if it.ExpiresAt != nil || it.ExpiryStatus != "invalid" {
						t.Errorf("item %s: expiry %v status %q, want nil/invalid", it.TurnID, it.ExpiresAt, it.ExpiryStatus)
					}
				}
			}
			if calls != 0 {
				t.Fatalf("unauthorized deletion calls: %d", calls)
			}
			// Native protection readback through the controlled storage
			// fixture: every protected version reads back ON; nothing deleted.
			f.fs.mu.Lock()
			on, deleted := 0, len(f.fs.deleted)
			for k, v := range f.fs.legalHold {
				if v != "ON" {
					t.Errorf("version %s legal hold %q, want ON", k, v)
				}
				on++
			}
			f.fs.mu.Unlock()
			if on == 0 || deleted != 0 {
				t.Fatalf("native protection: %d versions ON, %d deleted", on, deleted)
			}
			// Original historical values are preserved byte-for-byte.
			for l, want := range before {
				if got := readExpiry(t, f, f.turnID(l)); got != want {
					t.Errorf("%s expiry rewritten: %s -> %s", l, want, got)
				}
			}
			// Both items protected by the hold: back to active, never deleted.
			for _, l := range []string{"T-A", "T-B"} {
				if st := f.item(l).State; st != records.ItemActive {
					t.Errorf("%s state %s, want active", l, st)
				}
			}
		})
	}
}

// Bounds enforcement for NEW or CHANGED values survives the redesign.
func TestMigratedBoundsStillRejectNewValues(t *testing.T) {
	f := newRfx(t)
	f.seedTurn("T-N", f.p1, f.m1, f.u["alice"])
	f.sweepAs("carol")
	for _, q := range []string{
		`UPDATE retention_items SET retention_expires_at = 'infinity'`,
		`UPDATE retention_items SET retention_expires_at = recorded_at - interval '1 second'`,
		`UPDATE retention_items SET retention_expires_at = '10000-01-01+00'`,
		`UPDATE retention_policies SET retention_seconds = 3153600001`,
		`UPDATE retention_policies SET grace_seconds = 315360001`,
	} {
		if _, err := f.rs.DB.Exec(f.ctx(), q); err == nil {
			t.Errorf("accepted %q", q)
		}
	}
}
