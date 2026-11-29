package records_test

import (
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/records"
)

// PP02 (#25): retention/grace arithmetic must be bounded and checked.

func TestSetPolicyBounds(t *testing.T) {
	f := newRfx(t)
	carol := f.principal("carol")
	ok := [][2]int64{
		{1, 0},
		{records.MaxRetentionSeconds, records.MaxGraceSeconds},
		{records.MaxRetentionSeconds - 1, records.MaxGraceSeconds - 1},
		{90 * 24 * 3600, 7 * 24 * 3600},
	}
	for _, c := range ok {
		if err := f.rs.SetPolicy(f.ctx(), carol, c[0], c[1]); err != nil {
			t.Errorf("SetPolicy(%d,%d) rejected: %v", c[0], c[1], err)
		}
	}
	bad := [][2]int64{
		{0, 0}, {-1, 0}, {1, -1},
		{records.MaxRetentionSeconds + 1, 0},
		{1, records.MaxGraceSeconds + 1},
		{1 << 62, 0}, {1, 1 << 62}, {9223372036854775807, 0},
	}
	for _, c := range bad {
		err := f.rs.SetPolicy(f.ctx(), carol, c[0], c[1])
		if !errors.Is(err, records.ErrPolicyBounds) {
			t.Errorf("SetPolicy(%d,%d) err=%v, want ErrPolicyBounds", c[0], c[1], err)
		}
	}
	// A rejected request must not have changed the stored policy.
	p, err := f.rs.Policy(f.ctx(), f.tenant)
	if err != nil || p.RetentionSeconds != 90*24*3600 {
		t.Fatalf("policy after rejects: %+v %v", p, err)
	}
}

// The persisted constraint is the last line of defence below the Go checks.
func TestPolicyConstraintsAtStoreBoundary(t *testing.T) {
	f := newRfx(t)
	for _, q := range []string{
		`UPDATE retention_policies SET retention_seconds=9223372036854775807`,
		`UPDATE retention_policies SET grace_seconds=9223372036854775807`,
		`UPDATE retention_items SET retention_expires_at='infinity'`,
	} {
		f.seedTurn("T-C"+q[len(q)-4:], f.p1, f.m1, f.u["alice"])
		f.sweepAs("carol")
		if _, err := f.rs.DB.Exec(f.ctx(), q); err == nil {
			t.Errorf("constraint did not reject %q", q)
		}
	}
}

func TestPersistedInvalidPolicyBlocksNotClamps(t *testing.T) {
	f := newRfx(t)
	// Simulate a historical row that predates the bounds (constraint NOT VALID
	// only covers new writes, so drop it to plant legacy data).
	for _, c := range []string{"retention_policies_retention_bounds", "retention_policies_grace_bounds"} {
		if _, err := f.rs.DB.Exec(f.ctx(), `ALTER TABLE retention_policies DROP CONSTRAINT `+c); err != nil {
			t.Fatal(err)
		}
	}
	f.seedTurn("T-LEG", f.p1, f.m1, f.u["alice"])
	f.sweepAs("carol")
	for _, set := range []string{
		`retention_seconds=9223372036854775807`,
		`grace_seconds=9223372036854775807`,
	} {
		if _, err := f.rs.DB.Exec(f.ctx(), `UPDATE retention_policies SET retention_seconds=1, grace_seconds=0`); err != nil {
			t.Fatal(err)
		}
		if _, err := f.rs.DB.Exec(f.ctx(), `UPDATE retention_policies SET `+set); err != nil {
			t.Fatal(err)
		}
		if _, err := f.rs.Policy(f.ctx(), f.tenant); !errors.Is(err, records.ErrInvalidObligation) {
			t.Errorf("%s: Policy err=%v, want ErrInvalidObligation (no clamp to default)", set, err)
		}
		if _, err := f.svc.Sweep(f.ctx(), f.principal("carol")); !errors.Is(err, records.ErrInvalidObligation) {
			t.Errorf("%s: Sweep err=%v, want ErrInvalidObligation", set, err)
		}
		if _, err := f.rs.BeginPurge(f.ctx(), f.principal("erin"), f.turnID("T-LEG"), nil); !errors.Is(err, records.ErrInvalidObligation) {
			t.Errorf("%s: BeginPurge err=%v, want ErrInvalidObligation", set, err)
		}
	}
}

func TestCatalogTurnRefusesUnrepresentableExpiry(t *testing.T) {
	f := newRfx(t)
	id := evidence.NewUUID()
	turn := evidence.TurnIdentity{TenantID: f.tenant, ProjectID: f.p1, MatterID: f.m1,
		CustodianID: f.u["alice"], TurnID: id, RecordedAt: time.Now().UTC()}
	// Direct call with an out-of-bounds policy must error, never wrap.
	err := f.rs.CatalogTurn(f.ctx(), f.tenant, turn, records.SweepPolicy{RetentionSeconds: 1 << 62})
	if !errors.Is(err, records.ErrPolicyBounds) {
		t.Fatalf("overflowing retention: %v", err)
	}
	// Maximum retention on a recorded_at near the timestamp ceiling.
	turn.RecordedAt = time.Date(294000, 1, 1, 0, 0, 0, 0, time.UTC)
	err = f.rs.CatalogTurn(f.ctx(), f.tenant, turn, records.SweepPolicy{RetentionSeconds: records.MaxRetentionSeconds})
	if !errors.Is(err, records.ErrPolicyBounds) {
		t.Fatalf("expiry beyond representable range: %v", err)
	}
	var n int
	_ = f.rs.DB.QueryRow(f.ctx(), `SELECT count(*) FROM retention_items WHERE turn_id=$1`, id).Scan(&n)
	if n != 0 {
		t.Fatal("catalog row written for refused expiry")
	}
}

// A materialized expiry that is ambiguous (not after recorded_at) blocks
// disposition and is never rewritten.
func TestAmbiguousMaterializedExpiryBlocksDisposition(t *testing.T) {
	f := newRfx(t)
	f.seedTurn("T-AMB", f.p1, f.m1, f.u["alice"])
	f.sweepAs("carol")
	if _, err := f.rs.DB.Exec(f.ctx(), `ALTER TABLE retention_items DROP CONSTRAINT retention_items_expiry_sane`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.rs.DB.Exec(f.ctx(), `UPDATE retention_items SET state='active', retention_expires_at=recorded_at - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Sweep(f.ctx(), f.principal("carol")); !errors.Is(err, records.ErrInvalidObligation) {
		t.Fatalf("Sweep over ambiguous expiry: %v", err)
	}
	var st string
	_ = f.rs.DB.QueryRow(f.ctx(), `SELECT state FROM retention_items`).Scan(&st)
	if st != "active" {
		t.Fatalf("state advanced to %s", st)
	}
}

// Catalog expiry is monotonic: a later, shorter policy never shortens an
// already-materialized obligation.
func TestExpiryMonotonicUnderPolicyChange(t *testing.T) {
	f := newRfx(t)
	carol := f.principal("carol")
	if err := f.rs.SetPolicy(f.ctx(), carol, 3600*24*365, 0); err != nil {
		t.Fatal(err)
	}
	id := evidence.NewUUID()
	turn := evidence.TurnIdentity{TenantID: f.tenant, ProjectID: f.p1, MatterID: f.m1,
		CustodianID: f.u["alice"], TurnID: id, RecordedAt: time.Now().UTC().Truncate(time.Second)}
	long := records.SweepPolicy{RetentionSeconds: 3600 * 24 * 365}
	if err := f.rs.CatalogTurn(f.ctx(), f.tenant, turn, long); err != nil {
		t.Fatal(err)
	}
	if err := f.rs.CatalogTurn(f.ctx(), f.tenant, turn, records.SweepPolicy{RetentionSeconds: 1}); err != nil {
		t.Fatal(err)
	}
	var d time.Duration
	if err := f.rs.DB.QueryRow(f.ctx(), `SELECT retention_expires_at - recorded_at FROM retention_items WHERE turn_id=$1`, id).Scan(&d); err != nil {
		t.Fatal(err)
	}
	if d != 365*24*time.Hour {
		t.Fatalf("materialized expiry shortened to %v", d)
	}
}
