//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func pp10SeedPreservationWitness(t *testing.T, fx *pp10ContinuityFixture) {
	t.Helper()
	f := fx.http
	// Populate the policy, scope, catalog item and exact-version claim even if
	// the synthetic surface fixture did not create them. All setup precedes
	// the baseline and write witness.
	f.exec(t, `INSERT INTO retention_policies(tenant_id,retention_seconds) VALUES($1,86400) ON CONFLICT DO NOTHING`, f.e.tenant)
	f.exec(t, `INSERT INTO hold_custodians(hold_id,tenant_id,custodian_id)
        SELECT id,tenant_id,$2 FROM holds WHERE tenant_id=$1 LIMIT 1 ON CONFLICT DO NOTHING`, f.e.tenant, f.e.users["alice"])
	f.exec(t, `INSERT INTO hold_version_claims(tenant_id,hold_id,key,version,state)
        SELECT tenant_id,id,'q16-fixture','v1','protected' FROM holds WHERE tenant_id=$1 LIMIT 1 ON CONFLICT DO NOTHING`, f.e.tenant)
	f.exec(t, `INSERT INTO retention_items(tenant_id,turn_id,matter_id,project_id,custodian_id,recorded_at,retention_expires_at)
        VALUES($1,$2,$3,$4,$5,now(),now()+interval '1 day') ON CONFLICT DO NOTHING`, f.e.tenant, f.fixture.turn.TurnID, f.matter, f.e.p1, f.e.users["alice"])
}

func pp10NewPreservationWitness(t *testing.T, fx *pp10ContinuityFixture) func(string) {
	t.Helper()
	f := fx.http
	before := pp10PreservationSnapshot(t, fx)
	var rows [][]json.RawMessage
	if err := json.Unmarshal([]byte(before), &rows); err != nil {
		t.Fatal(err)
	}
	families := map[string]bool{"holds": false, "epochs": false, "fence": false, "claims": false, "items": false, "duties": false, "custodians": false, "policies": false}
	for _, row := range rows {
		if len(row) != 2 {
			t.Fatalf("invalid preservation row: %s", row)
		}
		var name string
		if err := json.Unmarshal(row[0], &name); err != nil {
			t.Fatal(err)
		}
		if _, ok := families[name]; !ok {
			t.Fatalf("unexpected preservation family %q", name)
		}
		families[name] = true
	}
	for name, present := range families {
		if !present {
			t.Fatalf("empty preservation family %s", name)
		}
	}

	// A nontransactional sequence records even writes subsequently rolled back,
	// including no-op statements. This witnesses database preservation writes,
	// not operations on an external storage backend.
	f.exec(t, `CREATE SEQUENCE pp10_preservation_write_witness;
        CREATE FUNCTION pp10_preservation_write_witness_fn() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
        BEGIN PERFORM nextval('pp10_preservation_write_witness'); RETURN NULL; END $$`)
	for _, table := range []string{"holds", "matter_hold_epochs", "tenant_protection", "hold_version_claims", "retention_items", "synthetic_preserve_duties", "hold_custodians", "retention_policies"} {
		f.exec(t, fmt.Sprintf(`CREATE TRIGGER pp10_preservation_write_witness BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION pp10_preservation_write_witness_fn()`, table))
	}
	// Owner-only fixture mutations are positive observation controls, not
	// recovery behavior. Each changes a matching row in one family, observes
	// that family's projection inside the transaction and its witness outside
	// transactional rollback, then restores the exact baseline before proceeding.
	controls := []struct{ family, table, mutation string }{
		{"holds", "holds", `UPDATE holds SET reason=reason || ' q16-control' WHERE tenant_id=$1`},
		{"epochs", "matter_hold_epochs", `UPDATE matter_hold_epochs SET epoch=epoch+1 WHERE tenant_id=$1`},
		{"fence", "tenant_protection", `UPDATE tenant_protection SET protection_epoch=protection_epoch+1 WHERE tenant_id=$1`},
		{"claims", "hold_version_claims", `UPDATE hold_version_claims SET state=CASE WHEN state='pending' THEN 'protected' ELSE 'pending' END WHERE tenant_id=$1`},
		{"items", "retention_items", `UPDATE retention_items SET retention_expires_at=retention_expires_at+interval '1 second' WHERE tenant_id=$1`},
		{"duties", "synthetic_preserve_duties", `UPDATE synthetic_preserve_duties SET active=NOT active WHERE tenant_id=$1`},
		{"custodians", "hold_custodians", `DELETE FROM hold_custodians WHERE tenant_id=$1`},
		{"policies", "retention_policies", `UPDATE retention_policies SET retention_seconds=retention_seconds+1 WHERE tenant_id=$1`},
	}
	for _, control := range controls {
		f.exec(t, `ALTER SEQUENCE pp10_preservation_write_witness RESTART WITH 1`)
		var resetCalled bool
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT is_called FROM pp10_preservation_write_witness`).Scan(&resetCalled); err != nil || resetCalled {
			t.Fatalf("%s witness reset failed: called=%t err=%v", control.family, resetCalled, err)
		}
		tx, err := f.e.st.DB.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Explicit rollback below checks the success path; this safety net also
		// runs before testdb's pool cleanup after Fatal or context cancellation.
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(ctx)
		}()
		projection := fmt.Sprintf(`SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x))::text,'[]') FROM %s x WHERE tenant_id=$1`, control.table)
		var prior, changed string
		if err := tx.QueryRow(f.ctx, projection, f.e.tenant).Scan(&prior); err != nil {
			t.Fatal(err)
		}
		result, err := tx.Exec(f.ctx, control.mutation, f.e.tenant)
		if err != nil || result.RowsAffected() == 0 {
			t.Fatalf("%s control did not mutate a matching row: result=%v err=%v", control.family, result, err)
		}
		if err := tx.QueryRow(f.ctx, projection, f.e.tenant).Scan(&changed); err != nil || prior == changed || prior == "[]" {
			t.Fatalf("%s control projection unchanged or empty: before=%s after=%s err=%v", control.family, prior, changed, err)
		}
		var called bool
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT is_called FROM pp10_preservation_write_witness`).Scan(&called); err != nil || !called {
			t.Fatalf("%s witness did not fire: called=%t err=%v", control.family, called, err)
		}
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
		if got := pp10PreservationSnapshot(t, fx); got != before {
			t.Fatalf("%s rollback changed baseline\nbefore=%s\nafter=%s", control.family, before, got)
		}
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT is_called FROM pp10_preservation_write_witness`).Scan(&called); err != nil || !called {
			t.Fatalf("%s witness did not survive rollback: called=%t err=%v", control.family, called, err)
		}
		t.Logf("Q-16 %s: matching changed projection witnessed and rolled back", control.family)
	}
	f.exec(t, `ALTER SEQUENCE pp10_preservation_write_witness RESTART WITH 1`)
	return func(phase string) {
		t.Helper()
		if got := pp10PreservationSnapshot(t, fx); got != before {
			t.Fatalf("%s changed preservation rows\nbefore=%s\nafter=%s", phase, before, got)
		}
		var called bool
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT is_called FROM pp10_preservation_write_witness`).Scan(&called); err != nil {
			t.Fatal(err)
		}
		if called {
			t.Fatalf("%s issued a preservation write", phase)
		}
	}
}
