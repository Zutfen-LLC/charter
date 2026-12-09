//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import "testing"

// These are deliberate fixture-local mutations of the observation boundary,
// not manufactured completion receipts or positive recovery evidence.
func TestPP10Q30ImageStateDetectsDurableMutations(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	target := fx.http.e.users["frank"]
	mutations := []struct {
		name string
		sql  string
		args []any
	}{
		{"identity-audit", `INSERT INTO audit_log(tenant_id,action) VALUES($1,'pp10-observer-negative-control')`, []any{fx.http.e.tenant}},
		{"recovery-audit", `INSERT INTO synthetic_recovery_audit(tenant_id,action,outcome) VALUES($1,'refusal','unknown')`, []any{fx.http.e.tenant}},
		{"recovery-step", `INSERT INTO synthetic_recovery_steps(tenant_id,recovery_id,step_id,step_index,prepare_digest,after_digest) VALUES($1,'pp10-observer-negative-control','probe',0,$2,$2)`, []any{fx.http.e.tenant, make([]byte, 32)}},
		{"audit-sequence-only", `SELECT nextval('audit_log_id_seq')`, nil},
		{"new-durable-relation", `CREATE TABLE q30_observer_probe (id integer PRIMARY KEY, value text NOT NULL); INSERT INTO q30_observer_probe VALUES(1,'negative-control')`, nil},
		{"non-target-user", `UPDATE users SET disabled_at=clock_timestamp(),protected_membership_epoch=protected_membership_epoch+1 WHERE tenant_id=$1 AND id=$2`, []any{fx.http.e.tenant, fx.http.e.users["bob"]}},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			before := pp10Q30ImageState(t, fx, target)
			if pp10Q30ImageState(t, fx, target) != before {
				t.Fatal("durable snapshot observation itself changed state")
			}
			result, err := fx.http.e.st.DB.Exec(fx.http.ctx, mutation.sql, mutation.args...)
			if err != nil {
				t.Fatal(err)
			}
			if result.RowsAffected() != 1 {
				t.Fatalf("mutation did not affect exactly one fixture row: %d", result.RowsAffected())
			}
			if pp10Q30ImageState(t, fx, target) == before {
				t.Fatalf("durable snapshot missed %s mutation", mutation.name)
			}
		})
	}
}
