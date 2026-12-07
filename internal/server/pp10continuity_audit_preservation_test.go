//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

// Native synthetic evidence for the insert-failure branch only, not Q-16 as a whole.
func TestPP10PreservationAuditInsertFailure(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	pp10SeedPreservationWitness(t, fx)
	check := pp10NewPreservationWitness(t, fx)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	// One isolated sequence is reset before each request. Unlike a table row,
	// its increment survives the faulting transaction's rollback.
	fx.http.exec(t, `CREATE SEQUENCE pp10_audit_insert_fault_witness`)
	for _, surface := range surfaces {
		surface := surface
		t.Run(surface.ID, func(t *testing.T) {
			pp10SurfaceRead(t, fx, surface, http.StatusOK)
			check("positive " + surface.ID)
			pp10AssertUnchangedAuthorityHead(t, fx, head)
			if !t.Run("fault", func(t *testing.T) {
				pp10RequireGateState(t, fx, records.GateOpenCurrent)
				pp10InstallAuditFault(t, fx, surface, "insert")
				// Instrument the existing fixture fault itself, keeping its raise and
				// trigger predicate. SECURITY DEFINER only permits this fixture-local
				// sequence to be incremented by the serving role.
				fn := "pp10_" + surface.ID + "_insert_fn"
				fx.http.exec(t, fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $body$ BEGIN PERFORM nextval('pp10_audit_insert_fault_witness'); RAISE EXCEPTION 'fixture audit fault'; END $body$`, fn))
				fx.http.exec(t, `ALTER SEQUENCE pp10_audit_insert_fault_witness RESTART WITH 1`)
				var called bool
				if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT is_called FROM pp10_audit_insert_fault_witness`).Scan(&called); err != nil || called {
					t.Fatalf("fault witness reset: called=%t err=%v", called, err)
				}
				allows := pp10SurfaceAllows(t, fx, surface)
				rows := pp10SurfaceAuditRows(t, fx, surface)
				body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
				if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, surface) != allows || pp10SurfaceAuditRows(t, fx, surface) != rows {
					t.Fatal("insert fault did not fail closed without scoped audit rows")
				}
				var count int64
				if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT last_value,is_called FROM pp10_audit_insert_fault_witness`).Scan(&count, &called); err != nil || !called || count != 1 {
					t.Fatalf("%s designated insert fault witness: count=%d called=%t err=%v", surface.ID, count, called, err)
				}
				t.Logf("%s designated allow-audit insert fault fired exactly once", surface.ID)
				pp10RequireGateState(t, fx, records.GateOpenCurrent)
				check("fault " + surface.ID)
				pp10AssertUnchangedAuthorityHead(t, fx, head)
			}) {
				t.Fatal("fault subtest failed")
			}
			// The nested subtest cleanup drops the fault before this exact read.
			pp10SurfaceRead(t, fx, surface, http.StatusOK)
			check("restored " + surface.ID)
			pp10AssertUnchangedAuthorityHead(t, fx, head)
		})
	}
}
