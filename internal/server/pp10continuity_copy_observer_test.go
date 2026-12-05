//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"errors"
	"net/http"
	"os"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5/pgconn"
)

// One owned database exercises role/pool composition, not physical copy or
// rollback independence. The physical A/B row contracts remain unqualified.
func TestPP10CopyOwnerObserverIsolation(t *testing.T) {
	base := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, base)
	lineageDrillSurfaces(t, base, surfaces, http.StatusOK)
	rig := &drillRig{acURL: "http://ac", copyURL: os.Getenv("CHARTER_TEST_DATABASE_URL"), genesis: base.genesis, vk: base.vk, transport: authority.UnixTransport(base.listener.Addr().String())}
	key, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	copy := lineageDrillCopy(t, rig, base, key)
	t.Cleanup(func() { lineageDrillCloseCopy(copy) })
	before := lineageDrillAllowSnapshot(t, copy, surfaces)
	for _, surface := range surfaces {
		if before[surface.ID] != 1 {
			t.Fatalf("copy observation lacks actual source allow for %s", surface.ID)
		}
	}
	lineageDrillAssertAllowBindings(t, copy, surfaces)
	var owner, serving, identity, guarded string
	if err := copy.http.e.st.DB.QueryRow(copy.http.ctx, `SELECT current_user`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if err := copy.http.records.QueryRow(copy.http.ctx, `SELECT current_user`).Scan(&serving); err != nil {
		t.Fatal(err)
	}
	if err := copy.http.identity.QueryRow(copy.http.ctx, `SELECT current_user`).Scan(&identity); err != nil {
		t.Fatal(err)
	}
	if err := copy.guarded.QueryRow(copy.http.ctx, `SELECT current_user`).Scan(&guarded); err != nil {
		t.Fatal(err)
	}
	if owner == serving || owner == identity || owner == guarded || serving == identity || serving == guarded || identity == guarded {
		t.Fatal("copy observer/runtime credential classes are not distinct")
	}
	var ignored int
	err = copy.http.records.QueryRow(copy.http.ctx, `SELECT count(*) FROM synthetic_membership_audit`).Scan(&ignored)
	var permission *pgconn.PgError
	if !errors.As(err, &permission) || permission.Code != "42501" {
		t.Fatalf("restricted serving audit read did not retain permission refusal: %v", err)
	}
	lineageDrillCloseCopy(copy)
	if copy.http.e.st.DB.Stat().TotalConns() != 0 || copy.http.records.Stat().TotalConns() != 0 || copy.http.identity.Stat().TotalConns() != 0 || copy.guarded.Stat().TotalConns() != 0 {
		t.Fatal("explicit copy close left a fixture pool connected")
	}
	if err := base.http.e.st.DB.Ping(base.http.ctx); err != nil {
		t.Fatalf("copy close affected source owner pool: %v", err)
	}
}
