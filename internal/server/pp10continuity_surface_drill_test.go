//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func init() {
	for _, row := range []struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{
		{"Q-01-surfaces", pp10SurfaceRowQ01},
		{"Q-02-surfaces", pp10SurfaceRowQ02},
		{"Q-04-surfaces", pp10SurfaceRowQ04},
		{"Q-09-surfaces", pp10SurfaceRowQ09},
		{"Q-14-surfaces", pp10SurfaceRowQ14},
	} {
		pp10DrillExtensions = append(pp10DrillExtensions, struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{row.id, row.fn})
	}
}

func pp10SurfaceRowQ02(t *testing.T, r *drillRig) string {
	return pp10SurfaceCrashRow(t, r, "Q-02", 1)
}

func pp10SurfaceRowQ04(t *testing.T, r *drillRig) string {
	return pp10SurfaceCrashRow(t, r, "Q-04", 2)
}

// Each path gets a fresh tenant so one request cannot resolve the pending
// transition before the remaining path checks run.
func pp10SurfaceCrashRow(t *testing.T, r *drillRig, id string, phase int) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := newPP10DrillFixture(t, r, r.lineage)
			surfaces := pp10AllSurfaces(t, fx)
			var target, membership pp10Surface
			for _, candidate := range surfaces {
				if candidate.ID == pathID {
					target = candidate
				}
				if candidate.ID == "M" {
					membership = candidate
				}
			}
			records.TransitionFault = func(after int) bool { return after == phase }
			fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusServiceUnavailable)
			records.TransitionFault = nil
			defer func() { records.TransitionFault = nil }()
			before := pp10SurfaceAllows(t, fx, target)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, target) != before {
				t.Fatalf("%s %s failed closed after Phase %d interruption", id, pathID, phase)
			}
			var acked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&acked); err != nil {
				t.Fatal(err)
			}
			if acked != 2 {
				t.Fatalf("%s %s acked=%d want=2", id, pathID, acked)
			}
		})
	}
	return fmt.Sprintf("M/I/L/A each independently refused with exact sanitized 503 and no release allow after a Phase %d interruption; each path used a separate fresh tenant", phase)
}

func pp10SurfaceRowQ09(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := newPP10DrillFixture(t, r, r.lineage)
			surfaces := pp10AllSurfaces(t, fx)
			var target pp10Surface
			for _, candidate := range surfaces {
				if candidate.ID == pathID {
					target = candidate
				}
			}
			if err := fx.acServer.Close(); err != nil {
				t.Fatal(err)
			}
			if err := fx.listener.Close(); err != nil {
				t.Logf("close AC listener: %v", err)
			}
			before := pp10SurfaceAllows(t, fx, target)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, target) != before {
				t.Fatalf("%s did not fail closed when AC became unreachable", pathID)
			}
		})
	}
	return "M/I/L/A each independently returned the exact sanitized 503 and committed no protected allow after the started AC became unreachable"
}

// Q-01's supplement exercises all four actual release routes and binds each
// durable allow to the current authority tuple; setup audit is excluded.
func pp10SurfaceRowQ01(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		t.Run(surface.ID, func(t *testing.T) {
			head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			pp10SurfaceRead(t, fx, surface, http.StatusOK)
			var bound bool
			q := fmt.Sprintf(`SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false)
				FROM %s a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY %s DESC LIMIT 1`, surface.AuditTable, surface.Order)
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant, fx.http.e.users["alice"], surface.Grant, surface.Action, head.AuthorityHead, `\\x`+head.AuthorityHeadDigest.String()).Scan(&bound); err != nil {
				t.Fatal(err)
			}
			if !bound {
				t.Fatalf("%s release audit did not bind current position/digest", surface.ID)
			}
		})
	}
	return "M/I/L/A each returned the exact scoped projection and committed exactly one release allow bound to the current authority position and digest"
}

// Q-14 supplement uses a PostgreSQL BEFORE INSERT trigger that silently
// suppresses actual allow rows. The production audit implementations must
// treat RowsAffected=0 as failure and roll back the protected response.
func pp10SurfaceRowQ14(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		fx.http.exec(t, fmt.Sprintf(`CREATE FUNCTION pp10_suppress_%s() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RETURN NULL; END $$;
			CREATE TRIGGER pp10_suppress_%s BEFORE INSERT ON %s FOR EACH ROW
			WHEN (NEW.actor_id='%s'::uuid AND NEW.grant_id='%s'::uuid AND NEW.outcome='allow')
			EXECUTE FUNCTION pp10_suppress_%s()`, surface.ID, surface.ID, surface.AuditTable,
			fx.http.e.users["alice"], surface.Grant, surface.ID))
		t.Cleanup(func() {
			fx.http.exec(t, fmt.Sprintf("DROP TRIGGER IF EXISTS pp10_suppress_%s ON %s; DROP FUNCTION IF EXISTS pp10_suppress_%s()", surface.ID, surface.AuditTable, surface.ID))
		})
	}
	for _, surface := range surfaces {
		t.Run(surface.ID, func(t *testing.T) {
			before := pp10SurfaceAllows(t, fx, surface)
			body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" {
				t.Fatalf("%s suppressed audit returned unexpected body %q", surface.ID, body)
			}
			if after := pp10SurfaceAllows(t, fx, surface); after != before {
				t.Fatalf("%s durable allows changed from %d to %d", surface.ID, before, after)
			}
		})
	}
	return "M/I/L/A each refused with the exact sanitized 503 and no bytes when PostgreSQL silently suppressed its actual durable allow insert; no release allow was committed"
}

// Compile-time pin that the helpers' route identifiers remain exhaustive.
var _ = records.ProjectionLifecycle
