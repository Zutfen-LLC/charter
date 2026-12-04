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
			fx := pp10SupplementFixture(t, r)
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
			var beforeHead, beforePosition, beforeAcked uint64
			h, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			beforeHead = h.AuthorityHead
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&beforePosition, &beforeAcked); err != nil {
				t.Fatal(err)
			}
			records.TransitionFault = func(after int) bool { return after == phase }
			fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusServiceUnavailable)
			records.TransitionFault = nil
			defer func() { records.TransitionFault = nil }()
			afterHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var afterPosition, afterAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&afterPosition, &afterAcked); err != nil {
				t.Fatal(err)
			}
			wantHead, wantPosition, wantAcked := beforeHead, beforePosition+1, beforeAcked
			if phase == 2 {
				wantHead = beforeHead + 1
			}
			if afterHead.AuthorityHead != wantHead || afterPosition != wantPosition || afterAcked != wantAcked {
				t.Fatalf("%s pre-release head/position/acked=%d/%d/%d want=%d/%d/%d", id, afterHead.AuthorityHead, afterPosition, afterAcked, wantHead, wantPosition, wantAcked)
			}
			before := pp10SurfaceAllows(t, fx, target)
			body := pp10SurfaceRead(t, fx, target, http.StatusServiceUnavailable)
			if body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, target) != before {
				t.Fatalf("%s %s failed closed after Phase %d interruption", id, pathID, phase)
			}
			resolvedHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			var resolvedPosition, resolvedAcked uint64
			if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&resolvedPosition, &resolvedAcked); err != nil {
				t.Fatal(err)
			}
			if resolvedHead.AuthorityHead != resolvedPosition || resolvedPosition != resolvedAcked {
				t.Fatalf("%s %s refusal left head/position/acked=%d/%d/%d", id, pathID, resolvedHead.AuthorityHead, resolvedPosition, resolvedAcked)
			}
		})
	}
	return fmt.Sprintf("M/I/L/A each independently refused with exact sanitized 503 and no release allow after a Phase %d interruption; each path used a separate fresh tenant", phase)
}

func pp10SurfaceRowQ09(t *testing.T, r *drillRig) string {
	for _, pathID := range []string{"M", "I", "L", "A"} {
		t.Run(pathID, func(t *testing.T) {
			fx := pp10SupplementFixture(t, r)
			surfaces := pp10AllSurfaces(t, fx)
			var target pp10Surface
			for _, candidate := range surfaces {
				if candidate.ID == pathID {
					target = candidate
				}
			}
			if r == nil {
				if err := fx.acServer.Close(); err != nil {
					t.Fatal(err)
				}
				if err := fx.listener.Close(); err != nil {
					t.Logf("close AC listener: %v", err)
				}
			} else {
				drillSignal(t, r, "partition", "")
				drillWait(t, r, "partition")
				t.Cleanup(func() {
					drillSignal(t, r, "reunite", "")
					drillWait(t, r, "reunite")
				})
			}
			gate := records.NewAuthorityGate(fx.serving)
			if h, err := NewSyntheticProtectedReadsGated(fx.http.ctx, fx.http.e.auth.Verifier, fx.http.identity, fx.http.service, fx.http.fixture.readback, gate); h != nil || err == nil {
				t.Fatal("startup composition accepted an unreachable AC")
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
	fx := pp10SupplementFixture(t, r)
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
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, q, fx.http.e.tenant, fx.http.e.users["alice"], surface.Grant, surface.Action, head.AuthorityHead, "\\x"+head.AuthorityHeadDigest.String()).Scan(&bound); err != nil {
				t.Fatal(err)
			}
			if !bound {
				t.Fatalf("%s release audit did not bind current position/digest", surface.ID)
			}
		})
	}
	return "M/I/L/A each returned the exact scoped projection and committed exactly one release allow bound to the current authority position and digest"
}

// Q-14 injects actual PostgreSQL insert, deferred commit, and silent
// suppression faults against every release ledger.
func pp10SurfaceRowQ14(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		for _, mode := range []string{"insert", "commit", "suppressed"} {
			surface, mode := surface, mode
			t.Run(surface.ID+"/"+mode, func(t *testing.T) {
				pp10InstallAuditFault(t, fx, surface, mode)
				before := pp10SurfaceAllows(t, fx, surface)
				body := pp10SurfaceRead(t, fx, surface, http.StatusServiceUnavailable)
				if body != "{\"error\":\"unavailable\"}\n" {
					t.Fatalf("%s %s fault returned unexpected body %q", surface.ID, mode, body)
				}
				if after := pp10SurfaceAllows(t, fx, surface); after != before {
					t.Fatalf("%s %s fault committed allow delta: %d -> %d", surface.ID, mode, before, after)
				}
			})
		}
	}
	return "M/I/L/A each returned exact sanitized 503 with no protected bytes and no durable allow for actual insert error, deferred commit error, and silent database suppression"
}

func pp10InstallAuditFault(t *testing.T, fx *pp10ContinuityFixture, surface pp10Surface, mode string) {
	t.Helper()
	name := "pp10_" + surface.ID + "_" + mode
	fn := name + "_fn"
	body := "BEGIN RAISE EXCEPTION 'fixture audit fault'; END"
	if mode == "suppressed" {
		body = "BEGIN RETURN NULL; END"
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $body$ %s $body$", fn, body)); err != nil {
		t.Fatal(err)
	}
	ddl := fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON %s FOR EACH ROW WHEN (NEW.actor_id='%s'::uuid AND NEW.grant_id='%s'::uuid AND NEW.outcome='allow') EXECUTE FUNCTION %s()`, name, surface.AuditTable, fx.http.e.users["alice"], surface.Grant, fn)
	if mode == "commit" {
		ddl = fmt.Sprintf(`CREATE CONSTRAINT TRIGGER %s AFTER INSERT ON %s DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.actor_id='%s'::uuid AND NEW.grant_id='%s'::uuid AND NEW.outcome='allow') EXECUTE FUNCTION %s()`, name, surface.AuditTable, fx.http.e.users["alice"], surface.Grant, fn)
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, ddl); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s", name, surface.AuditTable))
		_, _ = fx.http.e.st.DB.Exec(fx.http.ctx, fmt.Sprintf("DROP FUNCTION IF EXISTS %s()", fn))
	})
}

func TestPP10SurfaceSupplementsLocal(t *testing.T) {
	for _, scenario := range []struct {
		name string
		run  func(*testing.T, *drillRig) string
	}{
		{"Q-01", pp10SurfaceRowQ01},
		{"Q-02", pp10SurfaceRowQ02},
		{"Q-04", pp10SurfaceRowQ04},
		{"Q-09", pp10SurfaceRowQ09},
		{"Q-14", pp10SurfaceRowQ14},
	} {
		scenario := scenario
		t.Run(scenario.name, func(t *testing.T) { scenario.run(t, nil) })
	}
}

func pp10SupplementFixture(t *testing.T, r *drillRig) *pp10ContinuityFixture {
	t.Helper()
	if r == nil {
		return newPP10ContinuityFixture(t)
	}
	return newPP10DrillFixture(t, r, r.lineage)
}

// Compile-time pin that the helpers' route identifiers remain exhaustive.
var _ = records.ProjectionLifecycle
