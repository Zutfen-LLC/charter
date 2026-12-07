//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
)

func TestPP10A11ReadApprovalRestartIdentity(t *testing.T) {
	for _, phase := range []int{1, 2} {
		t.Run(fmt.Sprintf("phase-%d", phase), func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			req := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 60)
			path, body := readApprovePath(req)
			fx.http.call(t, "dave", http.MethodPost, path, body, http.StatusNotFound)
			var deniedGrants int
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND request_id=$2`, fx.http.e.tenant, req.ID).Scan(&deniedGrants); err != nil || deniedGrants != 0 {
				t.Fatalf("denied approval created grant: count=%d err=%v", deniedGrants, err)
			}
			records.TransitionFault = func(p int) bool { return p == phase }
			t.Cleanup(func() { records.TransitionFault = nil })
			fx.http.call(t, "erin", http.MethodPost, path, body, http.StatusServiceUnavailable)
			records.TransitionFault = nil
			var actual, pending string
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT g.id::text, coalesce(p.grant_id::text,'') FROM synthetic_read_grants g JOIN synthetic_authority_pending p ON p.tenant_id=g.tenant_id WHERE g.tenant_id=$1 AND g.request_id=$2`, fx.http.e.tenant, req.ID).Scan(&actual, &pending); err != nil {
				t.Fatal(err)
			}
			if pending != actual {
				t.Fatalf("pending approval identity differs from committed grant")
			}
			gate := records.NewAuthorityGate(fx.serving)
			if err := gate.Startup(fx.http.ctx); err != nil {
				t.Fatal(err)
			}
			inspection, err := records.NewGatedSyntheticInspectionStore(fx.http.ctx, fx.http.service, fx.http.fixture.readback, gate)
			if err != nil {
				t.Fatal(err)
			}
			inspection.ResolveOutstanding(fx.http.ctx, fx.http.e.tenant)
			chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, r := range chain {
				if r.Kind == authority.KindApprove {
					var tr authority.TransitionPayload
					if json.Unmarshal(r.Payload, &tr) == nil && tr.GrantTable == "synthetic_read_grants" && tr.GrantID == actual {
						count++
					}
				}
			}
			if count != 1 {
				t.Fatalf("matching approval count=%d", count)
			}
			var pendingCount int
			if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&pendingCount); err != nil || pendingCount != 0 {
				t.Fatalf("pending count=%d err=%v", pendingCount, err)
			}
			got := readApprove(t, fx.http, "erin", req)
			if got.ID != actual {
				t.Fatal("authorized exact retry changed grant")
			}
		})
	}
}
