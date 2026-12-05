//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// Focused C8 regression only. The protocol fixture's drain declaration is not
// physical D-15 qualification; the separately reviewed real drill proves that.
func TestPP10MissingCompletionAuditKeepsClosed(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	grant := f.grant(t, f.propose(t))
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, err := svc.Admission(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Drain(f.ctx, f.e.tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true, Evidence: json.RawMessage(`{"fixture_assumption":"protocol-only-not-physical-proof"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CaptureAndFence(f.ctx, f.e.tenant, id, gen); err != nil {
		t.Fatal(err)
	}
	if err := svc.Attest(f.ctx, f.e.tenant, id, gen); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(f.ctx, f.e.tenant, id, gen); err != nil {
		t.Fatal(err)
	}
	f.call(t, "alice", http.MethodGet, membershipReadPath(f.e.p1, grant.ID), "", 200)
	f.exec(t, `ALTER TABLE synthetic_recovery_audit DISABLE TRIGGER recovery_audit_immutable`)
	f.exec(t, `DELETE FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, f.e.tenant)
	f.exec(t, `ALTER TABLE synthetic_recovery_audit ENABLE TRIGGER recovery_audit_immutable`)
	body := f.call(t, "alice", http.MethodGet, membershipReadPath(f.e.p1, grant.ID), "", 503)
	if body != "{\"error\":\"unavailable\"}\n" {
		t.Fatal("missing completion audit refusal not sanitized")
	}
}
