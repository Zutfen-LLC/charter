//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
    "context"
    "encoding/json"
    "testing"

    "github.com/Zutfen-LLC/charter/internal/authority"
    "github.com/Zutfen-LLC/charter/internal/records"
    "github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10A11RealReadApprovalOmissionIdentity(t *testing.T) {
    fx := newPP10ContinuityFixture(t)
    surfaces := pp10AllSurfaces(t, fx)
    req := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 60)
    position, acked, digest, root := pp10ImageMarkers(t, fx)
    omitted := readApprove(t, fx.http, "erin", req)
    pp10RestoreGrantAndCursor(t, fx, "", "", position, acked, digest, root)
    tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
    if err != nil { t.Fatal(err) }
    defer tx.Rollback(context.Background())
    if _, err = tx.Exec(fx.http.ctx, `SET LOCAL session_replication_role='replica'`); err != nil { t.Fatal(err) }
    tag, err := tx.Exec(fx.http.ctx, `DELETE FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, omitted.ID)
    if err != nil || tag.RowsAffected() != 1 { t.Fatalf("restore grant: %v rows=%d", err, tag.RowsAffected()) }
    if err = tx.Commit(fx.http.ctx); err != nil { t.Fatal(err) }
    svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
    if len(cap.Gap) != 1 || cap.Gap[0].Kind != authority.KindApprove { t.Fatalf("unexpected gap") }
    var transition authority.TransitionPayload
    if err = json.Unmarshal(cap.Gap[0].Payload, &transition); err != nil { t.Fatal(err) }
    var applied map[string]json.RawMessage
    if err = json.Unmarshal(transition.Applied, &applied); err != nil { t.Fatal(err) }
    _, id := applied["id"]
    _, grantID := applied["grant_id"]
    t.Logf("producer shape: top-level grant ID empty=%t; applied id present=%t; applied grant_id present=%t", transition.GrantID == "", id, grantID)
    before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
    if err != nil { t.Fatal(err) }
    step := recovery.StepPlan{ID:"a11-real-read-omission", Index:0, Operation:"no_op", BeforeDigest:before, AfterDigest:before, Affected:replayJSON(t, recovery.NoOpSource{SourcePosition:cap.Gap[0].Position, SourceDigest:cap.Gap[0].Digest, GrantTable:"synthetic_read_grants", GrantID:omitted.ID}), Rationale:"omitted_approval"}
    if err = svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil { t.Fatalf("omission: %v", err) }
    pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
}
