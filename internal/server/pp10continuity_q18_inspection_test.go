//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

// This is a logical, fixture-local restore, not physical rollback or restart.
// It snapshots the entire affected tenant's request, cursor, pending and
// inspection audit tables, and independently checks the governing digest.
func TestPP10Q18InspectionRedrive(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	var s pp10Surface
	for _, candidate := range pp10AllSurfaces(t, fx) {
		if candidate.ID == "I" {
			s = candidate
		}
	}
	if s.Grant == "" {
		t.Fatal("missing inspection fixture")
	}
	pp10SurfaceRead(t, fx, s, http.StatusOK)
	ctx, db, tenant := fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant
	var requestID string
	if err := db.QueryRow(ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, tenant, s.Grant).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	beforeDigest, err := records.GoverningDigest(ctx, db, tenant)
	if err != nil {
		t.Fatal(err)
	}
	h0, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	tables := []string{"synthetic_inspection_requests", "synthetic_authority_position", "synthetic_authority_pending", "synthetic_inspection_audit"}
	for i, table := range tables {
		q := fmt.Sprintf(`CREATE TABLE q18_saved_%d AS SELECT * FROM %s WHERE tenant_id=$1`, i, pgx.Identifier{table}.Sanitize())
		if _, err := db.Exec(ctx, q, tenant); err != nil {
			t.Fatal(err)
		}
	}
	records.TransitionFault = func(p int) bool { return p == 1 }
	t.Cleanup(func() { records.TransitionFault = nil })
	body := fx.http.call(t, "erin", http.MethodPost, "/v1/synthetic/inspection/grants/"+s.Grant+"/revoke", "", 503)
	records.TransitionFault = nil
	if body != "{\"error\":\"unavailable\"}\n" {
		t.Fatalf("producer body %q", body)
	}
	var pos, ack uint64
	var pending int
	var revoked bool
	if err := db.QueryRow(ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT count(*) FROM synthetic_authority_pending WHERE tenant_id=$1`, tenant).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_inspection_requests WHERE tenant_id=$1 AND id=$2`, tenant, requestID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if pos != h0.AuthorityHead+1 || ack != h0.AuthorityHead || pending != 1 || !revoked {
		t.Fatalf("phase 1: pos=%d ack=%d pending=%d revoked=%t", pos, ack, pending, revoked)
	}
	h1, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain, h1) != nil {
		t.Fatalf("chain verification: %v", err)
	}
	if h1.AuthorityHead != h0.AuthorityHead || len(h1.UnresolvedIntents) != 1 {
		t.Fatalf("intent head: %+v", h1)
	}
	var intent authority.IntentPayload
	found := false
	for _, r := range chain {
		var candidate authority.IntentPayload
		if r.Kind == authority.KindIntent && json.Unmarshal(r.Payload, &candidate) == nil && candidate.IntentID == h1.UnresolvedIntents[0] {
			intent = candidate
			found = true
			break
		}
	}
	var before struct {
		GrantID   string   `json:"grant_id"`
		RevokedAt *float64 `json:"revoked_at"`
	}
	if !found || intent.Transition.Kind != "revoke" || intent.Transition.GrantTable != "synthetic_inspection_requests" || json.Unmarshal(intent.Transition.Applied, &before) != nil || before.GrantID != s.Grant || before.RevokedAt != nil {
		t.Fatalf("wrong intent found=%t request=%s grant=%s payload=%+v", found, requestID, s.Grant, intent)
	}
	t.Logf("producer intent target request=%q (expected %q)", intent.Transition.GrantID, requestID)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	for i, table := range tables {
		name := pgx.Identifier{table}.Sanitize()
		if _, err = tx.Exec(ctx, `DELETE FROM `+name+` WHERE tenant_id=$1`, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %s SELECT * FROM q18_saved_%d`, name, i)); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for i, table := range tables {
		q := fmt.Sprintf(`SELECT NOT EXISTS ((SELECT * FROM %s WHERE tenant_id=$1 EXCEPT ALL SELECT * FROM q18_saved_%d) UNION ALL (SELECT * FROM q18_saved_%d EXCEPT ALL SELECT * FROM %s WHERE tenant_id=$1))`, pgx.Identifier{table}.Sanitize(), i, i, pgx.Identifier{table}.Sanitize())
		var equal bool
		if err = db.QueryRow(ctx, q, tenant).Scan(&equal); err != nil || !equal {
			t.Fatalf("restored %s mismatch: %v", table, err)
		}
	}
	restored, err := records.GoverningDigest(ctx, db, tenant)
	if err != nil || restored != beforeDigest {
		t.Fatalf("governing digest mismatch: %v", err)
	}
	pp10RequireGateState(t, fx, records.GateClosedTransition)
	unknown, allows := pp10RefusalUnknowns(t, fx), pp10SurfaceAllows(t, fx, s)
	if b := pp10SurfaceRead(t, fx, s, 503); b != "{\"error\":\"unavailable\"}\n" {
		t.Fatalf("refusal %q", b)
	}
	if pp10RefusalUnknowns(t, fx) != unknown+1 || pp10SurfaceAllows(t, fx, s) != allows {
		t.Fatal("refusal audit delta")
	}
	// Verify the durable refusal is specifically bound to CLOSED_TRANSITION and
	// this authenticated head, not just an arbitrary unknown row.
	raw, _ := json.Marshal([]any{string(records.GateClosedTransition), h1.AuthorityHead, h1.AuthorityHeadDigest.String()})
	expected := sha256.Sum256(raw)
	var matches int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown' AND detail_digest=$2`, tenant, expected[:]).Scan(&matches); err != nil || matches != 1 {
		t.Fatalf("closed transition refusal digest count=%d err=%v", matches, err)
	}
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(ctx); err != nil {
		t.Fatal(err)
	}
	inspection, err := records.NewGatedSyntheticInspectionStore(ctx, fx.http.service, fx.http.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	inspection.ResolveOutstanding(ctx, tenant)
	h2, err := fx.serving.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain2, err := fx.serving.Chain(ctx, tenant, 0)
	if err != nil || fx.serving.VerifyChain(chain2, h2) != nil {
		t.Fatalf("resolved chain: %v", err)
	}
	if len(h2.UnresolvedIntents) != 0 || len(chain2) != len(chain)+1 || h2.AuthorityHead != h0.AuthorityHead+1 {
		t.Fatalf("resolution missing: head=%+v chain lengths=%d/%d", h2, len(chain), len(chain2))
	}
	for i := range chain {
		if chain[i].Digest != chain2[i].Digest {
			t.Fatal("chain prefix changed")
		}
	}
	var tr authority.TransitionPayload
	last := chain2[len(chain2)-1]
	if last.Kind != authority.KindRevoke || json.Unmarshal(last.Payload, &tr) != nil || tr.IntentID != intent.IntentID || tr.GrantID != requestID {
		t.Fatalf("wrong resolution: %+v", last)
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	if b := pp10SurfaceRead(t, fx, s, 404); b != "{\"error\":\"not found\"}\n" {
		t.Fatalf("post-resolution %q", b)
	}
}
