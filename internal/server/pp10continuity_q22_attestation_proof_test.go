//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// q22Canonical independently frames the PG governing rows; the SQL row
// serializer is shared with production, while the census and hash are not.
func q22Canonical(t *testing.T, fx *pp10ContinuityFixture) authority.Digest {
	t.Helper()
	queries := []string{
		`SELECT 'inspection_preserve_duty:'||synthetic_governing_row(r) FROM synthetic_preserve_duties r WHERE tenant_id=$1 ORDER BY matter_id,actor_id`,
		`SELECT 'inspection_policy_revision:'||synthetic_governing_row(r) FROM synthetic_inspection_policy_revisions r WHERE tenant_id=$1 ORDER BY matter_id,revision`,
		`SELECT 'inspection_approved_request:'||synthetic_governing_row(r) FROM synthetic_inspection_requests r WHERE tenant_id=$1 AND grant_id IS NOT NULL ORDER BY id`,
		`SELECT 'membership_policy:'||synthetic_governing_row(r) FROM synthetic_membership_policies r WHERE tenant_id=$1 ORDER BY project_id`,
		`SELECT 'membership_approved_request:'||synthetic_governing_row(r) FROM synthetic_membership_requests r WHERE tenant_id=$1 AND EXISTS (SELECT 1 FROM synthetic_membership_grants g WHERE g.tenant_id=r.tenant_id AND g.request_id=r.id) ORDER BY id`,
		`SELECT 'membership_grant:'||synthetic_governing_row(r) FROM synthetic_membership_grants r WHERE tenant_id=$1 ORDER BY id`,
		`SELECT 'read_policy:'||synthetic_governing_row(r) FROM synthetic_read_policies r WHERE tenant_id=$1 ORDER BY project_id,matter_id`,
		`SELECT 'read_approved_request:'||synthetic_governing_row(r) FROM synthetic_read_requests r WHERE tenant_id=$1 AND EXISTS (SELECT 1 FROM synthetic_read_grants g WHERE g.tenant_id=r.tenant_id AND g.request_id=r.id) ORDER BY id`,
		`SELECT 'read_grant:'||synthetic_governing_row(r) FROM synthetic_read_grants r WHERE tenant_id=$1 ORDER BY id`,
		`SELECT 'tenant_role:'||synthetic_governing_row(r) FROM tenant_roles r WHERE tenant_id=$1 ORDER BY user_id,role`,
		`SELECT 'grant_invalidation:'||synthetic_governing_row(r) FROM synthetic_grant_invalidations r WHERE tenant_id=$1 ORDER BY grant_table,grant_id`,
		`SELECT 'user_authority:'||synthetic_governing_row(r) FROM users r WHERE tenant_id=$1 ORDER BY id`,
		`SELECT 'project_authority:'||synthetic_governing_row(r) FROM projects r WHERE tenant_id=$1 ORDER BY id`,
	}
	var stream bytes.Buffer
	stream.WriteString("pp10-governing-v1\x00")
	stream.WriteString(fx.http.e.tenant)
	stream.WriteByte(0)
	for _, query := range queries {
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, query, fx.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			stream.WriteString(line)
			stream.WriteByte('\n')
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	return authority.Digest(sha256.Sum256(stream.Bytes()))
}

func TestPP10Q22R7IndependentAttestation(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	surfaces := pp10AllSurfaces(t, fx)
	var membership pp10Surface
	for _, s := range surfaces {
		if s.ID == "M" {
			membership = s
		}
	}
	if membership.Grant == "" {
		t.Fatal("missing membership source grant")
	}
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	baseline := q22Canonical(t, fx)
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	var gap []authority.Record
	for _, r := range chain {
		if r.Position > acked && r.Position <= head.AuthorityHead {
			gap = append(gap, r)
		}
	}
	if len(gap) != 1 || gap[0].Position != acked+1 || gap[0].Kind != authority.KindRevoke {
		t.Fatalf("expected one positioned authenticated revoke, got %#v", gap)
	}
	var transition authority.TransitionPayload
	if err := json.Unmarshal(gap[0].Payload, &transition); err != nil || transition.GrantID != membership.Grant {
		t.Fatalf("source grant identity mismatch: %+v %v", transition, err)
	}
	gapHash := sha256.New()
	for _, r := range gap {
		gapHash.Write(r.Digest[:])
	}
	var expectedGap authority.Digest
	copy(expectedGap[:], gapHash.Sum(nil))
	pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", membership.Grant, position, acked, digest, root)
	if restored := q22Canonical(t, fx); restored != baseline {
		t.Fatal("restore surrogate does not match baseline governing rows")
	}
	svc, rid, generation, cap, _ := pp10RecoverySetup(t, fx, surfaces)
	if cap.ImagePosition != acked {
		t.Fatal("wrong restored cursor")
	}
	step := pp10ReplayExactRevoke(t, fx, gap[0], "q22-proof-revoke", "", 0)
	if err := svc.Step(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	if err := svc.Invalidate(fx.http.ctx, fx.http.e.tenant, rid, cap.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: membership.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	var markerCount int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_membership_grants' AND grant_id=$2`, fx.http.e.tenant, membership.Grant).Scan(&markerCount); err != nil || markerCount != 1 {
		t.Fatalf("exact gap-touched invalidation marker: count=%d err=%v", markerCount, err)
	}
	var markerReason, markerRecoveryID string
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT reason, recovery_id FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table='synthetic_membership_grants' AND grant_id=$2`, fx.http.e.tenant, membership.Grant).Scan(&markerReason, &markerRecoveryID); err != nil || markerReason != "gap_touched" || markerRecoveryID != rid {
		t.Fatalf("invalidation marker binding: reason=%q recovery_id=%q want recovery_id=%q err=%v", markerReason, markerRecoveryID, rid, err)
	}
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	// Observe immediately, before any ordinary governance or serving operation.
	post := q22Canonical(t, fx)
	prod, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if post != prod || post == baseline {
		t.Fatal("independent canonical post digest mismatch or vacuous state change")
	}
	head, err = fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err = fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	var admission authority.RecoveryAdmissionPayload
	var fence authority.RecoveryFencePayload
	var att authority.RecoveryAttestationPayload
	var complete authority.RecoveryCompletePayload
	var attRec authority.Record
	counts := map[string]int{}
	for _, r := range chain {
		switch r.Kind {
		case authority.KindRecoveryAdmission:
			var p authority.RecoveryAdmissionPayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
				counts["admission"]++
				admission = p
			}
		case authority.KindRecoveryFence:
			var p authority.RecoveryFencePayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
				counts["fence"]++
				fence = p
			}
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
				counts["attestation"]++
				att = p
				attRec = r
			}
		case authority.KindRecoveryComplete:
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
				counts["complete"]++
				complete = p
			}
		}
	}
	for _, name := range []string{"admission", "fence", "attestation", "complete"} {
		if counts[name] != 1 {
			t.Fatalf("%s uniqueness: %d", name, counts[name])
		}
	}
	if admission.Generation != generation || fence.Generation != generation || att.Generation != generation || complete.Generation != generation || fence.FenceID != cap.FenceID || att.FenceID != fence.FenceID || complete.FenceID != fence.FenceID {
		t.Fatal("generation/fence binding mismatch")
	}
	if fence.GapFrom != gap[0].Position || fence.GapTo != gap[len(gap)-1].Position || att.GapFrom != fence.GapFrom || att.GapTo != fence.GapTo || att.AuditGapDigest != expectedGap {
		t.Fatal("authenticated positioned gap identity mismatch")
	}
	if att.PostRecoveryDigest != post || attRec.GoverningDigest != post {
		t.Fatal("attestation signed governing digest differs from independent PG digest")
	}
	if complete.AttestationPosition != attRec.Position || complete.AttestationDigest != attRec.Digest {
		t.Fatal("completion does not bind attestation")
	}
	checked := pp10AssertCompletedRecovery(t, fx, rid, generation, gap)
	if checked != complete {
		t.Fatal("completion readback mismatch")
	}
	t.Log(fmt.Sprintf("verified positioned gap=%d, unique generation=%d, post changed; source decision import census pending", len(gap), generation))
}
