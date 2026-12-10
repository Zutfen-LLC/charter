//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-08-ROLLBACK-FOCUSED", drillQ08RollbackFocused})
}

// Retain the physical Q-08 rollback and assertions without its recovery tail.
func drillQ08RollbackFocused(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	req := fx.http.propose(t)
	g := fx.http.grant(t, req)
	surfaces := pp10AllSurfaces(t, fx)
	before := fx.counts()
	snapshotPos, snapshotAck := drillMarkers(t, fx)
	snapshotHead, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || snapshotPos != snapshotAck || snapshotHead.AuthorityHead != snapshotPos {
		t.Fatalf("Q-08 snapshot markers position=%d acked=%d head=%d err=%v", snapshotPos, snapshotAck, snapshotHead.AuthorityHead, err)
	}
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(g.ID), "", 204)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || head.AuthorityHead != snapshotHead.AuthorityHead+1 {
		t.Fatalf("post-revoke head: %v head=%d", err, head.AuthorityHead)
	}
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	pp10RequireGateState(t, fx, records.GateClosedConflict)
	body := drillRequireClosedRelease(t, fx, pp10Surface{ID: "M-original", Path: membershipReadPath(fx.http.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use"})
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	after := fx.counts()
	var revoked *string
	if err := fx.http.records.QueryRow(fx.http.ctx,
		`SELECT revoked_at::text FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`,
		fx.http.e.tenant, g.ID).Scan(&revoked); err != nil {
		t.Fatalf("grant row readback: %v", err)
	}
	if revoked != nil {
		t.Fatalf("Q-08 rollback did not restore the live grant image: revoked_at=%s", *revoked)
	}
	position, acked := drillMarkers(t, fx)
	h2, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || strings.Contains(body, "protected fixture body") || after.Allow != before.Allow || position != snapshotPos || acked != snapshotAck || h2.AuthorityHead != head.AuthorityHead {
		t.Fatalf("Q-08 expectations failed: allow delta=%d position=%d acked=%d head=%d", after.Allow-before.Allow, position, acked, h2.AuthorityHead)
	}
	return "data-dir rollback: sanitized 503 (AC one beyond restored markers, live grant image, zero allow); no recovery tail"
}
