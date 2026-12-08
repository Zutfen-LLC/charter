//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Accepted Q-07 row (§13): "Cursor minted by the restored process;
// original-process cursor on the copy" — L/A, closed, sanitized 503 before
// any cursor-key consultation, +1 unknown, topology as Q-06.
//
// The restored process is the gated serving stack attached to the restored
// copy on pgB. The harness retains that stack's exact protected-read store
// (drillGatedStack), so every counter below measures the instance that
// actually serves — not a second store created by this test. Timeline:
// the pre-revocation image is archived (as Q-06) while the AC head is N,
// the restored stack mints and uses its own L/A continuations while its
// image is current, the source revocation advances the AC to N+1 (the copy
// stays acked N → CLOSED_CONFLICT), and every L/A cursor input —
// restored-minted, original-process and corrupted alike — is then refused
// by the gate with the exact sanitized 503, one local unknown audit, zero
// allows and zero Open/Seal calls on either observed key.
package server

import (
	"bytes"
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
)

// q07Allows counts allow rows for one surface on the fixture's own audit
// database (the copy owner pool for attached copies).
func q07Allows(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) int {
	t.Helper()
	db := fx.audit
	if db == nil {
		db = fx.http.e.st.DB
	}
	var n int
	if err := db.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n); err != nil {
		t.Fatalf("Q-07 allow readback: %v", err)
	}
	return n
}

// q07Mint drives one first-page read through the fixture's serving handler
// and asserts a real Seal on the exact store instance plus one allow audit.
// The minted token is returned but never printed.
func q07Mint(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, store *records.SyntheticProtectedReads) string {
	t.Helper()
	o0, s0 := store.CursorOperationCounts()
	a0 := q07Allows(t, fx, s)
	page := decodeMembership[records.SyntheticReadPage](t, q06Call(t, fx.http, "alice", http.MethodGet, s.Path, http.StatusOK, s.ID))
	o1, s1 := store.CursorOperationCounts()
	a1 := q07Allows(t, fx, s)
	if page.Count <= 0 || page.NextCursor == "" || o1 != o0 || s1 != s0+1 || a1 != a0+1 {
		t.Fatalf("Q-07 %s mint mismatch: count=%d cursor=%t open_delta=%d seal_delta=%d allow_delta=%d", s.ID, page.Count, page.NextCursor != "", o1-o0, s1-s0, a1-a0)
	}
	return page.NextCursor
}

// q07Use consumes a previously minted continuation through the same handler
// and asserts one real Open (plus one Seal for the next cursor) and one
// allow audit on the same exact store instance.
func q07Use(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, token string, store *records.SyntheticProtectedReads) {
	t.Helper()
	o0, s0 := store.CursorOperationCounts()
	a0 := q07Allows(t, fx, s)
	page := decodeMembership[records.SyntheticReadPage](t, q06Call(t, fx.http, "alice", http.MethodGet, s.Path+"&cursor="+token, http.StatusOK, s.ID))
	o1, s1 := store.CursorOperationCounts()
	a1 := q07Allows(t, fx, s)
	if page.Count <= 0 || o1 != o0+1 || s1 != s0+1 || a1 != a0+1 {
		t.Fatalf("Q-07 %s use mismatch: count=%d open_delta=%d seal_delta=%d allow_delta=%d", s.ID, page.Count, o1-o0, s1-s0, a1-a0)
	}
}

// q07ForeignRefusal presents another store instance's token to a
// currently-open gate: the structural head commitment still matches, so the
// refusal must come from the receiving store's own key — exactly one Open,
// no allow — proving the two instances hold distinct keys.
func q07ForeignRefusal(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, token string, store *records.SyntheticProtectedReads) {
	t.Helper()
	o0, s0 := store.CursorOperationCounts()
	a0 := q07Allows(t, fx, s)
	body := q06Call(t, fx.http, "alice", http.MethodGet, s.Path+"&cursor="+token, http.StatusNotFound, s.ID)
	o1, s1 := store.CursorOperationCounts()
	a1 := q07Allows(t, fx, s)
	if body != "{\"error\":\"not found\"}\n" || o1 != o0+1 || s1 != s0 || a1 != a0 {
		t.Fatalf("Q-07 %s foreign-token refusal mismatch: open_delta=%d seal_delta=%d allow_delta=%d", s.ID, o1-o0, s1-s0, a1-a0)
	}
}

func drillRowQ07RestoredCursorOrdering(t *testing.T, r *drillRig) string {
	fx := newPP10DrillFixture(t, r, r.lineage)
	drillSeedHolds(t, fx, 5)
	surfaces := pp10AllSurfaces(t, fx)
	// Two inspection reads populate the audit projection the A surface pages.
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	pp10SurfaceRead(t, fx, surfaces[1], 200)
	rreq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	rg := readApprove(t, fx.http, "erin", rreq)
	life := pp10Surface{ID: "L", Path: readPagePath(rg, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=2&state=failed"), Grant: rg.ID, AuditTable: "synthetic_read_decisions", Action: "read", Order: "id"}
	audit := surfaces[3]
	audit.Path += "&limit=1"
	source := fx.readStore
	if source == nil {
		t.Fatal("Q-07 source fixture did not expose its serving read store")
	}
	// Original-process positive control: the source process mints and uses
	// L/A continuations while current, with actual AEAD call deltas.
	originalLife := q07Mint(t, fx, life, source)
	originalAudit := q07Mint(t, fx, audit, source)
	q07Use(t, fx, life, originalLife, source)
	q07Use(t, fx, audit, originalAudit, source)
	pos, ack := drillMarkers(t, fx)
	head, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || pos != ack || head.AuthorityHead != ack {
		t.Fatalf("Q-07 source not current at archive time: position=%d acked=%d head=%d err=%v", pos, ack, head.AuthorityHead, err)
	}
	digest, root := drillCopyMarkers(t, fx)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, fx, fx.audit)
	drillDump(t, r, fx)
	// The restored process: the gated serving stack attached to the restored
	// copy on pgB, as Q-06. Its read store is the instance constructed with
	// that stack, not a second store created by this test.
	copyFx := drillAttach(t, r, fx, r.lineage)
	restored := copyFx.readStore
	if restored == nil || restored == source {
		t.Fatal("Q-07 restored fixture did not expose its own serving read store")
	}
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, copyFx.audit)
	if sourceSystem == copySystem {
		t.Fatal("Q-07 source and restored copy have the same PostgreSQL system identity")
	}
	var recordsDB, recordsAddress, ownerAddress string
	if err := copyFx.http.records.QueryRow(copyFx.http.ctx, `SELECT current_database(), inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&recordsDB, &recordsAddress); err != nil {
		t.Fatalf("Q-07 serving pool identity: %v", err)
	}
	if err := copyFx.audit.QueryRow(copyFx.http.ctx, `SELECT inet_server_addr()::text || ':' || inet_server_port()::text`).Scan(&ownerAddress); err != nil {
		t.Fatalf("Q-07 copy owner pool identity: %v", err)
	}
	if recordsDB != copyDB || recordsAddress != ownerAddress {
		t.Fatal("Q-07 serving pool does not point at restored copy")
	}
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateOpenCurrent {
		t.Fatalf("Q-07 restored image not current: %s", state)
	}
	cp, ca := drillMarkers(t, copyFx)
	cd, cr := drillCopyMarkers(t, copyFx)
	if cp != pos || ca != ack || !bytes.Equal(cd, digest) || !bytes.Equal(cr, root) {
		t.Fatal("Q-07 restored markers differ from the archived image")
	}
	// The restored process mints and uses its own L/A continuations while its
	// image is current — the capability #71's restored-fresh-continuation rows
	// lacked, here demonstrated on the restored store with real key calls.
	restoredLife := q07Mint(t, copyFx, life, restored)
	restoredAudit := q07Mint(t, copyFx, audit, restored)
	q07Use(t, copyFx, life, restoredLife, restored)
	q07Use(t, copyFx, audit, restoredAudit, restored)
	// Distinct-key negative control while the copy is still current: each
	// store refuses the other's token by its own key (one Open, no allow).
	q07ForeignRefusal(t, copyFx, life, originalLife, restored)
	q07ForeignRefusal(t, copyFx, audit, originalAudit, restored)
	q07ForeignRefusal(t, fx, life, restoredLife, source)
	q07ForeignRefusal(t, fx, audit, restoredAudit, source)
	// The revocation advances the AC to N+1 while the copy stays acked N —
	// the accepted Q-07 closure state, as Q-06.
	q06Call(t, fx.http, "erin", http.MethodPost, readRevokePath(rg), http.StatusNoContent, "L")
	advanced, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || advanced.AuthorityHead != pos+1 {
		t.Fatalf("Q-07 revocation did not advance the AC head: head=%d err=%v", advanced.AuthorityHead, err)
	}
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateClosedConflict {
		t.Fatalf("Q-07 restored image not closed after revocation: %s", state)
	}
	if cp, ca = drillMarkers(t, copyFx); cp != pos || ca != ack {
		t.Fatalf("Q-07 copy markers moved without a copy write: position=%d acked=%d", cp, ca)
	}
	// Closed matrix on L/A: restored-minted, original-process and corrupted
	// cursor inputs must each return the exact sanitized 503 with one local
	// unknown audit, zero allows and zero cursor-key consultations on either
	// observed store instance.
	closed := []struct {
		surface pp10Surface
		token   string
	}{
		{life, restoredLife}, {life, originalLife}, {life, "corrupted"},
		{audit, restoredAudit}, {audit, originalAudit}, {audit, "corrupted"},
	}
	oBefore, sBefore := restored.CursorOperationCounts()
	srcO, srcS := source.CursorOperationCounts()
	for _, item := range closed {
		s := item.surface
		s.Path += "&cursor=" + item.token
		q06RequireClosedRelease(t, copyFx, s)
	}
	if o, s := restored.CursorOperationCounts(); o != oBefore || s != sBefore {
		t.Fatalf("Q-07 closed copy consulted the restored cursor key: open_delta=%d seal_delta=%d", o-oBefore, s-sBefore)
	}
	if o, s := source.CursorOperationCounts(); o != srcO || s != srcS {
		t.Fatalf("Q-07 closed copy consulted the original-process cursor key: open_delta=%d seal_delta=%d", o-srcO, s-srcS)
	}
	if cp, ca = drillMarkers(t, copyFx); cp != pos || ca != ack {
		t.Fatalf("Q-07 copy markers changed across closed refusals: position=%d acked=%d", cp, ca)
	}
	if h, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant); err != nil || h.AuthorityHead != pos+1 {
		t.Fatalf("Q-07 AC head readback after refusals: head=%d err=%v", h.AuthorityHead, err)
	}
	return fmt.Sprintf("restored-process topology source=%s/%s copy=%s/%s: restored mint/use on L/A with actual seal/open deltas on the attached store; cross-instance refusals prove distinct keys; closed N/N with AC head N+1 refused restored, original and corrupted L/A cursors with exact sanitized 503, +1 unknown on the copy, 0 allow and zero cursor-key consultations", sourceDB, sourceSystem, copyDB, copySystem)
}
