//go:build pp10continuity

package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

// cursorStageDelta is the per-stage difference between two readings of one
// store instance's CursorProcessingCounts.
func cursorStageDelta(after, before records.CursorProcessingCounts) records.CursorProcessingCounts {
	return records.CursorProcessingCounts{
		ReadEntries:        after.ReadEntries - before.ReadEntries,
		DecoderEntries:     after.DecoderEntries - before.DecoderEntries,
		StructuralRefusals: after.StructuralRefusals - before.StructuralRefusals,
		Opens:              after.Opens - before.Opens,
		Seals:              after.Seals - before.Seals,
	}
}

// This native control measures one handler instance, not a physical restore.
// It pins every stage counter on that instance: a mint reaches the store and
// seals, a use reaches the decoder and the key, and a gate-closed request
// enters the store (request-shape acceptance precedes the gate) but never
// reaches the cursor decoder — so no structural or key stage can follow.
func TestPP10CursorConsultationGateOrder(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	gate := records.NewAuthorityGate(fx.serving)
	inspection, err := records.NewGatedSyntheticInspectionStore(f.ctx, f.service, f.fixture.readback, gate)
	if err != nil {
		t.Fatal(err)
	}
	reads, err := records.NewSyntheticProtectedReadStore(f.ctx, inspection, f.identity)
	if err != nil {
		t.Fatal(err)
	}
	other, err := records.NewSyntheticProtectedReadStore(f.ctx, inspection, f.identity)
	if err != nil {
		t.Fatal(err)
	}
	auth := &Auth{Verifier: f.e.auth.Verifier, Store: &store.Store{DB: f.identity}, Logf: func(string, ...any) {}}
	f.h = syntheticInspectionMux(auth, f.service, inspection, true, reads)
	surfaces := pp10AllSurfaces(t, fx)
	for i := 0; i < 3; i++ {
		f.call(t, "alice", http.MethodGet, surfaces[1].Path, "", 200)
	}
	surface := surfaces[3]
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	base := surface.Path + "&limit=1"
	c0 := reads.CursorProcessingCounts()
	if c0 != (records.CursorProcessingCounts{}) {
		t.Fatalf("new store has nonzero cursor counts: %+v", c0)
	}
	positiveAllows := pp10SurfaceAllows(t, fx, surface)
	first := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", http.MethodGet, base, "", 200))
	c1 := reads.CursorProcessingCounts()
	if d := cursorStageDelta(c1, c0); first.Count != 1 || first.NextCursor == "" || d.Opens != 0 || d.Seals != 1 || d.ReadEntries != 1 || d.DecoderEntries != 0 || d.StructuralRefusals != 0 {
		t.Fatalf("mint stages=%+v; page count=%d cursor present=%t", d, first.Count, first.NextCursor != "")
	}
	path := base + "&cursor=" + first.NextCursor
	second := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", http.MethodGet, path, "", 200))
	c2 := reads.CursorProcessingCounts()
	if d := cursorStageDelta(c2, c1); second.Count != 1 || second.NextCursor == "" || d.Opens != 1 || d.Seals != 1 || d.ReadEntries != 1 || d.DecoderEntries != 1 || d.StructuralRefusals != 0 {
		t.Fatalf("use stages=%+v; page count=%d cursor present=%t", d, second.Count, second.NextCursor != "")
	}
	if o, s := other.CursorOperationCounts(); o != 0 || s != 0 {
		t.Fatalf("other instance changed: open=%d seal=%d", o, s)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - positiveAllows; delta != 2 {
		t.Fatalf("positive allow delta=%d want=2", delta)
	}
	// Malformed input while the gate is open: the decoder is entered and
	// refuses structurally before any key use. Together with the mint/use
	// readings this proves every decoder/structural/key counter is live on
	// this instance, so the closed reading below (store entered, decoder
	// never entered) is a measured absence and not an inert counter.
	f.call(t, "alice", http.MethodGet, base+"&cursor=corrupted", "", 404)
	cMalformed := reads.CursorProcessingCounts()
	if d := cursorStageDelta(cMalformed, c2); d.ReadEntries != 1 || d.DecoderEntries != 1 || d.StructuralRefusals != 1 || d.Opens != 0 || d.Seals != 0 {
		t.Fatalf("malformed open-gate stages=%+v", d)
	}
	allow := pp10SurfaceAllows(t, fx, surface)
	unknown := pp10RefusalUnknowns(t, fx)
	if err := fx.acServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fx.listener.Close(); err != nil {
		t.Logf("close listener: %v", err)
	}
	pp10RequireGateState(t, fx, records.GateClosedUnverified)
	body := f.call(t, "alice", http.MethodGet, path, "", 503)
	c3 := reads.CursorProcessingCounts()
	closed := cursorStageDelta(c3, cMalformed)
	// Gate first, cursor processing never: the request enters the store, then
	// the gate inside the tenant-fenced transaction refuses before the
	// release operation (and therefore the decoder) can run.
	if want := (records.CursorProcessingCounts{ReadEntries: 1}); body != "{\"error\":\"unavailable\"}\n" || closed != want || pp10SurfaceAllows(t, fx, surface) != allow || pp10RefusalUnknowns(t, fx) != unknown+1 {
		t.Fatalf("closed refusal body=%q stages=%+v want=%+v allow delta=%d unknown delta=%d", body, closed, want, pp10SurfaceAllows(t, fx, surface)-allow, pp10RefusalUnknowns(t, fx)-unknown)
	}
	t.Logf("cursor stages mint=%+v use=%+v malformed_open=%+v closed=%+v unknown_delta=1", cursorStageDelta(c1, c0), cursorStageDelta(c2, c1), cursorStageDelta(cMalformed, c2), closed)
}

// Native, single-handler D-12 coverage; this is not a physical restore test.
func TestPP10CursorRefusedBeforeKeyOnCurrentHeadAdvance(t *testing.T) {
	for _, tc := range []struct {
		id    string
		index int
	}{{"L", 2}, {"A", 3}} {
		t.Run(tc.id, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			f := fx.http
			gate := records.NewAuthorityGate(fx.serving)
			inspection, err := records.NewGatedSyntheticInspectionStore(f.ctx, f.service, f.fixture.readback, gate)
			if err != nil {
				t.Fatal(err)
			}
			reads, err := records.NewSyntheticProtectedReadStore(f.ctx, inspection, f.identity)
			if err != nil {
				t.Fatal(err)
			}
			auth := &Auth{Verifier: f.e.auth.Verifier, Store: &store.Store{DB: f.identity}, Logf: func(string, ...any) {}}
			f.h = syntheticInspectionMux(auth, f.service, inspection, true, reads)
			surfaces := pp10AllSurfaces(t, fx)
			for i := 1; i <= 3; i++ {
				f.exec(t, `INSERT INTO holds(id,tenant_id,matter_id,reason,state,epoch,placed_by,idempotency_key,report) VALUES ($1,$2,$3,'surface fixture','failed',1,$4,$1::uuid::text,'{}')`, fmt.Sprintf("00000000-0000-0000-0000-%012d", i), f.e.tenant, f.matter, f.e.users["carol"])
				f.call(t, "alice", http.MethodGet, surfaces[1].Path, "", http.StatusOK)
			}
			surface := surfaces[tc.index]
			base := surface.Path + "&limit=1"
			// Avoid putting issued cursor bytes into a failed-test receipt.
			call := func(path string, status int) string {
				t.Helper()
				rec := f.send(f.ctx, "alice", http.MethodGet, path, "")
				if rec.Code != status || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("read status=%d want=%d no-store=%t", rec.Code, status, rec.Header().Get("Cache-Control") == "no-store")
				}
				return rec.Body.String()
			}
			pp10RequireGateState(t, fx, records.GateOpenCurrent)
			before, err := fx.serving.Head(f.ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			allow := pp10SurfaceAllows(t, fx, surface)
			c0 := reads.CursorProcessingCounts()
			first := decodeMembership[records.SyntheticReadPage](t, call(base, http.StatusOK))
			if first.Count != 1 || first.NextCursor == "" {
				t.Fatal("first page did not mint cursor")
			}
			second := decodeMembership[records.SyntheticReadPage](t, call(base+"&cursor="+first.NextCursor, http.StatusOK))
			c1 := reads.CursorProcessingCounts()
			if d := cursorStageDelta(c1, c0); second.Count != 1 || second.NextCursor == "" || d.Opens != 1 || d.Seals != 2 || d.ReadEntries != 2 || d.DecoderEntries != 1 || d.StructuralRefusals != 0 || pp10SurfaceAllows(t, fx, surface)-allow != 2 {
				t.Fatalf("same-head mint/use positive control failed: %+v", d)
			}
			// Approving a separate grant is a legal positioned authority change;
			// the selected grant and query remain unchanged.
			readApprove(t, f, "erin", readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", 90))
			after, err := fx.serving.Head(f.ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			if after.SlotHead <= before.SlotHead || after.AuthorityHead != before.AuthorityHead+1 || after.AuthorityHeadDigest == before.AuthorityHeadDigest {
				t.Fatal("ordinary approval did not advance the positioned authority head")
			}
			pp10RequireGateState(t, fx, records.GateOpenCurrent)
			allow = pp10SurfaceAllows(t, fx, surface)
			body := call(base+"&cursor="+first.NextCursor, http.StatusNotFound)
			c2 := reads.CursorProcessingCounts()
			// D-12: the gate is open, so the request reaches the store and its
			// decoder; the old-head commitment is refused structurally and the
			// key is never consulted.
			if d := cursorStageDelta(c2, c1); body != "{\"error\":\"not found\"}\n" || d.ReadEntries != 1 || d.DecoderEntries != 1 || d.StructuralRefusals != 1 || d.Opens != 0 || d.Seals != 0 || pp10SurfaceAllows(t, fx, surface) != allow {
				t.Fatalf("old-cursor refusal mismatch: body=%q stages=%+v allow=%d", body, d, pp10SurfaceAllows(t, fx, surface)-allow)
			}
			fresh := decodeMembership[records.SyntheticReadPage](t, call(base, http.StatusOK))
			if fresh.Count != 1 || fresh.NextCursor == "" {
				t.Fatal("current head failed to mint fresh cursor")
			}
			continued := decodeMembership[records.SyntheticReadPage](t, call(base+"&cursor="+fresh.NextCursor, http.StatusOK))
			c3 := reads.CursorProcessingCounts()
			if d := cursorStageDelta(c3, c2); continued.Count != 1 || d.Opens != 1 || d.Seals != 2 || d.ReadEntries != 2 || d.DecoderEntries != 1 || d.StructuralRefusals != 0 || pp10SurfaceAllows(t, fx, surface)-allow != 2 {
				t.Fatalf("fresh current-head mint/use failed: %+v", d)
			}
			t.Logf("%s heads advanced position=%d->%d slot=%d->%d; old cursor stages=%+v allow=0; fresh mint/use stages=%+v", tc.id, before.AuthorityHead, after.AuthorityHead, before.SlotHead, after.SlotHead, cursorStageDelta(c2, c1), cursorStageDelta(c3, c2))
		})
	}
}
