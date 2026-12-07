//go:build pp10continuity

package server

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

// This native control measures one handler instance, not a physical restore.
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
	o0, s0 := reads.CursorOperationCounts()
	if o0 != 0 || s0 != 0 {
		t.Fatal("new store has nonzero cursor counts")
	}
	positiveAllows := pp10SurfaceAllows(t, fx, surface)
	first := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", http.MethodGet, base, "", 200))
	o1, s1 := reads.CursorOperationCounts()
	if first.Count != 1 || first.NextCursor == "" || o1 != o0 || s1 != s0+1 {
		t.Fatalf("mint counts open=%d seal=%d; page count=%d cursor present=%t", o1-o0, s1-s0, first.Count, first.NextCursor != "")
	}
	path := base + "&cursor=" + first.NextCursor
	second := decodeMembership[records.SyntheticReadPage](t, f.call(t, "alice", http.MethodGet, path, "", 200))
	o2, s2 := reads.CursorOperationCounts()
	if second.Count != 1 || second.NextCursor == "" || o2 != o1+1 || s2 != s1+1 {
		t.Fatalf("use counts open=%d seal=%d; page count=%d cursor present=%t", o2-o1, s2-s1, second.Count, second.NextCursor != "")
	}
	if o, s := other.CursorOperationCounts(); o != 0 || s != 0 {
		t.Fatalf("other instance changed: open=%d seal=%d", o, s)
	}
	if delta := pp10SurfaceAllows(t, fx, surface) - positiveAllows; delta != 2 {
		t.Fatalf("positive allow delta=%d want=2", delta)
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
	o3, s3 := reads.CursorOperationCounts()
	if body != "{\"error\":\"unavailable\"}\n" || o3 != o2 || s3 != s2 || pp10SurfaceAllows(t, fx, surface) != allow || pp10RefusalUnknowns(t, fx) != unknown+1 {
		t.Fatalf("closed refusal body=%q open delta=%d seal delta=%d allow delta=%d unknown delta=%d", body, o3-o2, s3-s2, pp10SurfaceAllows(t, fx, surface)-allow, pp10RefusalUnknowns(t, fx)-unknown)
	}
	t.Logf("cursor actual operations mint=(open:%d seal:%d) use=(open:%d seal:%d) closed=(open:%d seal:%d) unknown_delta=1", o1-o0, s1-s0, o2-o1, s2-s1, o3-o2, s3-s2)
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
			o0, s0 := reads.CursorOperationCounts()
			first := decodeMembership[records.SyntheticReadPage](t, call(base, http.StatusOK))
			if first.Count != 1 || first.NextCursor == "" {
				t.Fatal("first page did not mint cursor")
			}
			second := decodeMembership[records.SyntheticReadPage](t, call(base+"&cursor="+first.NextCursor, http.StatusOK))
			o1, s1 := reads.CursorOperationCounts()
			if second.Count != 1 || second.NextCursor == "" || o1-o0 != 1 || s1-s0 != 2 || pp10SurfaceAllows(t, fx, surface)-allow != 2 {
				t.Fatal("same-head mint/use positive control failed")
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
			o2, s2 := reads.CursorOperationCounts()
			if body != "{\"error\":\"not found\"}\n" || o2 != o1 || s2 != s1 || pp10SurfaceAllows(t, fx, surface) != allow {
				t.Fatalf("old-cursor refusal mismatch: body=%q open=%d seal=%d allow=%d", body, o2-o1, s2-s1, pp10SurfaceAllows(t, fx, surface)-allow)
			}
			fresh := decodeMembership[records.SyntheticReadPage](t, call(base, http.StatusOK))
			if fresh.Count != 1 || fresh.NextCursor == "" {
				t.Fatal("current head failed to mint fresh cursor")
			}
			continued := decodeMembership[records.SyntheticReadPage](t, call(base+"&cursor="+fresh.NextCursor, http.StatusOK))
			o3, s3 := reads.CursorOperationCounts()
			if continued.Count != 1 || o3-o2 != 1 || s3-s2 != 2 || pp10SurfaceAllows(t, fx, surface)-allow != 2 {
				t.Fatal("fresh current-head mint/use failed")
			}
			t.Logf("%s heads advanced position=%d->%d slot=%d->%d; old cursor open=0 seal=0 allow=0; fresh mint/use passed", tc.id, before.AuthorityHead, after.AuthorityHead, before.SlotHead, after.SlotHead)
		})
	}
}
