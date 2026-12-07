//go:build pp10continuity

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

// f04MarkerBytes reads the complete logical PostgreSQL row, including request
// bytes and database-generated columns, without reconstructing the marker.
func f04MarkerBytes(t *testing.T, ctx context.Context, db *pgxpool.Pool, tenant string) []byte {
	t.Helper()
	var row []byte
	if err := db.QueryRow(ctx, `SELECT row_to_json(m)::text FROM synthetic_fence_pending m WHERE tenant_id=$1`, tenant).Scan(&row); err != nil {
		t.Fatal(err)
	}
	return row
}

type f04SecondChainAC struct {
	*authority.Client
	mutate   func([]authority.Record) []authority.Record
	calls    int
	verified []error
}

func (a *f04SecondChainAC) Chain(ctx context.Context, tenant string, since uint64) ([]authority.Record, error) {
	chain, err := a.Client.Chain(ctx, tenant, since)
	a.calls++
	if err == nil && a.calls == 2 {
		chain = a.mutate(chain)
	}
	return chain, err
}

func (a *f04SecondChainAC) VerifyChain(chain []authority.Record, head authority.HeadInfo) error {
	err := a.Client.VerifyChain(chain, head)
	a.verified = append(a.verified, err)
	return err
}

type f04RecordingAC struct {
	*authority.Client
	kinds []authority.Kind
}

func (a *f04RecordingAC) Append(ctx context.Context, r *authority.AppendRequest) (*authority.Record, authority.HeadInfo, error) {
	a.kinds = append(a.kinds, r.Kind)
	return a.Client.Append(ctx, r)
}

func TestF04PendingClosesBothControlClasses(t *testing.T) {
	for _, class := range []string{"recovery", "handoff"} {
		t.Run(class, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			ctx := fx.http.ctx
			tenant := fx.http.e.tenant
			surface := pp10AllSurfaces(t, fx)[0]
			before := pp10SurfaceAllows(t, fx, surface)
			h, err := fx.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			var kind authority.Kind
			var payload []byte
			if class == "recovery" {
				kind = authority.KindRecoveryAdmission
				payload, _ = json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "gate", Generation: 1, PriorLineage: h.ActiveLineage})
			} else {
				kind = authority.KindLineageFence
				payload, _ = json.Marshal(authority.LineageFencePayload{HandoffID: "gate", Generation: 1, PriorLineage: h.ActiveLineage})
			}
			p1 := authority.AppendRequest{Kind: kind, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: class, ID: "gate", Generation: 1}}
			body, _ := json.Marshal(authority.FencePendingPayload{ControlClass: class, OpID: "gate", Generation: 1, Request: p1})
			if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: body, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
				t.Fatal(err)
			}
			response := fx.http.send(ctx, "alice", http.MethodGet, surface.Path, "")
			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("pending %s gate status %d", class, response.Code)
			}
			if after := pp10SurfaceAllows(t, fx, surface); after != before {
				t.Fatalf("allow rows %d -> %d", before, after)
			}
		})
	}
}

func TestF04PendingReadbackPrecedesAdmission(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	release, probe, err := records.AcquireTenantBoundary(ctx, fx.guarded, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-order", Generation: 1, PriorLineage: h.ActiveLineage})
	ac := &f04RecordingAC{Client: fx.operator}
	probes := 0
	rec, err := records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "f04-order", 1, &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}, func() error {
		probes++
		if len(ac.kinds) != 1 || ac.kinds[0] != authority.KindFencePending {
			t.Fatalf("probe before P0 readback: %v", ac.kinds)
		}
		return probe()
	})
	if err != nil {
		t.Fatal(err)
	}
	if probes != 1 || len(ac.kinds) != 2 || ac.kinds[1] != authority.KindRecoveryAdmission || rec.Slot != h.SlotHead+2 {
		t.Fatalf("order=%v probes=%d record=%+v", ac.kinds, probes, rec)
	}
}

func TestF04ProbeFailureRetainsP0AndDoesNotDispatchP1(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	release, _, err := records.AcquireTenantBoundary(ctx, fx.guarded, tenant)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-probe", Generation: 1, PriorLineage: h.ActiveLineage})
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	ac := &f04RecordingAC{Client: fx.operator}
	_, err = records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "f04-probe", 1, req, func() error { return errors.New("lost boundary") })
	if !errors.Is(err, records.ErrFenceAppendUnresolved) {
		t.Fatalf("expected unresolved: %v", err)
	}
	if len(ac.kinds) != 1 || ac.kinds[0] != authority.KindFencePending {
		t.Fatalf("unexpected dispatches: %v", ac.kinds)
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "pending" {
		t.Fatalf("pending state: %+v %v", h.ControlSlot, err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m == nil || m.OpID != "f04-probe" {
		t.Fatalf("pending marker: %+v %v", m, err)
	}
}

func TestF04AdoptHandoffChainPendingWithoutMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.LineageFencePayload{HandoffID: "f04-handoff-adopt", Generation: 1, PriorLineage: h.ActiveLineage})
	p1 := authority.AppendRequest{Kind: authority.KindLineageFence, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "handoff", ID: "f04-handoff-adopt", Generation: 1}}
	p0, _ := json.Marshal(authority.FencePendingPayload{ControlClass: "handoff", OpID: "f04-handoff-adopt", Generation: 1, Request: p1})
	if _, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: p0, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{}); err == nil {
		t.Fatal("missing drain evidence unexpectedly accepted")
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "fenced" || h.ControlSlot.ID != "f04-handoff-adopt" {
		t.Fatalf("adoption state %+v %v", h.ControlSlot, err)
	}
}

func TestF04AdoptChainPendingWithoutMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(authority.RecoveryAdmissionPayload{RecoveryID: "f04-adopt", Generation: 1, PriorLineage: h.ActiveLineage})
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: payload, ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "f04-adopt", Generation: 1}}
	p0, _ := json.Marshal(authority.FencePendingPayload{ControlClass: "recovery", OpID: "f04-adopt", Generation: 1, Request: p1})
	_, _, err = fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: p0, ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead})
	if err != nil {
		t.Fatal(err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker should be absent: %+v %v", m, err)
	}
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, gen, err := svc.Admission(ctx, tenant)
	if err != nil || id != "f04-adopt" || gen != 1 {
		t.Fatalf("adoption %q %d: %v", id, gen, err)
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil || h.ControlSlot.Stage != "admitted" || h.ControlSlot.ID != id {
		t.Fatalf("adoption state %+v %v", h.ControlSlot, err)
	}
}

// TestF04PreAdmissionRefusesOwnedSlot pins the F3 pre-admission exclusion:
// an admission for a different operation must refuse before inserting a
// marker when the AC control slot is already owned.
func TestF04PreAdmissionRefusesOwnedSlot(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "owner-a", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "owner-a", Generation: 1}}
	p0 := authority.FencePendingPayload{ControlClass: "recovery", OpID: "owner-a", Generation: 1, Request: p1}
	if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: f04JSON(t, p0), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "owner-b", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "owner-b", 1, req, func() error { return nil }); !errors.Is(err, records.ErrControlSlotOwned) {
		t.Fatalf("pre-admission refusal: %v", err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("stranded marker: %+v %v", m, err)
	}
}

// TestF04ClearExitAbandonsDeterministicRefusal pins the F2 explicit exit:
// a content-deterministic P1 refusal with a verified chain and no conflict
// is abandoned by occupying P1's slot with fence_pending_clear, and the
// marker is cleared.
func TestF04ClearExitAbandonsDeterministicRefusal(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	// The malformed recovery_admission payload passes P0's structural
	// binding and is deterministically refused by P1's payload validation.
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: json.RawMessage(`{}`), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "bad-p1", 1, req, func() error { return nil }); err == nil {
		t.Fatal("malformed admission was accepted")
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker retained after clear: %+v %v", m, err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Kind != "" {
		t.Fatalf("slot not cleared: %+v %v", head.ControlSlot, err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range chain {
		if chain[i].Kind == authority.KindFencePendingClear {
			found = true
		}
	}
	if !found {
		t.Fatal("fence_pending_clear record missing")
	}
}

func f04JSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestF04PreparedHolderBoundaryBypass exercises the prepared/in-doubt holder
// path: AcquireTenantBoundary must classify the holder as prepared, take the
// tenant recheck advisory lock across the append, and return a live probe.
// The ordinary-window two-order race is covered by the D-15 physical row and
// the boundary construction; this test proves the prepared classification and
// bypass are actually reached with real PostgreSQL.
func TestF04PreparedHolderBoundaryBypass(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	conn, err := fx.guarded.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant); err != nil {
		t.Fatal(err)
	}
	gid := "f04-prepared-" + tenant
	if _, err := conn.Exec(ctx, "PREPARE TRANSACTION '"+gid+"'"); err != nil {
		t.Fatalf("prepare transaction: %v", err)
	}
	t.Cleanup(func() {
		_, _ = fx.guarded.Exec(context.Background(), "ROLLBACK PREPARED '"+gid+"'")
	})
	release, probe, err := records.AcquireTenantBoundary(ctx, fx.guarded, tenant)
	if err != nil {
		t.Fatalf("prepared-holder boundary: %v", err)
	}
	if probe == nil || probe() != nil {
		release()
		t.Fatal("prepared-holder bypass probe is not live")
	}
	release()
	var remaining int
	if err := fx.guarded.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE gid=$1`, gid).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("prepared holder inventory: %d %v", remaining, err)
	}
}

// f04AmbiguousOnceAC injects one ambiguous transport error on the first P1
// admission append, then forwards to the real AC. It proves the ambiguous →
// deterministic-refusal → clear path never reports success.
type f04AmbiguousOnceAC struct {
	*authority.Client
	mu        sync.Mutex
	ambiguous bool
}

func (a *f04AmbiguousOnceAC) Append(ctx context.Context, req *authority.AppendRequest) (*authority.Record, authority.HeadInfo, error) {
	if req.Kind == authority.KindRecoveryAdmission {
		a.mu.Lock()
		if !a.ambiguous {
			a.ambiguous = true
			a.mu.Unlock()
			return nil, authority.HeadInfo{}, errors.New("injected ambiguous append")
		}
		a.mu.Unlock()
	}
	return a.Client.Append(ctx, req)
}

// TestF04AmbiguousThenClearIsNotSuccess pins QUAL-1: an ambiguous first P1,
// a deterministic refusal on the retry, and a successful clear must return a
// definitive non-execution error, never nil.
func TestF04AmbiguousThenClearIsNotSuccess(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	ac := &f04AmbiguousOnceAC{Client: fx.operator}
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: json.RawMessage(`{}`), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	if _, err := records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "ambiguous-clear", 1, req, func() error { return nil }); err == nil {
		t.Fatal("abandoned operation was reported as success")
	} else if !errors.Is(err, records.ErrFenceAppendAbandoned) {
		t.Fatalf("definitive abandoned error: %v", err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker retained: %+v %v", m, err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Kind != "" {
		t.Fatalf("slot not cleared: %+v %v", head.ControlSlot, err)
	}
}

// TestF04SameOwnerAdoptionAndMismatch pins QUAL-2: an exact same-owner retry
// adopts the recorded pending content, while a content mismatch refuses with
// the typed mismatch error and no mutation.
func TestF04SameOwnerAdoptionAndMismatch(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	binding := &authority.AdmissionBinding{Kind: "recovery", ID: "adopt", Generation: 1}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "adopt", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: binding}
	p0 := authority.FencePendingPayload{ControlClass: "recovery", OpID: "adopt", Generation: 1, Request: p1}
	if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: f04JSON(t, p0), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	// Exact same-owner retry: the caller supplies the original P0 slot;
	// RunFenceAppend derives P1 and compares it to the recorded content.
	req := p1
	req.ExpectedSlot = h.SlotHead + 1
	req.Admission = binding
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "adopt", 1, &req, func() error { return nil }); err != nil {
		t.Fatalf("same-owner adoption: %v", err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Stage != "admitted" || head.ControlSlot.ID != "adopt" {
		t.Fatalf("adopted state %+v %v", head.ControlSlot, err)
	}
}

func TestF04SameOwnerContentMismatch(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	binding := &authority.AdmissionBinding{Kind: "recovery", ID: "mismatch", Generation: 1}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "mismatch", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: binding}
	p0 := authority.FencePendingPayload{ControlClass: "recovery", OpID: "mismatch", Generation: 1, Request: p1}
	if _, _, err := fx.operator.Append(ctx, &authority.AppendRequest{Kind: authority.KindFencePending, TenantID: tenant, Payload: f04JSON(t, p0), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}); err != nil {
		t.Fatal(err)
	}
	req := p1
	req.ExpectedSlot = h.SlotHead + 1
	req.Payload = f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "different", Generation: 1, PriorLineage: h.ActiveLineage})
	req.Admission = binding
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "mismatch", 1, &req, func() error { return nil }); !errors.Is(err, records.ErrFenceAppendContentMismatch) {
		t.Fatalf("content mismatch: %v", err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Stage != "pending" || head.ControlSlot.ID != "mismatch" {
		t.Fatalf("mismatch mutated the pending state: %+v %v", head.ControlSlot, err)
	}
}

// TestF04LaterStageExactRetryClearsMarker pins QUAL-3: a later-stage exact
// retry must clear a retained owner marker before reporting success.
func TestF04LaterStageExactRetryClearsMarker(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	binding := &authority.AdmissionBinding{Kind: "recovery", ID: "later", Generation: 1}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "later", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: binding}
	req := p1
	req.ExpectedSlot = h.SlotHead + 1
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "later", 1, &req, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	marker := &records.FencePendingMarker{TenantID: tenant, Kind: "recovery", OpID: "later", Generation: 1, ExpectedSlot: p1.ExpectedSlot, ExpectedAuthorityHead: p1.ExpectedAuthorityHead, Request: f04JSON(t, p1)}
	if err := records.InsertFencePending(ctx, fx.guarded, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "later", 1, &req, func() error { return nil }); err != nil {
		t.Fatalf("later-stage exact retry: %v", err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker not cleared: %+v %v", m, err)
	}
}

// TestF04LaterStageContentMismatch pins QUAL-2's later-stage branch: a
// different expected authority head or payload is a typed content mismatch,
// not an idempotent success.
func TestF04LaterStageContentMismatch(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	binding := &authority.AdmissionBinding{Kind: "recovery", ID: "later-mismatch", Generation: 1}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "later-mismatch", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: binding}
	req := p1
	req.ExpectedSlot = h.SlotHead + 1
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "later-mismatch", 1, &req, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	bad := req
	bad.Payload = f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "different", Generation: 1, PriorLineage: h.ActiveLineage})
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "later-mismatch", 1, &bad, func() error { return nil }); !errors.Is(err, records.ErrFenceAppendContentMismatch) {
		t.Fatalf("later-stage content mismatch: %v", err)
	}
	marker := &records.FencePendingMarker{TenantID: tenant, Kind: "recovery", OpID: "later-mismatch", Generation: 1, ExpectedSlot: p1.ExpectedSlot, ExpectedAuthorityHead: p1.ExpectedAuthorityHead, Request: f04JSON(t, p1)}
	if err := records.InsertFencePending(ctx, fx.guarded, marker); err != nil {
		t.Fatal(err)
	}
	beforeMarker := f04MarkerBytes(t, ctx, fx.guarded, tenant)
	badHead := req
	badHead.ExpectedAuthorityHead = h.AuthorityHead + 1
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "later-mismatch", 1, &badHead, func() error { return nil }); !errors.Is(err, records.ErrFenceAppendContentMismatch) {
		t.Fatalf("later-stage expected-head mismatch: %v", err)
	}
	if after := f04MarkerBytes(t, ctx, fx.guarded, tenant); !bytes.Equal(beforeMarker, after) {
		t.Fatal("expected-head mismatch changed retained marker")
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil || head.ControlSlot.Stage != "admitted" || head.ControlSlot.ID != "later-mismatch" {
		t.Fatalf("mismatch mutated the admitted state: %+v %v", head.ControlSlot, err)
	}
}

func TestF04SecondChainRefusesAndRetainsMarker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]authority.Record) []authority.Record
	}{
		{"altered", func(c []authority.Record) []authority.Record { c[len(c)-2].Payload = json.RawMessage(`{}`); return c }},
		{"truncated", func(c []authority.Record) []authority.Record { return c[:len(c)-1] }},
		{"gapped", func(c []authority.Record) []authority.Record { return append(c[:1:1], c[2:]...) }},
		{"reordered", func(c []authority.Record) []authority.Record { c[0], c[1] = c[1], c[0]; return c }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newPP10ContinuityFixture(t)
			ctx, tenant := fx.http.ctx, fx.http.e.tenant
			h, err := fx.operator.Head(ctx, tenant)
			if err != nil {
				t.Fatal(err)
			}
			p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "second-chain", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "second-chain", Generation: 1}}
			req := p1
			req.ExpectedSlot--
			if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "second-chain", 1, &req, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			marker := &records.FencePendingMarker{TenantID: tenant, Kind: "recovery", OpID: "second-chain", Generation: 1, ExpectedSlot: p1.ExpectedSlot, ExpectedAuthorityHead: p1.ExpectedAuthorityHead, Request: f04JSON(t, p1)}
			if err := records.InsertFencePending(ctx, fx.guarded, marker); err != nil {
				t.Fatal(err)
			}
			before := f04MarkerBytes(t, ctx, fx.guarded, tenant)
			ac := &f04SecondChainAC{Client: fx.operator, mutate: tc.mutate}
			_, err = records.RunFenceAppend(ctx, ac, fx.guarded, "recovery", "second-chain", 1, &req, func() error { return nil })
			if err == nil {
				t.Fatal("changed second chain accepted")
			}
			if ac.calls != 2 || len(ac.verified) != 2 || ac.verified[0] != nil || (tc.name != "truncated" && ac.verified[1] == nil) {
				t.Fatalf("unexpected real chain verifications: calls=%d verifications=%v", ac.calls, ac.verified)
			}
			// A valid signed prefix can pass VerifyChain; the separate full-chain
			// completeness check must still refuse the truncated response.
			if tc.name == "truncated" && !strings.Contains(err.Error(), "pending chain is incomplete") {
				t.Fatalf("truncated chain refused at wrong guard: %v", err)
			}
			if after := f04MarkerBytes(t, ctx, fx.guarded, tenant); !bytes.Equal(before, after) {
				t.Fatal("refusal changed retained marker")
			}
		})
	}
}

func TestF04HistoricalClearedP0DoesNotMaskCurrent(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	old := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: json.RawMessage(`{}`), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead}
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "reuse", 1, old, func() error { return nil }); err == nil {
		t.Fatal("old malformed P1 accepted")
	}
	h, err = fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	p1 := authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "reuse", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 2, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "reuse", Generation: 1}}
	req := p1
	req.ExpectedSlot--
	rec, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "reuse", 1, &req, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.operator.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	var matches []authority.FencePendingPayload
	var slots []uint64
	for _, r := range chain {
		if r.Kind != authority.KindFencePending {
			continue
		}
		var p authority.FencePendingPayload
		if err := json.Unmarshal(r.Payload, &p); err != nil {
			t.Fatal(err)
		}
		if p.ControlClass == "recovery" && p.OpID == "reuse" && p.Generation == 1 {
			matches = append(matches, p)
			slots = append(slots, r.Slot)
		}
	}
	if len(matches) != 2 || slots[0]+1 >= slots[1] || chain[slots[0]].Kind != authority.KindFencePendingClear || slots[1]+1 != rec.Slot || rec.Slot != p1.ExpectedSlot {
		t.Fatalf("unexpected P0-clear-P0-P1 chain: slots=%v P1=%d", slots, rec.Slot)
	}
	// Negative control: the previous first-same-owner lookup would select the
	// first embedded request, whose malformed payload and slot differ from B.
	if matches[0].Request.ExpectedSlot == p1.ExpectedSlot || bytes.Equal(matches[0].Request.Payload, p1.Payload) || matches[1].Request.ExpectedSlot != p1.ExpectedSlot || !bytes.Equal(matches[1].Request.Payload, p1.Payload) {
		t.Fatal("historical-first counterexample not distinguished")
	}
	marker := &records.FencePendingMarker{TenantID: tenant, Kind: "recovery", OpID: "reuse", Generation: 1, ExpectedSlot: p1.ExpectedSlot, ExpectedAuthorityHead: p1.ExpectedAuthorityHead, Request: f04JSON(t, p1)}
	if err := records.InsertFencePending(ctx, fx.guarded, marker); err != nil {
		t.Fatal(err)
	}
	got, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "reuse", 1, &req, func() error { return nil })
	if err != nil || got == nil || got.Slot != rec.Slot {
		t.Fatalf("slot-bound exact retry: record=%+v err=%v", got, err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("current marker not cleared: %+v %v", m, err)
	}
}

// TestF04CallerBindingConflict pins QUAL-2's binding check: a non-nil caller
// admission binding that conflicts with the owner arguments is a typed
// content mismatch, not silently overwritten.
func TestF04CallerBindingConflict(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	h, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	req := &authority.AppendRequest{Kind: authority.KindRecoveryAdmission, TenantID: tenant, Payload: f04JSON(t, authority.RecoveryAdmissionPayload{RecoveryID: "owner", Generation: 1, PriorLineage: h.ActiveLineage}), ExpectedSlot: h.SlotHead + 1, ExpectedAuthorityHead: h.AuthorityHead, Admission: &authority.AdmissionBinding{Kind: "recovery", ID: "other", Generation: 1}}
	if _, err := records.RunFenceAppend(ctx, fx.operator, fx.guarded, "recovery", "owner", 1, req, func() error { return nil }); !errors.Is(err, records.ErrFenceAppendContentMismatch) {
		t.Fatalf("caller binding conflict: %v", err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m != nil {
		t.Fatalf("marker inserted after binding conflict: %+v %v", m, err)
	}
}

// TestF04ExactMarkerClearPreservesForeign pins QUAL-3: the owner clear must
// not delete a marker with the same operation id but a different class or
// generation.
func TestF04ExactMarkerClearPreservesForeign(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	foreign := &records.FencePendingMarker{TenantID: tenant, Kind: "handoff", OpID: "shared", Generation: 2, ExpectedSlot: 5, ExpectedAuthorityHead: 3, Request: json.RawMessage(`{}`)}
	if err := records.InsertFencePending(ctx, fx.guarded, foreign); err != nil {
		t.Fatal(err)
	}
	owner := &records.FencePendingMarker{TenantID: tenant, Kind: "recovery", OpID: "shared", Generation: 1, ExpectedSlot: 4, ExpectedAuthorityHead: 2, Request: json.RawMessage(`{}`)}
	if err := records.ClearFencePendingExact(ctx, fx.guarded, owner); err != nil {
		t.Fatal(err)
	}
	m, err := records.PendingFence(ctx, fx.guarded, tenant)
	if err != nil || m == nil || m.Kind != "handoff" || m.Generation != 2 {
		t.Fatalf("foreign marker lost: %+v %v", m, err)
	}
}
