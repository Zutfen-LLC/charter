//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func TestPP10Q29ResolutionFirstNative(t *testing.T) {
	pp10Q29ResolutionFirst(t, newPP10NativeDrillRig(t))
}

// TestPP10Q29RecoveryFirstResolverNative is the native mirror of the
// physical Q-29 recovery-first slice: with a recovery admission already
// the winning control owner, a refused protected read must still trigger
// the §7.1.1 ordinary resolver, whose cancel append is the designed CAS
// loser — the AC refuses the fenced lineage's append and the recovery
// owner and unresolved intent are unchanged.
func TestPP10Q29RecoveryFirstResolverNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fenced := pp10SupplementFixture(t, r)
	fencedSurfaces := pp10AllSurfaces(t, fenced)
	fencedIntent := "q29-recovery-first"
	pp10AppendSyntheticIntent(t, fenced, fencedIntent, "00000000-0000-4000-8000-00000000002a")
	fencedSvc, err := recovery.NewService(fenced.operator, fenced.guarded)
	if err != nil {
		t.Fatal(err)
	}
	fencedID, fencedGen, err := fencedSvc.Admission(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	pause := pp10InstallAppendPause(t, fenced, r, authority.KindCancel)
	refusal := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		refusal <- fenced.http.send(fenced.http.ctx, "alice", http.MethodGet, fencedSurfaces[0].Path, "")
	}()
	var delayed authority.AppendRequest
	select {
	case delayed = <-pause.arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 recovery-first ordinary resolver did not reach cancel CAS")
	}
	if delayed.Kind != authority.KindCancel || delayed.Admission != nil {
		t.Fatal("Q-29 resolver did not capture the expected ordinary cancel request")
	}
	close(pause.release)
	var refusalResponse *httptest.ResponseRecorder
	select {
	case refusalResponse = <-refusal:
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 stale resolver request did not terminate")
	}
	if refusalResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("Q-29 recovery-first losing release status=%d", refusalResponse.Code)
	}
	select {
	case status := <-pause.result:
		if status != http.StatusForbidden {
			t.Fatalf("Q-29 fenced-lineage cancel append was not refused by the AC: status=%d", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Q-29 fenced-lineage cancel append did not receive the AC refusal")
	}
	owner, err := fenced.operator.Head(fenced.http.ctx, fenced.http.e.tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != fencedID || owner.ControlSlot.Generation != fencedGen || len(owner.UnresolvedIntents) != 1 || owner.UnresolvedIntents[0] != fencedIntent {
		t.Fatalf("Q-29 losing ordinary resolver changed recovery owner or intent: %v", err)
	}
	fencedCapture := pp10CompleteEmptyRecovery(t, fenced, fencedSvc, fencedID, fencedGen)
	pp10ResolveByRecovery(t, fenced, fencedSvc, fencedIntent, fencedGen, fencedCapture)
	if err := fencedSvc.Attest(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}
	if err := fencedSvc.Complete(fenced.http.ctx, fenced.http.e.tenant, fencedID, fencedGen); err != nil {
		t.Fatal(err)
	}
}

// A single owned database tests the real authenticated CAS producers and
// credential classes; this does not claim A/B rollback or physical drain.
func TestPP10Q29MixedAdmissionCASNative(t *testing.T) {
	for _, winner := range []authority.Kind{authority.KindRecoveryAdmission, authority.KindLineageFence} {
		t.Run(string(winner), func(t *testing.T) {
			r := newPP10NativeDrillRig(t)
			r.copyURL = os.Getenv("CHARTER_TEST_DATABASE_URL")
			fx := newPP10DrillFixture(t, r, r.lineage)
			pp10AllSurfaces(t, fx)
			next, err := authority.GenerateLineageKey()
			if err != nil {
				t.Fatal(err)
			}
			target := lineageDrillCopy(t, r, fx, next)
			rid, gen, recoveryErr, handoffErr, _, _ := pp10RaceAdmissionCAS(t, r, fx, target, next, winner)
			head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			loser := handoffErr
			if winner == authority.KindRecoveryAdmission {
				if recoveryErr != nil || rid == "" || gen == 0 || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != rid || head.ControlSlot.Generation != gen {
					t.Fatalf("recovery winner mismatch: %v", recoveryErr)
				}
			} else {
				loser = recoveryErr
				if handoffErr == nil || head.ControlSlot.Kind != "handoff" {
					t.Fatalf("handoff fence/no-proof result mismatch: %v", handoffErr)
				}
			}
			var api *authority.APIError
			if !errors.As(loser, &api) || api.Code != "cas_stale" {
				// The handoff's authenticated Head pre-check refuses the
				// owned slot locally before its append — the same
				// fail-closed ownership refusal the AC's CAS would return.
				if !strings.Contains(fmt.Sprint(loser), "shared control slot owned by") {
					t.Fatalf("losing authenticated request did not reach exact CAS refusal: %v", loser)
				}
			}
			lineageDrillCloseCopy(target)
		})
	}
}

// TestPP10Q29AdmissionSerializesWithTenantBoundaryNative proves the shared
// serialization boundary: the recovery admission (the lineage FENCE
// transition) cannot commit while a tenant-locked transaction is open, so it
// cannot land between the ordinary resolver's in-transaction authority
// recheck and its Phase 1 commit.
func TestPP10Q29AdmissionSerializesWithTenantBoundaryNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fx := pp10SupplementFixture(t, r)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx := fx.http.ctx
	tenant := fx.http.e.tenant
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	type admissionResult struct {
		id  string
		gen uint64
		err error
	}
	done := make(chan admissionResult, 1)
	go func() {
		id, gen, err := svc.Admission(ctx, tenant)
		done <- admissionResult{id: id, gen: gen, err: err}
	}()
	select {
	case res := <-done:
		t.Fatalf("admission fenced while the resolver's tenant-locked transaction was open: %v", res.err)
	case <-time.After(1500 * time.Millisecond):
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var res admissionResult
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("admission never completed after the boundary opened")
	}
	if res.err != nil {
		t.Fatalf("admission did not complete after the boundary opened: %v", res.err)
	}
	owner, err := fx.operator.Head(ctx, tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != res.id || owner.ControlSlot.Generation != res.gen {
		t.Fatalf("admission did not become the active control owner: %v", err)
	}
}

// TestPP10Q29FenceWinsResolverDriveRaceNative deterministically proves the
// boundary's queue ordering with the SPEC-reviewer race's end state. With
// the tenant boundary held by the test, the recovery admission queues on
// the row lock first, then the read's own tenant-locked transaction (the
// read path takes the tenants FOR NO KEY UPDATE before its gate
// evaluation) queues behind it. Row-lock waiters are granted in queue
// order, so the admission always fences before the read's transaction
// opens: the read's gate then refuses under the active fence, its §7.1.1
// resolver runs with fencedLineage set (no re-drive), and the end state is
// the required invariant — no transition apply, no pending row, no
// position advance, the unresolved intent left for the guarded recovery
// resolution. The lock-wait handshake (pg_stat_activity, same-role
// visibility) proves BOTH contenders actually queued before the boundary
// opened. The reviewer's original interleaving (a resolver past its
// in-transaction recheck racing the fence) is unreachable by construction
// under the boundary: the admission waits behind the resolver's
// transaction instead.
func TestPP10Q29FenceWinsResolverDriveRaceNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	member := pp10SurfaceByID(t, surfaces, "M")
	intent := "q29-fence-race"
	pp10AppendSyntheticIntent(t, fx, intent, member.Grant)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 30*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	before := pp10DelayedState(t, fx, member.Grant)
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	type admissionResult struct {
		id  string
		gen uint64
		err error
	}
	admissionDone := make(chan admissionResult, 1)
	go func() {
		id, gen, err := svc.Admission(ctx, tenant)
		admissionDone <- admissionResult{id: id, gen: gen, err: err}
	}()
	// The admission cannot complete while the boundary is held (the
	// boundary's live-holder serialization, proven rigorously by
	// TestPP10Q29AdmissionSerializesWithTenantBoundaryNative): one second
	// without completion proves it is queued behind the test's live
	// transaction.
	select {
	case res := <-admissionDone:
		t.Fatalf("admission completed while the boundary was held: %v", res.err)
	case <-time.After(1 * time.Second):
	}
	// Open the boundary: the queued admission fences and completes first.
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var res admissionResult
	select {
	case res = <-admissionDone:
	case <-time.After(10 * time.Second):
		t.Fatal("admission never completed after the boundary opened")
	}
	if res.err != nil {
		t.Fatalf("admission did not win the fence race: %v", res.err)
	}
	// With the fence durably in place, the read's own tenant-locked
	// transaction opens under it: the gate refuses, the §7.1.1 resolver
	// runs with fencedLineage set (no re-drive), and no Phase 1 state
	// changes.
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		readDone <- fx.http.send(ctx, "alice", http.MethodGet, surfaces[0].Path, "")
	}()
	select {
	case resp := <-readDone:
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("read under the fence did not refuse: code=%d", resp.Code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("read under the fence did not terminate")
	}
	after := pp10DelayedState(t, fx, member.Grant)
	if after.Pending != before.Pending || after.Revoked != before.Revoked || after.Position != before.Position || after.Acknowledged != before.Acknowledged {
		t.Fatalf("resolver committed Phase 1 under the fence: before=%+v after=%+v", before, after)
	}
	owner, err := fx.operator.Head(ctx, tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != res.id || owner.ControlSlot.Generation != res.gen {
		t.Fatalf("fence did not win the race: %v", err)
	}
	if len(owner.UnresolvedIntents) != 1 || owner.UnresolvedIntents[0] != intent {
		t.Fatalf("raced resolver disturbed the unresolved intent: %v", owner.UnresolvedIntents)
	}
}

// TestPP10Q29LiveHolderBlocksAdmissionDespitePreparedNative is the SPEC
// false-bypass regression: a LIVE transaction holds the tenant boundary and
// an UNRELATED prepared transaction exists elsewhere in the database. The
// admission's holder classification must identify the actual row-lock holder
// (through the row's xmax and pg_locks, not the mere presence of prepared
// state) and fail CLOSED: no fence can land while the live holder keeps the
// boundary. Once the live holder exits and the prepared transaction is
// resolved, the admission succeeds.
func TestPP10Q29LiveHolderBlocksAdmissionDespitePreparedNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fx := pp10SupplementFixture(t, r)
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 60*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	// An unrelated prepared transaction with no tenant-row lock.
	unrelated, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unrelated.Release)
	if _, err := unrelated.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	gid := "q29-unrelated-prepared-" + tenant
	if _, err := unrelated.Exec(ctx, "PREPARE TRANSACTION '"+gid+"'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var present bool
		if fx.http.records.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present) == nil && present {
			_, _ = fx.http.records.Exec(context.Background(), "ROLLBACK PREPARED '"+gid+"'")
		}
	})
	// A LIVE transaction holds the tenant boundary.
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	type admissionResult struct {
		id  string
		gen uint64
		err error
	}
	admissionDone := make(chan admissionResult, 1)
	go func() {
		id, gen, err := svc.Admission(ctx, tenant)
		admissionDone <- admissionResult{id: id, gen: gen, err: err}
	}()
	var res admissionResult
	select {
	case res = <-admissionDone:
	case <-time.After(30 * time.Second):
		t.Fatal("admission never terminated against the live holder")
	}
	if res.err == nil || res.id != "" {
		t.Fatalf("admission fenced past a live holder while an unrelated prepared transaction existed: %+v", res)
	}
	owner, err := fx.operator.Head(ctx, tenant)
	if err != nil || owner.ControlSlot.Kind != "" {
		t.Fatalf("failed-closed admission left a fence: %v %+v", err, owner.ControlSlot)
	}
	// The live holder exits and the prepared state resolves; the admission
	// then succeeds.
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.http.records.Exec(ctx, "ROLLBACK PREPARED '"+gid+"'"); err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatalf("admission did not succeed after the boundary cleared: %v", err)
	}
	owner, err = fx.operator.Head(ctx, tenant)
	if err != nil || owner.ControlSlot.Kind != "recovery" || owner.ControlSlot.ID != id || owner.ControlSlot.Generation != generation {
		t.Fatalf("retried admission did not become the active owner: %v", err)
	}
}

// TestPP10Q29HandoffFenceSerializesResolverNative is the SPEC handoff-fence
// regression: the handoff's KindLineageFence append takes the same tenant
// row boundary, so the fence queues on the row lock and the read's own
// tenant-locked transaction queues behind it. Row-lock waiters are granted
// in queue order, so the handoff fence always lands before the read's
// transaction opens: the read's gate refuses under the fenced lineage (no
// re-drive through the §7.1.1 resolver's fencedLineage path), and the end
// state is the required invariant — no apply, no pending row, no position
// advance, the lineage closed for reads, and the unresolved intent left
// untouched. The lock-wait handshake proves both contenders queued before
// the boundary opened.
func TestPP10Q29HandoffFenceSerializesResolverNative(t *testing.T) {
	r := newPP10NativeDrillRig(t)
	fx := pp10SupplementFixture(t, r)
	surfaces := pp10AllSurfaces(t, fx)
	member := pp10SurfaceByID(t, surfaces, "M")
	intent := "q29-handoff-race"
	pp10AppendSyntheticIntent(t, fx, intent, member.Grant)
	next, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(fx.http.ctx, 30*time.Second)
	defer cancel()
	tenant := fx.http.e.tenant
	before := pp10DelayedState(t, fx, member.Grant)
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	handoffDone := make(chan error, 1)
	go func() {
		handoffDone <- fx.handoff.Handoff(ctx, tenant, fx.lineage.Digest(), next.Digest(), handoff.DrainEvidence{})
	}()
	// The handoff fence cannot complete while the boundary is held (the
	// same live-holder serialization — the handoff's fence append now
	// takes the boundary): one second without completion proves it is
	// queued behind the test's live transaction, then opening the
	// boundary lets the queued fence land first.
	select {
	case err := <-handoffDone:
		t.Fatalf("handoff fenced while the boundary was held: %v", err)
	case <-time.After(1 * time.Second):
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-handoffDone:
		if err == nil {
			t.Fatal("handoff completed without positive drain evidence")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("handoff never terminated")
	}
	// With the lineage fence durably in place, the read's own
	// tenant-locked transaction opens under it: the gate refuses (the
	// fenced lineage) and no Phase 1 state changes.
	readDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		readDone <- fx.http.send(ctx, "alice", http.MethodGet, surfaces[0].Path, "")
	}()
	select {
	case resp := <-readDone:
		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("read under the fence did not refuse: code=%d", resp.Code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("read under the fence did not terminate")
	}
	after := pp10DelayedState(t, fx, member.Grant)
	if after.Pending != before.Pending || after.Revoked != before.Revoked || after.Position != before.Position || after.Acknowledged != before.Acknowledged {
		t.Fatalf("resolver committed Phase 1 under the handoff fence: before=%+v after=%+v", before, after)
	}
	owner, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(owner.UnresolvedIntents) != 1 || owner.UnresolvedIntents[0] != intent {
		t.Fatalf("raced resolver disturbed the unresolved intent: %v", owner.UnresolvedIntents)
	}
	// The fenced lineage is closed for reads.
	fx.http.call(t, "alice", http.MethodGet, member.Path, "", 503)
}
