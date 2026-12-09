//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

type q16StorageWitness struct {
	records.RecordsStorage
	deletes atomic.Int64
	clears  atomic.Int64
}

func (w *q16StorageWitness) DeleteVersion(ctx context.Context, key, version string) error {
	w.deletes.Add(1)
	return w.RecordsStorage.DeleteVersion(ctx, key, version)
}

func (w *q16StorageWitness) SetLegalHold(ctx context.Context, key, version string, on bool) error {
	if !on {
		w.clears.Add(1)
	}
	return w.RecordsStorage.SetLegalHold(ctx, key, version, on)
}

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-16-PHYSICAL-COPY", pp10Q16PhysicalCopy})
}

func pp10Q16PhysicalCopy(t *testing.T, r *drillRig) string {
	source := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, source)
	pp10SeedPreservationWitness(t, source)
	baseline := pp10PreservationSnapshot(t, source)
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	_, ack := drillMarkers(t, source)
	drillDump(t, r, source)
	source.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(surfaces[1]), "", http.StatusNoContent)
	copyFx := drillAttach(t, r, source, r.lineage)
	clonedEnv := *copyFx.http.e
	clonedStore := *clonedEnv.st
	clonedStore.DB = copyFx.audit
	clonedEnv.st = &clonedStore
	copyFx.http.e = &clonedEnv
	copyFx.guarded = attachPool(t, r.copyURL, source.guarded)
	storage := make([]*q16StorageWitness, 0, 2)
	for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
		w := &q16StorageWitness{RecordsStorage: fx.http.service.Storage}
		fx.http.service.Storage = w
		ref := fx.http.fixture.ref
		if err := w.DeleteVersion(fx.http.ctx, ref.Key, ref.Version); err == nil {
			t.Fatal("synthetic deletion control unexpectedly succeeded")
		}
		if err := w.SetLegalHold(fx.http.ctx, ref.Key, ref.Version, false); err == nil {
			t.Fatal("synthetic hold-clear control unexpectedly succeeded")
		}
		if w.deletes.Load() != 1 || w.clears.Load() != 1 {
			t.Fatal("storage counters failed positive controls")
		}
		if hold, err := w.LegalHold(fx.http.ctx, ref.Key, ref.Version); err != nil || hold != "ON" {
			t.Fatalf("fixture hold lost: %s %v", hold, err)
		}
		w.deletes.Store(0)
		w.clears.Store(0)
		storage = append(storage, w)
	}
	sourceDB, sourceSystem := q11DatabaseIdentity(t, source, source.audit)
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, copyFx.audit)
	if sourceSystem == copySystem {
		t.Fatal("source and restored copy share system identity")
	}
	for name, pool := range map[string]*pgxpool.Pool{"owner": copyFx.audit, "identity": copyFx.http.identity, "records": copyFx.http.records, "guarded": copyFx.guarded} {
		db, system := q11DatabaseIdentity(t, copyFx, pool)
		if db != copyDB || system != copySystem {
			t.Fatalf("%s pool outside copy", name)
		}
	}
	if got := pp10PreservationSnapshot(t, source); got != baseline {
		t.Fatal("source preservation baseline changed after dump/revoke")
	}
	if got := pp10PreservationSnapshot(t, copyFx); got != baseline {
		t.Fatal("restored preservation baseline differs from source")
	}
	sourceCheck := pp10NewPreservationWitness(t, source)
	copyCheck := pp10NewPreservationWitness(t, copyFx)
	check := func(phase string) {
		sourceCheck("source " + phase)
		copyCheck("restored " + phase)
		for _, w := range storage {
			if w.deletes.Load() != 0 || w.clears.Load() != 0 {
				t.Fatalf("%s: storage delete/hold-clear attempted", phase)
			}
		}
		for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
			ref := fx.http.fixture.ref
			if hold, err := fx.http.service.Storage.LegalHold(fx.http.ctx, ref.Key, ref.Version); err != nil || hold != "ON" {
				t.Fatalf("%s fixture hold: %s %v", phase, hold, err)
			}
		}
	}
	check("witness controls")
	if state := records.NewAuthorityGate(copyFx.serving).GateStateFor(copyFx.http.ctx, copyFx.http.records, copyFx.http.e.tenant); state != records.GateClosedConflict {
		t.Fatalf("stale gate %s", state)
	}
	for _, s := range surfaces {
		allows := pp10SurfaceAllows(t, copyFx, s)
		if body := pp10SurfaceRead(t, copyFx, s, http.StatusServiceUnavailable); body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, copyFx, s) != allows {
			t.Fatalf("stale %s refusal", s.ID)
		}
		check("stale refusal " + s.ID)
	}
	svc := replayRecovery(t, copyFx)
	id, generation, err := svc.Admission(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	check("admission")
	for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
		for _, s := range surfaces {
			allows := pp10SurfaceAllows(t, fx, s)
			if body := pp10SurfaceRead(t, fx, s, http.StatusServiceUnavailable); body != "{\"error\":\"unavailable\"}\n" || pp10SurfaceAllows(t, fx, s) != allows {
				t.Fatalf("admitted %s refusal", s.ID)
			}
			check("admitted refusal " + s.ID)
		}
	}
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest()}); err == nil {
		t.Fatal("drain without evidence accepted")
	}
	check("refused drain")
	sourceBarrier := pp10PositiveBarrier(t, source, id, generation)
	copyBarrier := pp10PositiveBarrier(t, copyFx, id, generation)
	proof := mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarrier})
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatal(err)
	}
	check("drain")
	capture, err := svc.CaptureAndFence(copyFx.http.ctx, copyFx.http.e.tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture.ImagePosition != ack || len(capture.Gap) != 1 {
		t.Fatalf("unexpected recovery gap: image=%d ack=%d length=%d", capture.ImagePosition, ack, len(capture.Gap))
	}
	check("capture")
	step := pp10ReplayExactRevoke(t, copyFx, capture.Gap[0], "q16-copy-revoke", "", 0)
	if err := svc.Step(copyFx.http.ctx, copyFx.http.e.tenant, id, capture.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, copyFx, id, generation, capture.FenceID, step, true, true)
	check("replay")
	if err := svc.Invalidate(copyFx.http.ctx, copyFx.http.e.tenant, id, capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: surfaces[1].Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	check("invalidation")
	// S6 has not run: retain each image's own checkpoint, not an assumed
	// common position. Read the guarded pool against this owner baseline below.
	type checkpoint struct {
		position, acked uint64
		digest          []byte
	}
	checkpointFor := func(fx *pp10ContinuityFixture, pool *pgxpool.Pool) checkpoint {
		t.Helper()
		var c checkpoint
		if err := pool.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&c.position, &c.acked, &c.digest); err != nil {
			t.Fatalf("checkpoint read: %v", err)
		}
		return c
	}
	sourceCheckpoint := checkpointFor(source, source.audit)
	copyCheckpoint := checkpointFor(copyFx, copyFx.audit)
	gapEnd := capture.Gap[len(capture.Gap)-1]
	if sourceCheckpoint.position != gapEnd.Position || sourceCheckpoint.acked != gapEnd.Position || !bytes.Equal(sourceCheckpoint.digest, gapEnd.Digest[:]) || copyCheckpoint.position != gapEnd.Position || copyCheckpoint.acked != capture.ImagePosition || !bytes.Equal(copyCheckpoint.digest, capture.ImageDigest[:]) {
		t.Fatal("pre-S6 image checkpoints do not match captured recovery history")
	}
	if err := svc.Attest(copyFx.http.ctx, copyFx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	check("attestation")
	// The positive barriers keep serving logins disabled until completed
	// requalification; guarded observations do not readmit drained logins.
	head, err := copyFx.operator.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatalf("pre-completion recovery owner not active: err=%v", err)
	}
	chain, err := copyFx.operator.Chain(copyFx.http.ctx, copyFx.http.e.tenant, 0)
	if err != nil {
		t.Fatalf("pre-completion chain read: %v", err)
	}
	if err := copyFx.operator.VerifyChain(chain, head); err != nil {
		t.Fatalf("pre-completion chain verification: %v", err)
	}
	if len(chain) == 0 || uint64(len(chain)) != head.SlotHead {
		t.Fatal("pre-completion chain is not complete")
	}
	var att *authority.Record
	for i := range chain {
		if chain[i].Slot != uint64(i+1) || chain[i].TenantID != copyFx.http.e.tenant {
			t.Fatal("pre-completion chain slot or tenant mismatch")
		}
		if chain[i].Position == head.AuthorityHead && chain[i].Kind == authority.KindRecoveryAttestation {
			att = &chain[i]
		}
	}
	var payload authority.RecoveryAttestationPayload
	if att == nil || json.Unmarshal(att.Payload, &payload) != nil || !head.AttestationHead || att.Digest != head.AuthorityHeadDigest || payload.RecoveryID != id || payload.Generation != generation || payload.FenceID != capture.FenceID || payload.GapFrom != capture.ImagePosition+1 || payload.GapTo != capture.Gap[len(capture.Gap)-1].Position || payload.PostRecoveryDigest != head.PostRecoveryDigest {
		t.Fatal("pre-completion positioned attestation mismatch")
	}
	// Observations are sequential, not atomic with gate evaluation. The
	// authenticated head and signed chain endpoint are checked around them.
	for _, image := range []struct {
		name       string
		fx         *pp10ContinuityFixture
		db, system string
		want       checkpoint
	}{{"source", source, sourceDB, sourceSystem, sourceCheckpoint}, {"restored", copyFx, copyDB, copySystem, copyCheckpoint}} {
		fx := image.fx
		tx, err := fx.guarded.Begin(fx.http.ctx)
		if err != nil {
			t.Fatalf("%s guarded begin: %v", image.name, err)
		}
		var db, system string
		var got checkpoint
		err = tx.QueryRow(fx.http.ctx, `SELECT current_database(), system_identifier::text FROM pg_control_system()`).Scan(&db, &system)
		if err == nil {
			err = tx.QueryRow(fx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&got.position, &got.acked, &got.digest)
		}
		rollbackErr := tx.Rollback(fx.http.ctx)
		if err != nil || rollbackErr != nil || db != image.db || system != image.system || got.position != image.want.position || got.acked != image.want.acked || !bytes.Equal(got.digest, image.want.digest) {
			t.Fatalf("%s guarded identity/checkpoint mismatch: read=%v rollback=%v", image.name, err, rollbackErr)
		}
		servingHead, servingErr := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
		if servingErr != nil {
			var api *authority.APIError
			if !errors.As(servingErr, &api) || (api.Code != "forbidden" && api.Code != "cas_stale") || api.Head == nil {
				t.Fatalf("%s serving snapshot unavailable (inconclusive): %v", image.name, servingErr)
			}
		}
		if servingHead.GenesisDigest != head.GenesisDigest || servingHead.SlotHead != head.SlotHead || servingHead.AuthorityHead != head.AuthorityHead || servingHead.AuthorityHeadDigest != head.AuthorityHeadDigest || servingHead.ControlSlot != head.ControlSlot || !servingHead.RecoveryActive {
			t.Fatalf("%s serving snapshot does not match operator recovery head", image.name)
		}
		if state := records.NewAuthorityGate(fx.serving).GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); state != records.GateRecoveryPending {
			t.Fatalf("%s pre-completion gate = %s, want recovery pending", image.name, state)
		}
		t.Logf("%s guarded checkpoint and serving snapshot observed before RECOVERY_PENDING; separate calls, not atomic", image.name)
	}
	after, err := copyFx.operator.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || !reflect.DeepEqual(after, head) {
		t.Fatalf("pre-completion operator head changed during observations: %v", err)
	}
	afterChain, err := copyFx.operator.Chain(copyFx.http.ctx, copyFx.http.e.tenant, 0)
	if err != nil || copyFx.operator.VerifyChain(afterChain, after) != nil || len(afterChain) != len(chain) || afterChain[len(afterChain)-1].Digest != chain[len(chain)-1].Digest {
		t.Fatalf("pre-completion signed chain endpoint changed: %v", err)
	}
	check("pre-completion guarded observations")
	if err := svc.Complete(copyFx.http.ctx, copyFx.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, copyFx, id, generation, capture.Gap)
	check("S6 and completion")
	pp10ReopenAfterQualification(t, copyFx, copyBarrier)
	for _, s := range []pp10Surface{surfaces[0], surfaces[2], surfaces[3]} {
		pp10SurfaceRead(t, copyFx, s, http.StatusOK)
		check("reopened " + s.ID)
	}
	return fmt.Sprintf("source-preservation and restored-preservation eight-family exact equality with database and synthetic storage witnesses across stale/admission refusals and physical copy recovery; source=%s/%s copy=%s/%s", sourceDB, sourceSystem, copyDB, copySystem)
}
