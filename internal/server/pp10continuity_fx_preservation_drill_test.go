//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-FX-PRESERVATION", f8PreservationRow})
}

// The row must fail closed until all three cells are implemented. In
// particular, never attach the accepted Q-16 K1 copy as a serving stack.
func f8PreservationRow(t *testing.T, r *drillRig) string {
	// Registered first so it runs last (LIFO). Machine-readable custody
	// contract naming the test-owned SQL objects; Docker resources stay
	// controller-side and runtime cleanup is controller-proven per
	// execution/SOP-fx-run.md — this row does not claim teardown ran.
	var acObserver *f8ACObserver
	t.Cleanup(func() {
		contract := map[string]any{
			"version": "pp10-fx-custody-v1", "row_id": "Q-FX-PRESERVATION",
			"producer_sha":     os.Getenv("PP10_PRODUCER_SHA"),
			"test_owned":       []string{"witness_triggers", "witness_function", "witness_sequence"},
			"controller_owned": []string{"containers", "network", "volumes"},
			"partial_setup":    "per_resource_t_cleanup",
			"namespace":        "controller-must-bind",
			"cleanup_proven":   false, "test_failed": t.Failed(),
			"controller_obligations": []string{"capture-exact-owned-acquisitions", "preserve-and-hash-evidence", "remove-only-exact-owned-resources", "verify-each-runtime-absence", "fail-closed-on-unknown"},
		}
		if acObserver != nil {
			acObserver.mu.Lock()
			decodeErr := acObserver.decodeErr
			acObserver.mu.Unlock()
			if decodeErr != nil {
				t.Errorf("F8 AC observer request decode error: %v", decodeErr)
			}
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q-fx-preservation.json")
			f, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr == nil {
				_, err = f.Write(append(raw, '\n'))
				if cerr := f.Close(); err == nil {
					err = cerr
				}
			} else {
				err = ferr
			}
		}
		if err == nil {
			t.Logf("F8_CLEANUP_CONTRACT %s", raw)
		} else {
			t.Errorf("F8 custody contract artifact: %v", err)
		}
	})
	// Q-16-ac.01: wrap the shared rig transport before any AC client is
	// constructed, so every serving K1/K2 and operator append attempt is
	// observed. Docker namespaced resources stay controller-side; this
	// observes only the AC requests this test process issues.
	observer := f8ObserveACAppends(t, r)
	acObserver = observer
	source := newPP10DrillFixture(t, r, r.lineage)
	// Fixture-setup approval window for the final AC census: pp10AllSurfaces
	// performs one KindApprove transition per seeded surface (M/I/L/A) on the
	// open source stack. The census binds approvals to exactly this window
	// (observer seqs in (setupStart, setupEnd]) and count; no hard-coded seq.
	setupStart := observer.total()
	surfaces := pp10AllSurfaces(t, source)
	setupEnd := observer.total()
	pp10SeedPreservationWitness(t, source)
	baseline := pp10PreservationSnapshot(t, source)
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	pp10RequireGateState(t, source, records.GateOpenCurrent)
	sourceDB, sourceSystem := q11DatabaseIdentity(t, source, source.http.e.st.DB)
	position, ack := drillMarkers(t, source)
	head, chain := f8Chain(t, source)
	if position != ack || ack != head.AuthorityHead {
		t.Fatal("F8 checkpoint is not at the authenticated authority head")
	}
	if pp10PreservationSnapshot(t, source) != baseline {
		t.Fatal("F8 healthy controls changed preservation baseline")
	}
	f8ResetSourcePools(source)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	f8ResetSourcePools(source)
	source.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(surfaces[1]), "", http.StatusNoContent)
	advanced, advancedChain := f8Chain(t, source)
	if advanced.AuthorityHead != head.AuthorityHead+1 {
		t.Fatal("F8 revoke did not advance exactly one position")
	}
	// Requests above have completed. No handler or background worker is
	// running while the controller stops and restores the source cluster.
	f8ResetSourcePools(source)
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	f8ResetSourcePools(source)
	db, system := q11DatabaseIdentity(t, source, source.http.e.st.DB)
	p, a := drillMarkers(t, source)
	restoredHead, restoredChain := f8Chain(t, source)
	if db != sourceDB || system != sourceSystem || p != position || a != ack || !reflect.DeepEqual(restoredHead, advanced) || !reflect.DeepEqual(restoredChain, advancedChain) || len(restoredChain) <= len(chain) || !reflect.DeepEqual(restoredChain[:len(chain)], chain) || pp10PreservationSnapshot(t, source) != baseline {
		t.Fatal("F8 source rollback identity, checkpoint, AC, or preservation mismatch")
	}
	pp10RequireGateState(t, source, records.GateClosedConflict)

	// The driver dumps the stale source and restores pgB before either new
	// witness exists. Only a copy-owner observer is built here, never K1.
	drillDump(t, r, source)
	owner := attachOwnerPool(t, r.copyURL, source.http.records)
	copyHTTP := *source.http
	copyEnv, copyStore := *source.http.e, *source.http.e.st
	copyStore.DB = owner
	copyEnv.st = &copyStore
	copyHTTP.e = &copyEnv
	copyHTTP.records, copyHTTP.identity, copyHTTP.h, copyHTTP.foreign = nil, nil, nil, nil
	copyFx := &pp10ContinuityFixture{http: &copyHTTP, audit: owner, operator: source.operator}
	copyDB, copySystem := q11DatabaseIdentity(t, copyFx, owner)
	if copySystem == sourceSystem || copyDB == "" || pp10PreservationSnapshot(t, copyFx) != baseline {
		t.Fatal("F8 restored copy identity or preservation baseline mismatch")
	}
	for _, fx := range []*pp10ContinuityFixture{source, copyFx} {
		var witnesses int
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relname='pp10_preservation_write_witness'`).Scan(&witnesses); err != nil || witnesses != 0 {
			t.Fatalf("F8 archive contains witness before installation: %d %v", witnesses, err)
		}
	}
	sourceWitness := f8InstallWitness(t, source)
	copyWitness := f8InstallWitness(t, copyFx)
	// Q-16-disclosure.01: attach the additive per-instance storage witness
	// before any measured refusal and calibrate each counter on an isolated
	// sacrificial version.
	sourceStorage := f8AttachStorageWitness(t, source.http.service, "source")
	f8CalibrateStorageWitness(t, source.http.ctx, sourceStorage, "source")
	var targetStorage *f8StorageWitness
	check := func(phase string) {
		t.Helper()
		sourceWitness.check(t, "source "+phase)
		copyWitness.check(t, "copy "+phase)
		f8RequireNoStorageWrites(t, sourceStorage, "source "+phase)
		ref := source.http.fixture.ref
		storage := source.http.service.Storage
		hold, err := storage.LegalHold(source.http.ctx, ref.Key, ref.Version)
		if err != nil || hold != "ON" {
			t.Fatalf("F8 %s: fixture hold %q: %v", phase, hold, err)
		}
		if err := storage.Head(source.http.ctx, ref.Key, ref.Version); err != nil {
			t.Fatalf("F8 %s: fixture version absent: %v", phase, err)
		}
		if targetStorage != nil {
			f8RequireNoStorageWrites(t, targetStorage, "target "+phase)
			targetHold, targetErr := targetStorage.LegalHold(copyFx.http.ctx, ref.Key, ref.Version)
			if targetErr != nil || targetHold != "ON" {
				t.Fatalf("F8 %s: target fixture hold %q: %v", phase, targetHold, targetErr)
			}
			if headErr := targetStorage.Head(copyFx.http.ctx, ref.Key, ref.Version); headErr != nil {
				t.Fatalf("F8 %s: target fixture version absent: %v", phase, headErr)
			}
		}
	}
	check("installed witnesses")
	for _, s := range surfaces {
		check("before stale " + s.ID)
		staleHead, staleChain := f8Chain(t, source)
		f8RequireNoAppendAttempts(t, observer, "stale "+s.ID, func() { drillRequireClosedRelease(t, source, s) })
		staleHeadAfter, staleChainAfter := f8Chain(t, source)
		if !reflect.DeepEqual(staleChain, staleChainAfter) || !reflect.DeepEqual(staleHeadAfter, staleHead) {
			t.Fatal("F8 stale window changed the signed chain")
		}
		check("after stale " + s.ID)
	}

	// The guarded recovery writer is not a serving identity and does not
	// carry K1 into pgB. Its operator is the separately authenticated client.
	copyFx.guarded = attachPool(t, r.copyURL, source.guarded)
	svc := replayRecovery(t, copyFx)
	check("before admission")
	admStart := observer.total()
	id, generation, err := svc.Admission(copyHTTP.ctx, copyEnv.tenant)
	admEnd := observer.total()
	if err != nil {
		t.Fatal(err)
	}
	check("after admission")
	active, _ := f8Chain(t, source)
	if !active.RecoveryActive || active.ControlSlot.Kind != "recovery" || active.ControlSlot.ID != id || active.ControlSlot.Generation != generation {
		t.Fatal("F8 admission did not establish the exact recovery owner")
	}
	pp10RequireGateState(t, source, records.GateRecoveryPending)
	for _, s := range surfaces {
		check("before admitted " + s.ID)
		admHead, admChain := f8Chain(t, source)
		f8RequireNoAppendAttempts(t, observer, "admitted "+s.ID, func() { drillRequireClosedRelease(t, source, s) })
		admHeadAfter, admChainAfter := f8Chain(t, source)
		if !reflect.DeepEqual(admChain, admChainAfter) || !reflect.DeepEqual(admHeadAfter, admHead) {
			t.Fatal("F8 admitted window changed the signed chain")
		}
		check("after admitted " + s.ID)
	}
	check("before source barrier")
	sourceBarrier := pp10PositiveBarrier(t, source, id, generation)
	check("after source barrier")
	// The old identity login is excluded from pgA by the same recorded
	// barrier treatment as the serving login — the v4 design requires
	// neither old login reenabled, and pgB already gets this for both
	// roles. Attempt 2 proved the enumeration's exclusion standard
	// failed closed on the missing identity exclusion (CanLogin:true,
	// Sessions:1 at enumerate time).
	identityBarrier := f8PositiveBarrierRole(t, source, id, generation, source.http.identity)
	check("after source identity barrier")
	seenRoles := map[string]bool{}
	copyBarriers := []f8CopyBarrier{}
	for _, pool := range []*pgxpool.Pool{source.http.records, source.http.identity} {
		role := pool.Config().ConnConfig.User
		if !seenRoles[role] {
			seenRoles[role] = true
			copyBarriers = append(copyBarriers, f8ExcludeCopiedRole(t, r, copyFx, pool, id, generation, source.lineage.Digest()))
			check("after copy barrier " + role)
		}
	}
	t.Logf("F8_RECOVERY_BARRIERS %s", mustPP10JSON(t, map[string]any{"source": sourceBarrier, "source_identity": identityBarrier, "copy": copyBarriers}))
	// Custody is separate from either database and the controller stores. The
	// successor is not yet attached to any client or serving stack.
	keyPath, next := q07Custody(t, r, source.lineage)
	if keyPath == "" || next.Digest() == source.lineage.Digest() {
		t.Fatal("F8 successor custody or lineage separation failed")
	}

	// Close the Step-B gap first: every excluded old login is enumerated
	// with its complete role membership on each image, and no excluded role
	// reaches the image owner through any membership path.
	f8EnumerateBarrierRoles(t, source, sourceBarrier, identityBarrier, copyFx, copyBarriers)

	// Fresh target-only pgB credentials, created only now by the separate
	// pgB owner pool. They did not exist at either checkpoint and never
	// carried or served K1. K2 stays custody-file only.
	target := copyFx
	oldRecords := f8OldCredential{Role: source.http.records.Config().ConnConfig.User, Password: source.http.records.Config().ConnConfig.Password}
	oldIdentity := f8OldCredential{Role: source.http.identity.Config().ConnConfig.User, Password: source.http.identity.Config().ConnConfig.Password}
	r2 := f8CreateTargetLogin(t, r, copyWitness, "records", oldRecords, oldIdentity)
	i2 := f8CreateTargetLogin(t, r, copyWitness, "identity", oldRecords, oldIdentity)
	f8CompareRestoredPrivileges(t, copyWitness, oldRecords.Role, r2.Role, f8RecordsPrivilegePairs)
	f8CompareRestoredPrivileges(t, copyWitness, oldIdentity.Role, i2.Role, f8IdentityPrivilegePairs)
	f8ProveIsolation(t, r, copyWitness, []*f8TargetLogin{r2, i2}, []f8OldCredential{oldRecords, oldIdentity})

	// Rebind the restored fixture onto the fresh credentials and compose the
	// real production gated stack over them. K2 is still ungranted:
	// composition must succeed against a genuine authenticated
	// forbidden-with-snapshot head carried by the active recovery owner,
	// never a transport failure.
	target.http.records, target.http.identity = r2.Pool, i2.Pool
	target.lineage = next
	targetService := &records.Service{Store: &records.Store{DB: r2.Pool}, Backend: target.http.fixture, Storage: target.http.fixture, Retained: true, Logf: func(string, ...any) {}}
	targetStorage = f8AttachStorageWitness(t, targetService, "target")
	f8CalibrateStorageWitness(t, target.http.ctx, targetStorage, "target")
	target.http.service = targetService
	k2Serving := authority.NewClient(r.acURL, source.genesis.DeploymentID, source.genesis.GenesisDigest, source.vk, r.transport).WithLineage(next)
	k2Gate := records.NewAuthorityGate(k2Serving)
	drillStartup(t, k2Gate, target.http.ctx)
	f8RequireForbiddenSnapshot(t, k2Serving, source.operator, target.http.ctx, target.http.e.tenant, "recovery", id, generation)
	target.serving = k2Serving
	f8ComposeTarget(t, copyWitness, target, k2Gate)
	check("target composed")

	// Pre-drain: the pgB handler refuses every surface under the exact
	// recovery challenge with the full witness, hold and chain checks.
	pp10RequireGateState(t, target, records.GateRecoveryPending)
	_, preDrainChain := f8Chain(t, target)
	for _, s := range surfaces {
		check("before pre-drain " + s.ID)
		f8RequireNoAppendAttempts(t, observer, "pre-drain "+s.ID, func() { drillRequireClosedRelease(t, target, s) })
		f8RequireUnchangedChain(t, target, preDrainChain)
		check("after pre-drain " + s.ID)
	}

	// Quiesce every target session so the drain observes no outstanding
	// target transaction; the R2 role itself stays LOGIN for reconnection.
	r2.Pool.Reset()
	i2.Pool.Reset()

	// The real drain binds both independently verified old-role barriers.
	drainProof, err := svc.Drain(target.http.ctx, target.http.e.tenant, id, recovery.DrainOptions{
		OldLineageDigest:         source.lineage.Digest(),
		AdmissionBarrierVerified: true,
		Evidence:                 mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarriers}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var census struct {
		Lineage    authority.Digest `json:"lineage"`
		DatabaseID string           `json:"database_system_identifier"`
		Generation uint64           `json:"generation"`
		Prepared   int              `json:"prepared_transactions"`
		Idle       int              `json:"idle_in_transaction"`
	}
	if err := json.Unmarshal(drainProof, &census); err != nil {
		t.Fatal(err)
	}
	var preparedXacts, openXacts int
	if err := target.guarded.QueryRow(target.http.ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&preparedXacts); err != nil || preparedXacts != 0 {
		t.Fatalf("F8 post-drain prepared census: %d %v", preparedXacts, err)
	}
	if err := target.guarded.QueryRow(target.http.ctx, `SELECT count(*) FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.locktype='virtualxid' AND l.mode='ExclusiveLock' AND l.pid<>pg_backend_pid() AND a.datname=current_database() AND a.usename IS NOT NULL`).Scan(&openXacts); err != nil || openXacts != 0 {
		t.Fatalf("F8 post-drain open-transaction census: %d %v", openXacts, err)
	}
	if census.Prepared != 0 || census.Idle != 0 || census.DatabaseID != copySystem || census.Generation != generation || census.Lineage != source.lineage.Digest() {
		t.Fatalf("F8 drain proof does not bind the drained image: %+v", census)
	}
	check("drain")

	// Reconnect R2 freshly while both old pgB logins stay excluded, and
	// re-authenticate K2 against the still-active recovery owner.
	r2.Pool.Reset()
	if err := r2.Pool.Ping(target.http.ctx); err != nil {
		t.Fatal(err)
	}
	copyCfg, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	f8RequireExcludedOldLogins(t, target.http.ctx, copyFx.http.e.st.DB, copyCfg.ConnConfig, []f8OldCredential{oldRecords, oldIdentity})
	f8RequireForbiddenSnapshot(t, k2Serving, source.operator, target.http.ctx, target.http.e.tenant, "recovery", id, generation)
	pp10RequireGateState(t, target, records.GateRecoveryPending)
	_, postDrainChain := f8Chain(t, target)
	for _, s := range surfaces {
		check("before post-drain " + s.ID)
		f8RequireNoAppendAttempts(t, observer, "post-drain "+s.ID, func() { drillRequireClosedRelease(t, target, s) })
		f8RequireUnchangedChain(t, target, postDrainChain)
		check("after post-drain " + s.ID)
	}

	// Recovery terminal: the same real capture, the exact single-gap revoke
	// replay, invalidation, attestation and S6 completion.
	capture, err := svc.CaptureAndFence(target.http.ctx, target.http.e.tenant, id, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture.ImagePosition != ack || len(capture.Gap) != 1 {
		t.Fatalf("F8 unexpected recovery gap: image=%d ack=%d gap=%d", capture.ImagePosition, ack, len(capture.Gap))
	}
	check("capture")
	terminalChain := f8RequireChainPrefix(t, target, postDrainChain)
	step := pp10ReplayExactRevoke(t, target, capture.Gap[0], "f8-revoke-replay", "", 0)
	if err := svc.Step(target.http.ctx, target.http.e.tenant, id, capture.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, target, id, generation, capture.FenceID, step, true, true)
	check("replay")
	terminalChain = f8RequireChainPrefix(t, target, terminalChain)
	if err := svc.Invalidate(target.http.ctx, target.http.e.tenant, id, capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: surfaces[1].Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	check("invalidation")
	terminalChain = f8RequireChainPrefix(t, target, terminalChain)
	if err := svc.Attest(target.http.ctx, target.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	check("attestation")
	terminalChain = f8RequireChainPrefix(t, target, terminalChain)
	if err := svc.Complete(target.http.ctx, target.http.e.tenant, id, generation); err != nil {
		t.Fatal(err)
	}
	// v4 stage 5: K2 is still ungranted at S6/completion, so the
	// completed-recovery assertion uses the stage-appropriate
	// CLOSED_LINEAGE gate expectation; OPEN_CURRENT is required later,
	// only after the target acknowledges the handoff grant (below).
	pp10AssertCompletedRecoveryAtGate(t, target, id, generation, capture.Gap, records.GateClosedLineage)
	check("S6 and completion")
	f8RequireChainPrefix(t, target, terminalChain)

	// The recovery owner is cleared and K2 is still ungranted: it must not
	// be called open in this window.
	if state := records.NewAuthorityGate(k2Serving).GateStateFor(target.http.ctx, target.http.e.st.DB, target.http.e.tenant); state != records.GateClosedLineage {
		t.Fatalf("F8 ungranted K2 state=%s, want CLOSED_LINEAGE", state)
	}

	// A fresh handoff owner on the pgB guarded pool: the missing-proof
	// refusal must leave a NEW active handoff owner, not the completed
	// recovery owner. The recovery receipt is not a handoff-owner proof.
	handoffService, err := handoff.NewService(source.operator, target.guarded)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("F8_RECOVERY_SERVICE instance=%p handoff_instance=%p", svc, handoffService)
	handoffOwner, _ := lineageDrillStartHandoff(t, handoffService, target.http.ctx, target.http.e.tenant, source.lineage.Digest(), next.Digest())
	if handoffOwner.ControlSlot.Kind != "handoff" || handoffOwner.ControlSlot.ID == id || handoffOwner.ControlSlot.Generation == 0 {
		t.Fatalf("F8 handoff owner is not a new control owner: %+v", handoffOwner.ControlSlot)
	}
	check("handoff owner")

	// Under the new handoff owner: re-run the positive old-role exclusion on
	// pgA bound to K1/pgA, and independently recheck the pgB exclusions.
	freshProof := pp10PositiveBarrier(t, source, handoffOwner.ControlSlot.ID, handoffOwner.ControlSlot.Generation)
	if freshProof.ControlKind != "handoff" || freshProof.ControlID != handoffOwner.ControlSlot.ID || freshProof.Generation != handoffOwner.ControlSlot.Generation || freshProof.Lineage != source.lineage.Digest() || freshProof.SystemID != sourceBarrier.SystemID || freshProof.Database != sourceBarrier.Database || freshProof.Schema != sourceBarrier.Schema {
		t.Fatalf("F8 fresh handoff barrier does not bind K1/pgA/handoff owner: %+v", freshProof)
	}
	f8ReexcludeCopiedRoles(t, r, target, []f8OldCredential{oldRecords, oldIdentity}, handoffOwner.ControlSlot.ID, handoffOwner.ControlSlot.Generation, sourceBarrier)
	sourceBinding := lineageDrillSource(t, source)
	preHandoffHead, preHandoffChain := f8Chain(t, target)
	evidence, err := constructLineageDrainEvidence(mustPP10JSON(t, freshProof), lineageDrainBinding{
		SourceSystemID: sourceBinding.SystemID, SourceDatabase: sourceBinding.Database, SourceSchema: sourceBinding.Schema,
		TargetImage: copySystem, ControlID: handoffOwner.ControlSlot.ID, ControlKind: "handoff",
		Generation: handoffOwner.ControlSlot.Generation, Lineage: source.lineage.Digest(),
	})
	if err != nil {
		t.Fatalf("F8 handoff drain proof binding: %v", err)
	}
	if err := handoffService.Handoff(target.http.ctx, target.http.e.tenant, source.lineage.Digest(), next.Digest(), evidence); err != nil {
		t.Fatalf("F8 handoff after positive drain proof: %v", err)
	}
	lineageAssertGrantSourceTarget(t, source, target, handoffOwner)
	f8RequireHandoffGrant(t, target, source.lineage.Digest(), preHandoffChain, preHandoffHead, handoffOwner, next.Digest(), copySystem)
	check("handoff grant")

	// Only after the target acknowledged the grant: exact K2 open on the
	// working pgB pool, K1 fenced at the AC, both old logins still excluded,
	// then each still-valid protected release serves with one allow.
	pp10RequireGateState(t, target, records.GateOpenCurrent)
	var fenced *authority.APIError
	if _, headErr := source.serving.Head(source.http.ctx, source.http.e.tenant); !errors.As(headErr, &fenced) || fenced.Code != "forbidden" || fenced.Head == nil || fenced.Head.ActiveLineage != next.Digest() {
		t.Fatalf("F8 K1 head is not refused as fenced: %v", headErr)
	}
	f8RequireExcludedOldLogins(t, source.http.ctx, source.http.e.st.DB, source.http.records.Config().ConnConfig, []f8OldCredential{oldRecords, oldIdentity})
	for _, s := range []pp10Surface{surfaces[0], surfaces[2], surfaces[3]} {
		pp10SurfaceRead(t, target, s, http.StatusOK)
		check("reopened " + s.ID)
	}
	pp10SurfaceRead(t, target, surfaces[1], http.StatusNotFound)
	check("revoked surface stays closed")
	f8RequireACCensus(t, observer, target.http.e.tenant, setupStart, setupEnd, len(surfaces), fmt.Sprintf("recovery/%s/%d", id, generation), admStart, admEnd)
	return fmt.Sprintf("F8 scenario: R2=%s I2=%s target-only composition refused stale/admitted/pre-drain/post-drain windows; real drain, single-gap replay, attestation, S6 completion and fresh handoff owner %s/%d granted K2 on %s/%s", r2.Role, i2.Role, handoffOwner.ControlSlot.ID, handoffOwner.ControlSlot.Generation, copyDB, copySystem)
}

// f8ACAttempt is one observed AC request with its decoded serialized context.
type f8ACAttempt struct {
	Seq       int    `json:"seq"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Tenant    string `json:"tenant"`
	Class     string `json:"class"`
	Admission string `json:"admission_binding,omitempty"`
	Status    int    `json:"status"`
	Err       string `json:"error,omitempty"`
}

// f8ACObserver is the AC cell's additive per-request transport wrapper over
// the shared rig transport. It distinguishes gate/serving requests from
// explicitly authorized recovery and handoff operations by the serialized
// admission binding, records every /append attempt including rejected ones,
// and never alters request bytes or routing. Serving-nonce discipline during
// a held window is asserted by the zero-append gate-request windows.
type f8ACObserver struct {
	mu        sync.Mutex
	base      http.RoundTripper
	attempts  []f8ACAttempt
	decodeErr error
}

// f8ObserveACAppends installs the observer on the rig transport and restores
// the original transport at cleanup.
func f8ObserveACAppends(t *testing.T, r *drillRig) *f8ACObserver {
	t.Helper()
	o := &f8ACObserver{base: r.transport}
	r.transport = o
	t.Cleanup(func() { r.transport = o.base })
	return o
}

func (o *f8ACObserver) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/append" {
		return o.base.RoundTrip(request)
	}
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	var appendRequest authority.AppendRequest
	if uerr := json.Unmarshal(body, &appendRequest); uerr != nil {
		// Non-AC payloads classify as zero-valued gate attempts (fail-closed
		// downstream); the decode error itself is surfaced at cleanup.
		o.mu.Lock()
		if o.decodeErr == nil {
			o.decodeErr = uerr
		}
		o.mu.Unlock()
	}
	attempt := f8ACAttempt{Path: request.URL.Path, Kind: string(appendRequest.Kind), Tenant: appendRequest.TenantID, Class: "gate"}
	if appendRequest.Admission != nil {
		attempt.Class = "authorized"
		attempt.Admission = fmt.Sprintf("%s/%s/%d", appendRequest.Admission.Kind, appendRequest.Admission.ID, appendRequest.Admission.Generation)
	}
	response, rtErr := o.base.RoundTrip(request)
	if response != nil {
		attempt.Status = response.StatusCode
	}
	if rtErr != nil {
		attempt.Err = rtErr.Error()
	}
	o.mu.Lock()
	attempt.Seq = len(o.attempts) + 1
	o.attempts = append(o.attempts, attempt)
	o.mu.Unlock()
	return response, rtErr
}

func (o *f8ACObserver) total() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.attempts)
}

// f8RequireNoAppendAttempts requires zero AC append attempts of any kind,
// not merely zero preservation-named kinds, while one measured gate request
// executes.
func f8RequireNoAppendAttempts(t *testing.T, o *f8ACObserver, phase string, fn func()) {
	t.Helper()
	before := o.total()
	fn()
	after := o.total()
	if after != before {
		o.mu.Lock()
		recent := append([]f8ACAttempt(nil), o.attempts[before:after]...)
		o.mu.Unlock()
		t.Fatalf("F8 %s: %d unexpected AC append attempts during a gate request: %s", phase, after-before, mustPP10JSON(t, recent))
	}
}

// f8RequireACCensus audits the complete observed append census for the
// fixture tenant: every authorized protocol append carries its admission
// binding and succeeded; the only unbound fixture-tenant appends are the
// authenticated serving transition, the ownership-taking control appends,
// and one KindApprove phase-2 record per pp10AllSurfaces seeded surface
// inside the setup window (setupStart, setupEnd] (see f8ACCensusFatal);
// the recorded serving transition and the one fixture-derived authorized
// recovery admission (recoveryAdmission binding inside the admission
// phase window (admissionStart, admissionEnd]) prove observer sensitivity
// and the chain movement is independently verified around them.
// The full kind census is retained in the test log.
func f8RequireACCensus(t *testing.T, o *f8ACObserver, tenant string, setupStart, setupEnd, wantSetupApprovals int, recoveryAdmission string, admissionStart, admissionEnd int) {
	t.Helper()
	o.mu.Lock()
	attempts := append([]f8ACAttempt(nil), o.attempts...)
	o.mu.Unlock()
	if msg := f8ACCensusFatal(attempts, tenant, setupStart, setupEnd, wantSetupApprovals, recoveryAdmission, admissionStart, admissionEnd); msg != "" {
		t.Fatalf("%s", msg)
	}
	t.Logf("F8_AC_ATTEMPT_CENSUS %s", mustPP10JSON(t, attempts))
}

// f8ACCensusFatal is the pure census core of f8RequireACCensus (same checks,
// same messages; returns "" when the census passes). Separation from
// *testing.T exists so non-physical unit checks can pin the expected-event
// and rejection behavior without a drill fixture.
//
// Setup approvals: pp10AllSurfaces emits exactly one unbound KindApprove
// phase-2 record per seeded surface, all inside the setup window
// (setupStart, setupEnd] captured around that call, on the open source
// stack (the sealed F8 v4 attempt's Seq:7 KindApprove is the first of
// these; its identity is derived from that window, never a hard-coded seq).
// An approve outside the window, a missing or extra setup approval, or a
// non-200 approve still fails. Every other check is unchanged.
//
// Recovery admission sensitivity: the genuine recovery admission is
// issued admission-bound by RunFenceAppend (Kind "recovery", the
// Admission() op id/generation), so the observer classifies it
// authorized — never gate. The census therefore binds sensitivity to
// that specific authorized KindRecoveryAdmission: exact fixture-derived
// binding recoveryAdmission ("recovery/<id>/<generation>" from the
// Admission() return values, independently verified against the active
// control slot) and Seq inside the admission phase window
// (admissionStart, admissionEnd] captured around the Admission() call,
// exactly once. An authorized recovery admission with any other identity
// or binding, or outside that window, fails; a gate-class (unbound)
// recovery admission is an unexpected unbound kind and never satisfies
// sensitivity. Arbitrary authorized appends do not count.
func f8ACCensusFatal(attempts []f8ACAttempt, tenant string, setupStart, setupEnd, wantSetupApprovals int, recoveryAdmission string, admissionStart, admissionEnd int) string {
	servingIntent, servingRevoke := false, false
	recoveryAdmissions := 0
	authorized := 0
	setupApprovals := 0
	for _, a := range attempts {
		if a.Tenant != tenant {
			continue
		}
		if a.Class == "authorized" {
			if a.Admission == "" || a.Status != http.StatusOK {
				return fmt.Sprintf("F8 authorized append lacks its binding or did not succeed: %+v", a)
			}
			authorized++
			if authority.Kind(a.Kind) == authority.KindRecoveryAdmission {
				if a.Admission != recoveryAdmission || a.Seq <= admissionStart || a.Seq > admissionEnd {
					return fmt.Sprintf("F8 authorized recovery admission does not match fixture-derived binding %q or admission phase (%d,%d]: %+v", recoveryAdmission, admissionStart, admissionEnd, a)
				}
				recoveryAdmissions++
			}
			continue
		}
		if a.Status != http.StatusOK {
			return fmt.Sprintf("F8 unbound fixture append did not succeed: %+v", a)
		}
		switch authority.Kind(a.Kind) {
		case authority.KindIntent:
			servingIntent = true
		case authority.KindRevoke:
			servingRevoke = true
		case authority.KindApprove:
			if a.Seq <= setupStart || a.Seq > setupEnd {
				return fmt.Sprintf("F8 unbound approve append outside the fixture-setup approval window (%d,%d]: %+v", setupStart, setupEnd, a)
			}
			setupApprovals++
		case authority.KindFencePending, authority.KindLineageFence:
		default:
			return fmt.Sprintf("F8 unbound append of unexpected kind on the held tenant: %+v", a)
		}
	}
	if recoveryAdmissions > 1 {
		return fmt.Sprintf("F8 recovery admission census duplicate: got %d want exactly 1 (fixture-derived binding %q, admission phase (%d,%d])", recoveryAdmissions, recoveryAdmission, admissionStart, admissionEnd)
	}
	admissionObserved := recoveryAdmissions == 1
	if !admissionObserved || !servingIntent || !servingRevoke || authorized == 0 {
		return fmt.Sprintf("F8 AC observer sensitivity incomplete: admission=%t serving_intent=%t serving_revoke=%t authorized=%d", admissionObserved, servingIntent, servingRevoke, authorized)
	}
	if setupApprovals != wantSetupApprovals {
		return fmt.Sprintf("F8 setup approval census mismatch: got %d want %d (one per pp10AllSurfaces surface, setup window (%d,%d])", setupApprovals, wantSetupApprovals, setupStart, setupEnd)
	}
	return ""
}

// TestF8ACCensusBinding pins the F8 census setup-approval binding without a
// drill fixture: the expected event passes; missing, duplicate, unrelated,
// out-of-phase, and non-200 approvals are each rejected. Setup window here
// is (10,20]; wantSetupApprovals=4 mirrors len(pp10AllSurfaces(...)) surfaces
// M/I/L/A (one approve phase-2 record each). The recovery-admission
// sensitivity is bound to the one authorized KindRecoveryAdmission with
// fixture-derived binding "recovery/op-recovery/1" inside admission window
// (25,35]: missing, duplicate, wrong-identity, wrong-binding (generation
// or kind), out-of-phase (either side), gate-only, and arbitrary-authorized
// substitutions are each rejected.
func TestF8ACCensusBinding(t *testing.T) {
	const tenant = "fixture-tenant"
	base := func() []f8ACAttempt {
		return []f8ACAttempt{
			{Seq: 1, Path: "/append", Kind: string(authority.KindIntent), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 2, Path: "/append", Kind: string(authority.KindRevoke), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 4, Path: "/append", Kind: string(authority.KindLineageGrant), Tenant: tenant, Class: "authorized", Admission: "handoff/op/1", Status: 200},
			{Seq: 11, Path: "/append", Kind: string(authority.KindApprove), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 12, Path: "/append", Kind: string(authority.KindApprove), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 13, Path: "/append", Kind: string(authority.KindApprove), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 14, Path: "/append", Kind: string(authority.KindApprove), Tenant: tenant, Class: "gate", Status: 200},
			{Seq: 30, Path: "/append", Kind: string(authority.KindRecoveryAdmission), Tenant: tenant, Class: "authorized", Admission: "recovery/op-recovery/1", Status: 200},
		}
	}
	cases := []struct {
		name   string
		mutate func([]f8ACAttempt) []f8ACAttempt
		want   string // substring of the fatal message; "" means pass
	}{
		{"expected_setup_approvals_pass", func(a []f8ACAttempt) []f8ACAttempt { return a }, ""},
		{"setup_window_edges_pass", func(a []f8ACAttempt) []f8ACAttempt { a[3].Seq = 11; a[6].Seq = 20; return a }, ""},
		{"recovery_window_edges_pass", func(a []f8ACAttempt) []f8ACAttempt { a[7].Seq = 35; return a }, ""},
		{"missing_setup_approval_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			return append(a[:6], a[7:]...)
		},
			"F8 setup approval census mismatch: got 3 want 4"},
		{"duplicate_setup_approval_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			return append(a, f8ACAttempt{Seq: 15, Path: "/append", Kind: string(authority.KindApprove), Tenant: tenant, Class: "gate", Status: 200})
		}, "F8 setup approval census mismatch: got 5 want 4"},
		{"out_of_phase_after_setup_rejected", func(a []f8ACAttempt) []f8ACAttempt { a[6].Seq = 21; return a },
			"F8 unbound approve append outside the fixture-setup approval window (10,20]"},
		{"out_of_phase_before_setup_rejected", func(a []f8ACAttempt) []f8ACAttempt { a[3].Seq = 10; return a },
			"F8 unbound approve append outside the fixture-setup approval window (10,20]"},
		{"unrelated_tenant_approval_not_counted", func(a []f8ACAttempt) []f8ACAttempt {
			a = append(a[:6], a[7:]...)
			return append(a, f8ACAttempt{Seq: 15, Path: "/append", Kind: string(authority.KindApprove), Tenant: "other-tenant", Class: "gate", Status: 200})
		}, "F8 setup approval census mismatch: got 3 want 4"},
		{"non200_setup_approval_rejected", func(a []f8ACAttempt) []f8ACAttempt { a[6].Status = 403; return a },
			"F8 unbound fixture append did not succeed"},
		{"authorized_approve_not_counted_as_setup", func(a []f8ACAttempt) []f8ACAttempt {
			a[6].Class = "authorized"
			a[6].Admission = "handoff/op/1"
			return a
		}, "F8 setup approval census mismatch: got 3 want 4"},
		{"missing_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt { return a[:7] },
			"F8 AC observer sensitivity incomplete: admission=false"},
		{"duplicate_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			return append(a, f8ACAttempt{Seq: 31, Path: "/append", Kind: string(authority.KindRecoveryAdmission), Tenant: tenant, Class: "authorized", Admission: "recovery/op-recovery/1", Status: 200})
		}, "F8 recovery admission census duplicate: got 2 want exactly 1"},
		{"wrong_identity_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			a[7].Admission = "recovery/other-id/1"
			return a
		}, "F8 authorized recovery admission does not match fixture-derived binding \"recovery/op-recovery/1\" or admission phase (25,35]"},
		{"wrong_binding_generation_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			a[7].Admission = "recovery/op-recovery/2"
			return a
		}, "F8 authorized recovery admission does not match fixture-derived binding \"recovery/op-recovery/1\" or admission phase (25,35]"},
		{"wrong_binding_kind_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			a[7].Admission = "handoff/op-recovery/1"
			return a
		}, "F8 authorized recovery admission does not match fixture-derived binding \"recovery/op-recovery/1\" or admission phase (25,35]"},
		{"out_of_phase_before_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt { a[7].Seq = 25; return a },
			"F8 authorized recovery admission does not match fixture-derived binding \"recovery/op-recovery/1\" or admission phase (25,35]"},
		{"out_of_phase_after_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt { a[7].Seq = 36; return a },
			"F8 authorized recovery admission does not match fixture-derived binding \"recovery/op-recovery/1\" or admission phase (25,35]"},
		{"gate_only_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			a[7].Class = "gate"
			a[7].Admission = ""
			return a
		}, "F8 unbound append of unexpected kind on the held tenant"},
		{"arbitrary_authorized_not_recovery_admission_rejected", func(a []f8ACAttempt) []f8ACAttempt {
			a[7].Kind = string(authority.KindLineageGrant)
			return a
		}, "F8 AC observer sensitivity incomplete: admission=false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := f8ACCensusFatal(tc.mutate(base()), tenant, 10, 20, 4, "recovery/op-recovery/1", 25, 35)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("want pass, got fatal: %s", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("want fatal containing %q, got %q", tc.want, got)
			}
		})
	}
}

// f8CopyBarrier records the independently observed exclusion on pgB. An
// absent role is distinct from a proven 28000 rejection of an existing role.
type f8CopyBarrier struct {
	ControlID         string               `json:"control_id"`
	Generation        uint64               `json:"generation"`
	Lineage           authority.Digest     `json:"lineage"`
	Database          string               `json:"database"`
	SystemID          string               `json:"system_identifier"`
	Schema            string               `json:"schema"`
	Role              string               `json:"role"`
	Absent            bool                 `json:"absent"`
	Backends          []pp10DrainedBackend `json:"backends"`
	Remaining         int                  `json:"remaining_backends"`
	Prepared          int                  `json:"prepared_remaining"`
	ReconnectSQLState string               `json:"reconnect_sqlstate"`
}

func f8ExcludeCopiedRole(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, old *pgxpool.Pool, id string, generation uint64, digest authority.Digest) f8CopyBarrier {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
	defer cancel()
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || !head.RecoveryActive || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("F8 copy barrier lacks exact active recovery owner")
	}
	owner := fx.http.e.st.DB
	receipt := f8CopyBarrier{ControlID: id, Generation: generation, Lineage: digest, Role: old.Config().ConnConfig.User, Backends: []pp10DrainedBackend{}}
	if err := owner.QueryRow(ctx, `SELECT current_database(), system_identifier::text, current_schema() FROM pg_control_system()`).Scan(&receipt.Database, &receipt.SystemID, &receipt.Schema); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, receipt.Role).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		receipt.Absent = true
		return receipt
	}
	rows, err := owner.Query(ctx, `SELECT pid,backend_start,coalesce(state,'unknown') FROM pg_stat_activity WHERE usename=$1 ORDER BY pid`, receipt.Role)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b pp10DrainedBackend
		if err := rows.Scan(&b.PID, &b.Started, &b.State); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		receipt.Backends = append(receipt.Backends, b)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if _, err := owner.Exec(ctx, "ALTER ROLE "+pgx.Identifier{receipt.Role}.Sanitize()+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	for i, b := range receipt.Backends {
		var terminated bool
		err := owner.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND usename=$3`, b.PID, b.Started, receipt.Role).Scan(&terminated)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if !terminated {
			var still bool
			if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, b.PID, b.Started).Scan(&still); err != nil || still {
				t.Fatal("F8 old copy session termination unproven")
			}
		}
		receipt.Backends[i].Outcome = "session terminated or independently absent"
	}
	var noLogin bool
	if err := owner.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, receipt.Role).Scan(&noLogin); err != nil || !noLogin {
		t.Fatal("F8 copy NOLOGIN missing")
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename=$1`, receipt.Role).Scan(&receipt.Remaining); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&receipt.Prepared); err != nil {
		t.Fatal(err)
	}
	if receipt.Remaining != 0 || receipt.Prepared != 0 {
		t.Fatal("F8 copy barrier has remaining sessions or prepared transactions")
	}
	cfg, err := pgx.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.User, cfg.Password = receipt.Role, old.Config().ConnConfig.Password
	cfg.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "28000" {
		t.Fatalf("F8 old copy login reconnect was not refused 28000: %v", err)
	}
	receipt.ReconnectSQLState = pgErr.Code
	return receipt
}

// Stop/start invalidates all idle sockets. Deduplicate aliases (the observer
// and audit pools may be the same) before accepting any subsequent DB use.
func f8ResetSourcePools(fx *pp10ContinuityFixture) {
	seen := map[*pgxpool.Pool]bool{}
	for _, pool := range []*pgxpool.Pool{fx.http.records, fx.http.identity, fx.http.e.st.DB, fx.guarded, fx.audit} {
		if pool != nil && !seen[pool] {
			seen[pool] = true
			pool.Reset()
		}
	}
}

func f8Chain(t *testing.T, fx *pp10ContinuityFixture) (authority.HeadInfo, []authority.Record) {
	t.Helper()
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil || uint64(len(chain)) != head.SlotHead {
		t.Fatalf("F8 incomplete or invalid signed chain: %v", err)
	}
	for i, rec := range chain {
		if rec.Slot != uint64(i+1) || rec.TenantID != fx.http.e.tenant {
			t.Fatal("F8 chain slot or tenant mismatch")
		}
	}
	return head, chain
}

func f8CleanupSQL(t *testing.T, owner *pgxpool.Pool, label, statement string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := owner.Exec(ctx, statement); err != nil {
			t.Errorf("F8 cleanup %s: %v", label, err)
		}
	})
}

// f8Witness is confined to one restored image and its separately authenticated
// owner pool. Statement triggers cannot observe SQL rejected before firing.
type f8Witness struct {
	fx                       *pp10ContinuityFixture
	owner                    *pgxpool.Pool
	schema, ownerName        string
	functionOID, sequenceOID uint32
	baseline                 string
}

var f8Families = []struct{ name, table, mutation string }{
	{"holds", "holds", `UPDATE holds SET reason=reason || ' f8-control' WHERE tenant_id=$1`},
	{"epochs", "matter_hold_epochs", `UPDATE matter_hold_epochs SET epoch=epoch+1 WHERE tenant_id=$1`},
	{"fence", "tenant_protection", `UPDATE tenant_protection SET protection_epoch=protection_epoch+1 WHERE tenant_id=$1`},
	{"claims", "hold_version_claims", `UPDATE hold_version_claims SET state=CASE WHEN state='pending' THEN 'protected' ELSE 'pending' END WHERE tenant_id=$1`},
	{"items", "retention_items", `UPDATE retention_items SET retention_expires_at=retention_expires_at+interval '1 second' WHERE tenant_id=$1`},
	{"duties", "synthetic_preserve_duties", `UPDATE synthetic_preserve_duties SET active=NOT active WHERE tenant_id=$1`},
	{"custodians", "hold_custodians", `DELETE FROM hold_custodians WHERE tenant_id=$1`},
	{"policies", "retention_policies", `UPDATE retention_policies SET retention_seconds=retention_seconds+1 WHERE tenant_id=$1`},
}

func f8Literal(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func f8InstallWitness(t *testing.T, fx *pp10ContinuityFixture) *f8Witness {
	t.Helper()
	ctx := fx.http.ctx
	w := &f8Witness{fx: fx, owner: fx.http.e.st.DB, baseline: pp10PreservationSnapshot(t, fx)}
	var db, system string
	if err := w.owner.QueryRow(ctx, `SELECT current_database(), current_schema(), current_user, system_identifier::text FROM pg_control_system()`).Scan(&db, &w.schema, &w.ownerName, &system); err != nil {
		t.Fatal(err)
	}
	if db == "" || system == "" || w.schema == "" || w.ownerName == "" {
		t.Fatal("incomplete witness image identity")
	}
	t.Logf("F8 witness owner database=%s system=%s schema=%s owner=%s", db, system, w.schema, w.ownerName)
	var rows [][]json.RawMessage
	if err := json.Unmarshal([]byte(w.baseline), &rows); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, row := range rows {
		if len(row) != 2 {
			t.Fatal("malformed preservation projection")
		}
		var name string
		if err := json.Unmarshal(row[0], &name); err != nil {
			t.Fatal(err)
		}
		found[name] = true
	}
	if len(found) != len(f8Families) {
		t.Fatalf("unexpected family census: %v", found)
	}
	for _, family := range f8Families {
		if !found[family.name] {
			t.Fatalf("empty preservation family %s", family.name)
		}
	}
	schema := pgx.Identifier{w.schema}.Sanitize()
	seq := pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()
	fn := pgx.Identifier{w.schema, "pp10_preservation_write_witness_fn"}.Sanitize()
	tx, err := w.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	stmts := []string{
		"CREATE SEQUENCE " + seq,
		"REVOKE ALL PRIVILEGES ON SEQUENCE " + seq + " FROM PUBLIC",
		"CREATE FUNCTION " + fn + "() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, " + schema + ", pg_temp AS $f8$ BEGIN PERFORM pg_catalog.nextval(" + f8Literal(seq) + "::pg_catalog.regclass); RETURN NULL; END; $f8$",
		"REVOKE ALL PRIVILEGES ON FUNCTION " + fn + "() FROM PUBLIC",
	}
	for _, family := range f8Families {
		stmts = append(stmts, "CREATE TRIGGER pp10_preservation_write_witness BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON "+pgx.Identifier{w.schema, family.table}.Sanitize()+" FOR EACH STATEMENT EXECUTE FUNCTION "+fn+"()")
	}
	for i, statement := range stmts {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatalf("create F8 witness: %v", err)
		}
		// Register immediately, not just after COMMIT: if commit outcome is
		// uncertain, cleanup still removes the objects this transaction made.
		// The deferred rollback runs before testing invokes these callbacks.
		switch {
		case i == 0:
			f8CleanupSQL(t, w.owner, "sequence", "DROP SEQUENCE IF EXISTS "+seq)
		case i == 2:
			f8CleanupSQL(t, w.owner, "function", "DROP FUNCTION IF EXISTS "+fn+"()")
		case i >= 4:
			table := pgx.Identifier{w.schema, f8Families[i-4].table}.Sanitize()
			f8CleanupSQL(t, w.owner, "trigger "+table, "DROP TRIGGER IF EXISTS pp10_preservation_write_witness ON "+table)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	w.verifyCatalog(t)
	for _, family := range f8Families {
		w.reset(t)
		tx, err := w.owner.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		q := "SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x))::text,'[]') FROM " + pgx.Identifier{w.schema, family.table}.Sanitize() + " x WHERE tenant_id=$1"
		var before, after string
		if err := tx.QueryRow(ctx, q, fx.http.e.tenant).Scan(&before); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, family.mutation, fx.http.e.tenant)
		if err != nil || tag.RowsAffected() == 0 {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s calibration mutation: %v", family.name, err)
		}
		if err := tx.QueryRow(ctx, q, fx.http.e.tenant).Scan(&after); err != nil || before == "[]" || before == after {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s calibration projection: %v", family.name, err)
		}
		if !w.called(t) {
			_ = tx.Rollback(ctx)
			t.Fatalf("%s witness did not fire", family.name)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if !w.called(t) || pp10PreservationSnapshot(t, fx) != w.baseline {
			t.Fatalf("%s rollback sensitivity/baseline failed", family.name)
		}
	}
	w.reset(t)
	return w
}

func (w *f8Witness) reset(t *testing.T) {
	t.Helper()
	if _, err := w.owner.Exec(w.fx.http.ctx, "ALTER SEQUENCE "+pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()+" RESTART WITH 1"); err != nil {
		t.Fatal(err)
	}
	if w.called(t) {
		t.Fatal("witness sequence reset failed")
	}
}

func (w *f8Witness) called(t *testing.T) bool {
	t.Helper()
	var called bool
	if err := w.owner.QueryRow(w.fx.http.ctx, "SELECT is_called FROM "+pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()).Scan(&called); err != nil {
		t.Fatal(err)
	}
	return called
}

func (w *f8Witness) verifyCatalog(t *testing.T) {
	t.Helper()
	ctx := w.fx.http.ctx
	var def, config, functionOwner, sequenceOwner string
	var secdef, functionExecute, seqSelect, seqUsage, seqUpdate, unexpected bool
	err := w.owner.QueryRow(ctx, `SELECT p.oid,c.oid,pg_get_functiondef(p.oid),p.proconfig::text,pg_get_userbyid(p.proowner),pg_get_userbyid(c.relowner),p.prosecdef,has_function_privilege(current_user,p.oid,'EXECUTE'),has_sequence_privilege(current_user,c.oid,'SELECT'),has_sequence_privilege(current_user,c.oid,'USAGE'),has_sequence_privilege(current_user,c.oid,'UPDATE'), EXISTS(SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner) OR EXISTS(SELECT 1 FROM aclexplode(coalesce(c.relacl,acldefault('S',c.relowner))) a WHERE a.grantee<>c.relowner) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_class c ON c.relnamespace=n.oid AND c.relname='pp10_preservation_write_witness' AND c.relkind='S' WHERE n.nspname=$1 AND p.proname='pp10_preservation_write_witness_fn' AND p.pronargs=0`, w.schema).Scan(&w.functionOID, &w.sequenceOID, &def, &config, &functionOwner, &sequenceOwner, &secdef, &functionExecute, &seqSelect, &seqUsage, &seqUpdate, &unexpected)
	if err != nil || !secdef || !functionExecute || !seqSelect || !seqUsage || !seqUpdate || unexpected || functionOwner != w.ownerName || sequenceOwner != w.ownerName || !strings.Contains(def, "pg_catalog.nextval") || !strings.Contains(config, "pg_catalog") || !strings.Contains(config, "pg_temp") || !strings.Contains(config, w.schema) {
		t.Fatalf("F8 witness function/sequence catalog invalid: %v", err)
	}
	var body string
	var boundOID uint32
	if err := w.owner.QueryRow(ctx, `SELECT prosrc, to_regclass($2)::oid FROM pg_proc WHERE oid=$1`, w.functionOID, pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize()).Scan(&body, &boundOID); err != nil || boundOID != w.sequenceOID || body != " BEGIN PERFORM pg_catalog.nextval("+f8Literal(pgx.Identifier{w.schema, "pp10_preservation_write_witness"}.Sanitize())+"::pg_catalog.regclass); RETURN NULL; END; " {
		t.Fatalf("F8 witness body or sequence OID binding invalid: %v", err)
	}
	for _, family := range f8Families {
		var count int
		var definition string
		err := w.owner.QueryRow(ctx, `SELECT count(*),coalesce(max(pg_get_triggerdef(t.oid)),'') FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND t.tgname='pp10_preservation_write_witness' AND NOT t.tgisinternal AND t.tgfoid=$3 AND t.tgtype=62 AND t.tgenabled IN ('O','A')`, w.schema, family.table, w.functionOID).Scan(&count, &definition)
		if err != nil || count != 1 {
			t.Fatalf("%s trigger attachment invalid: %v", family.name, err)
		}
		t.Logf("F8 trigger %s: %s", family.name, definition)
	}
}

// checkServingACL inspects each effective privilege separately; aggregate
// PostgreSQL privilege strings do not prove that every privilege is absent.
func (w *f8Witness) checkServingACL(t *testing.T, role string) {
	t.Helper()
	ctx := w.fx.http.ctx
	var schemaUsage, schemaCreate, fnExecute, seqUsage, seqSelect, seqUpdate, ownerMember bool
	err := w.owner.QueryRow(ctx, `SELECT has_schema_privilege($1,$2,'USAGE'),has_schema_privilege($1,$2,'CREATE'),has_function_privilege($1,$3::oid,'EXECUTE'),has_sequence_privilege($1,$4::oid,'USAGE'),has_sequence_privilege($1,$4::oid,'SELECT'),has_sequence_privilege($1,$4::oid,'UPDATE'),pg_has_role($1,$5,'MEMBER')`, role, w.schema, w.functionOID, w.sequenceOID, w.ownerName).Scan(&schemaUsage, &schemaCreate, &fnExecute, &seqUsage, &seqSelect, &seqUpdate, &ownerMember)
	if err != nil || !schemaUsage || schemaCreate || fnExecute || seqUsage || seqSelect || seqUpdate || ownerMember {
		t.Fatalf("F8 serving role %s witness ACL: %v", role, err)
	}
}

// f8ComposeTarget is the composition boundary, to be called only after the
// physical old-role barriers and fresh pgB credentials have been verified.
// Neither identity is created here; in particular this helper must not be
// used to construct a K1 copy on pgB.
func f8ComposeTarget(t *testing.T, w *f8Witness, target *pp10ContinuityFixture, gate *records.AuthorityGate) {
	t.Helper()
	if target != w.fx || target.http.e.st.DB != w.owner || target.http.service.Store.DB != target.http.records || gate == nil {
		t.Fatal("F8 composition fixture, observer, service or gate mismatch")
	}
	w.verifyCatalog(t)
	for _, pool := range []*pgxpool.Pool{target.http.records, target.http.identity} {
		var role, session, db, system, schema string
		var superuser, owner, schemaOwner bool
		err := pool.QueryRow(target.http.ctx, `SELECT current_user,session_user,current_database(),system_identifier::text,current_schema(),r.rolsuper, d.datdba=r.oid, n.nspowner=r.oid FROM pg_control_system(),pg_roles r,pg_database d,pg_namespace n WHERE r.rolname=current_user AND d.datname=current_database() AND n.nspname=current_schema()`).Scan(&role, &session, &db, &system, &schema, &superuser, &owner, &schemaOwner)
		if err != nil || role != pool.Config().ConnConfig.User || role != session || superuser || owner || schemaOwner || schema != w.schema {
			t.Fatalf("F8 serving identity/configuration: %v", err)
		}
		var observerDB, observerSystem string
		if err := w.owner.QueryRow(target.http.ctx, `SELECT current_database(),system_identifier::text FROM pg_control_system()`).Scan(&observerDB, &observerSystem); err != nil || db != observerDB || system != observerSystem {
			t.Fatalf("F8 target pool image mismatch: %v", err)
		}
		w.checkServingACL(t, role)
	}
	// Composition ACL diagnosis (controller-direct, attempt 6 failed the
	// composition here): record the actual catalog facts for the fresh
	// records login before composing, so the grant path (direct vs group vs
	// restored ACL) is evidenced rather than inferred.
	for _, tbl := range []string{"synthetic_read_audit_source", "synthetic_read_grants"} {
		d := struct {
			Role, Group    string
			Direct, Group_ bool
			Table          string
		}{}
		if err := target.http.e.st.DB.QueryRow(target.http.ctx, `SELECT $1::text,
				(SELECT g.rolname FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname=$1),
				has_table_privilege($1,$2,'SELECT'),
				(SELECT has_table_privilege(g.rolname,$2,'SELECT') FROM pg_auth_members m JOIN pg_roles g ON g.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE u.rolname=$1),
				$2::text`, target.http.records.Config().ConnConfig.User, pgx.Identifier{w.schema, tbl}.Sanitize()).Scan(&d.Role, &d.Group, &d.Direct, &d.Group_, &d.Table); err != nil {
			t.Logf("F8_ACL_DIAG %s: %v", tbl, err)
			continue
		}
		t.Logf("F8_ACL_DIAG %s", mustPP10JSON(t, d))
	}
	// Discriminating composition probes: the plain (protectedReads=false)
	// exported check and the protected store constructor are run separately
	// and their outcomes logged, so the failing flag combination is
	// evidenced, not inferred.
	plainMembership, plainErr := records.CheckSyntheticComposition(target.http.ctx, target.http.records, target.http.identity)
	t.Logf("F8_COMPOSITION_PROBE plain_membership=%v plain_error=%v", plainMembership, plainErr)
	var protectedErr error
	probeInspection, probeErr := records.NewSyntheticInspectionStore(target.http.service, target.http.fixture.readback)
	if probeErr == nil {
		_, protectedErr = records.NewSyntheticProtectedReadStore(target.http.ctx, probeInspection, target.http.identity)
	} else {
		protectedErr = probeErr
	}
	t.Logf("F8_COMPOSITION_PROBE protected_error=%v", protectedErr)
	// This is the production-equivalent composition, not an ACL surrogate.
	handler, readStore := drillGatedStack(t, target.http.ctx, target.http, gate)
	if handler == nil || readStore == nil {
		t.Fatal("F8 real target composition returned nil")
	}
	target.http.h, target.http.foreign, target.readStore = handler, handler, readStore
	w.calibrateR2(t, target.http.records)
}

// calibrateR2 uses the actual authenticated records pool after the real
// production composition succeeded; it never uses SET ROLE.
func (w *f8Witness) calibrateR2(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := w.fx.http.ctx
	var role, session, id string
	var allowed, temp bool
	if err := pool.QueryRow(ctx, `SELECT current_user,session_user,has_column_privilege(current_user,$1,'state','UPDATE'),has_database_privilege(current_user,current_database(),'TEMP')`, pgx.Identifier{w.schema, "holds"}.Sanitize()).Scan(&role, &session, &allowed, &temp); err != nil || role != pool.Config().ConnConfig.User || session != role || !allowed {
		t.Fatalf("F8 R2 identity or holds.state UPDATE privilege: %v", err)
	}
	w.checkServingACL(t, role)
	ref := w.fx.http.fixture.ref
	storage := w.fx.http.service.Storage
	checkObject := func() {
		t.Helper()
		hold, err := storage.LegalHold(ctx, ref.Key, ref.Version)
		if err != nil || hold != "ON" {
			t.Fatalf("F8 fixture hold not ON: %s %v", hold, err)
		}
		if err := storage.Head(ctx, ref.Key, ref.Version); err != nil {
			t.Fatalf("F8 fixture exact version not present: %v", err)
		}
	}
	checkObject()
	if err := w.owner.QueryRow(ctx, `SELECT id::text FROM holds WHERE tenant_id=$1 ORDER BY id LIMIT 1`, w.fx.http.e.tenant).Scan(&id); err != nil {
		t.Fatal(err)
	}
	w.reset(t)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if temp {
		if _, err := tx.Exec(ctx, `CREATE TEMP SEQUENCE pp10_preservation_write_witness`); err != nil {
			t.Fatalf("F8 temporary shadow sequence: %v", err)
		}
	} else {
		t.Log("F8 R2 has no TEMP privilege; shadow control unavailable")
	}
	tag, err := tx.Exec(ctx, "UPDATE "+pgx.Identifier{w.schema, "holds"}.Sanitize()+" SET state=state WHERE tenant_id=$1 AND id=$2", w.fx.http.e.tenant, id)
	if err != nil || tag.RowsAffected() != 1 || !w.called(t) {
		t.Fatalf("F8 non-owner statement did not reach witness: %v", err)
	}
	if temp {
		var called bool
		if err := tx.QueryRow(ctx, `SELECT is_called FROM pg_temp.pp10_preservation_write_witness`).Scan(&called); err != nil || called {
			t.Fatalf("F8 temporary shadow sequence was called: %v", err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.called(t) || pp10PreservationSnapshot(t, w.fx) != w.baseline {
		t.Fatal("F8 non-owner sensitivity lost signal or changed rows after rollback")
	}
	checkObject()
	w.reset(t)
}

func (w *f8Witness) check(t *testing.T, phase string) {
	t.Helper()
	if w.called(t) || pp10PreservationSnapshot(t, w.fx) != w.baseline {
		t.Fatalf("%s: preservation witness changed", phase)
	}
}

// f8OldCredential carries one excluded old login for re-authentication
// probes. The password is never logged or serialized.
type f8OldCredential struct {
	Role     string `json:"role"`
	Password string `json:"-"`
}

// f8RoleInventory is the complete catalog enumeration of one role on one
// image: privilege flags, direct and inherited memberships, session census.
type f8RoleInventory struct {
	Role        string   `json:"role"`
	Absent      bool     `json:"absent"`
	Database    string   `json:"database"`
	SystemID    string   `json:"system_identifier"`
	Schema      string   `json:"schema"`
	CanLogin    bool     `json:"can_login"`
	Superuser   bool     `json:"superuser"`
	CreateRole  bool     `json:"create_role"`
	CreateDB    bool     `json:"create_db"`
	Replication bool     `json:"replication"`
	BypassRLS   bool     `json:"bypass_rls"`
	MemberOf    []string `json:"direct_memberships"`
	Inherited   []string `json:"inherited_memberships"`
	Sessions    int      `json:"sessions"`
}

func f8ReadRoleInventory(t *testing.T, ctx context.Context, owner *pgxpool.Pool, role string) f8RoleInventory {
	t.Helper()
	inv := f8RoleInventory{Role: role}
	if err := owner.QueryRow(ctx, `SELECT current_database(),system_identifier::text,current_schema() FROM pg_control_system()`).Scan(&inv.Database, &inv.SystemID, &inv.Schema); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&inv.Absent); err != nil {
		t.Fatal(err)
	}
	if inv.Absent {
		return inv
	}
	const query = `WITH RECURSIVE inherited(roleid) AS (
 SELECT roleid FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=$1)
 UNION
 SELECT m.roleid FROM pg_auth_members m JOIN inherited i ON m.member=i.roleid
), direct AS (
 SELECT roleid FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=$1)
)
SELECT r.rolcanlogin,r.rolsuper,r.rolcreaterole,r.rolcreatedb,r.rolreplication,r.rolbypassrls,
 COALESCE((SELECT jsonb_agg(g.rolname ORDER BY g.rolname)::text FROM pg_roles g JOIN direct d ON d.roleid=g.oid),'[]'),
 COALESCE((SELECT jsonb_agg(g.rolname ORDER BY g.rolname)::text FROM pg_roles g JOIN inherited i ON i.roleid=g.oid),'[]'),
 (SELECT count(*) FROM pg_stat_activity a WHERE a.usename=$1)
FROM pg_roles r WHERE r.rolname=$1`
	var direct, inherited string
	if err := owner.QueryRow(ctx, query, role).Scan(&inv.CanLogin, &inv.Superuser, &inv.CreateRole, &inv.CreateDB, &inv.Replication, &inv.BypassRLS, &direct, &inherited, &inv.Sessions); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(direct), &inv.MemberOf); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(inherited), &inv.Inherited); err != nil {
		t.Fatal(err)
	}
	return inv
}

func f8RequireExcludedInventory(t *testing.T, inv f8RoleInventory, label string) {
	t.Helper()
	if inv.Absent {
		return
	}
	if inv.CanLogin || inv.Sessions != 0 || inv.Superuser || inv.CreateRole || inv.CreateDB || inv.Replication || inv.BypassRLS {
		t.Fatalf("F8 %s old login inventory is not durably excluded: %+v", label, inv)
	}
}

// f8EnumerateBarrierRoles closes the Step-B gap: after both independently
// f8PositiveBarrierRole is pp10PositiveBarrier generalized to an arbitrary
// old-login pool (same receipt fields, NOLOGIN, termination, zero-backend/
// zero-prepared accounting, reconnect 28000 and durable-NOLOGIN proofs), so
// the old identity login gets the identical recorded exclusion on pgA that
// pgB already applies to both roles.
func f8PositiveBarrierRole(t *testing.T, fx *pp10ContinuityFixture, id string, generation uint64, pool *pgxpool.Pool) pp10BarrierReceipt {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || (head.ControlSlot.Kind != "recovery" && head.ControlSlot.Kind != "handoff") || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("positive barrier requires exact active recovery admission")
	}
	owner := fx.http.e.st.DB
	receipt := pp10BarrierReceipt{ControlID: id, ControlKind: head.ControlSlot.Kind, Generation: generation, Lineage: fx.lineage.Digest(), ServingRole: pool.Config().ConnConfig.User, Schema: pool.Config().ConnConfig.RuntimeParams["search_path"], Backends: []pp10DrainedBackend{}}
	if err := owner.QueryRow(ctx, `SELECT current_database(),system_identifier::text,pg_postmaster_start_time() FROM pg_control_system()`).Scan(&receipt.Database, &receipt.SystemID, &receipt.EngineStarted); err != nil {
		t.Fatal(err)
	}
	rows, err := owner.Query(ctx, `SELECT pid,backend_start,coalesce(state,'unknown') FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 ORDER BY pid`, receipt.ServingRole)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b pp10DrainedBackend
		if err := rows.Scan(&b.PID, &b.Started, &b.State); err != nil {
			t.Fatal(err)
		}
		receipt.Backends = append(receipt.Backends, b)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if _, err := owner.Exec(ctx, "ALTER ROLE "+pgx.Identifier{receipt.ServingRole}.Sanitize()+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	for i, b := range receipt.Backends {
		var terminated bool
		if err := owner.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND usename=$3`, b.PID, b.Started, receipt.ServingRole).Scan(&terminated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if !terminated {
			var still bool
			if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, b.PID, b.Started).Scan(&still); err != nil || still {
				t.Fatal("old backend termination unproven")
			}
		}
		receipt.Backends[i].Outcome = "session terminated; any still-open unprepared transaction aborted by PostgreSQL"
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename=$1`, receipt.ServingRole).Scan(&receipt.RemainingBackends); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&receipt.PreparedRemaining); err != nil {
		t.Fatal(err)
	}
	if receipt.PreparedRemaining != 0 || receipt.RemainingBackends != 0 {
		t.Fatal("positive barrier cannot account terminal DB/prepared outcomes")
	}
	cfg := pool.Config().ConnConfig.Copy()
	cfg.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var auth *pgconn.PgError
	if !errors.As(err, &auth) || auth.Code != "28000" {
		t.Fatal("old login reconnect was not refused by NOLOGIN")
	}
	receipt.ReconnectSQLState = auth.Code
	var noLogin bool
	if err := owner.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, receipt.ServingRole).Scan(&noLogin); err != nil || !noLogin {
		t.Fatal("durable old login exclusion absent")
	}
	receipt.DurationMS = float64(time.Since(start).Nanoseconds()) / 1e6
	t.Logf("F8_IDENTITY_BARRIER %s", mustPP10JSON(t, receipt))
	return receipt
}

// f8EnumerateBarrierRoles closes the Step-B gap: for every role excluded by
// the observed barriers, both old logins are enumerated on each image with
// their full membership and flags, and no excluded role can reach the image
// owner through any membership path.
func f8EnumerateBarrierRoles(t *testing.T, source *pp10ContinuityFixture, sourceBarrier, identityBarrier pp10BarrierReceipt, copyFx *pp10ContinuityFixture, copyBarriers []f8CopyBarrier) {
	t.Helper()
	ctx := source.http.ctx
	sourceOwner := source.http.e.st.DB
	inventories := map[string]f8RoleInventory{}
	for _, role := range []string{sourceBarrier.ServingRole, identityBarrier.ServingRole} {
		inv := f8ReadRoleInventory(t, ctx, sourceOwner, role)
		f8RequireExcludedInventory(t, inv, "pgA "+role)
		var reachesOwner bool
		if err := sourceOwner.QueryRow(ctx, `SELECT pg_has_role($1,$2,'MEMBER') OR pg_has_role($1,$2,'USAGE') OR pg_has_role($1,$2,'SET')`, role, sourceOwner.Config().ConnConfig.User).Scan(&reachesOwner); err != nil || reachesOwner {
			t.Fatalf("F8 pgA old role %s reaches the image owner: %v", role, err)
		}
		inventories["pgA/"+role] = inv
	}
	copyOwner := copyFx.http.e.st.DB
	for _, b := range copyBarriers {
		inv := f8ReadRoleInventory(t, ctx, copyOwner, b.Role)
		f8RequireExcludedInventory(t, inv, "pgB "+b.Role)
		if inv.Absent != b.Absent {
			t.Fatalf("F8 pgB old role %s absence disagrees with its barrier receipt: inventory=%+v receipt_absent=%t", b.Role, inv, b.Absent)
		}
		var reachesOwner bool
		if err := copyOwner.QueryRow(ctx, `SELECT pg_has_role($1,$2,'MEMBER') OR pg_has_role($1,$2,'USAGE') OR pg_has_role($1,$2,'SET')`, b.Role, copyOwner.Config().ConnConfig.User).Scan(&reachesOwner); err != nil || reachesOwner {
			t.Fatalf("F8 pgB old role %s reaches the image owner: %v", b.Role, err)
		}
		inventories["pgB/"+b.Role] = inv
	}
	t.Logf("F8_BARRIER_ROLE_MEMBERSHIP %s", mustPP10JSON(t, inventories))
}

// f8TargetLogin is one fresh target-only pgB credential and its readback.
type f8TargetLogin struct {
	Role      string          `json:"role"`
	Database  string          `json:"database"`
	SystemID  string          `json:"system_identifier"`
	Schema    string          `json:"schema"`
	Inventory f8RoleInventory `json:"inventory"`
	Pool      *pgxpool.Pool   `json:"-"`
}

// f8CreateTargetLogin creates one fresh target-only login on pgB through the
// separate owner pool, with only the privileges the restored records or
// identity pool requires. The login did not exist at either checkpoint, is no
// superuser, database/schema owner or recovery writer, cannot assume any old
// login or the owner, and is dropped again by attempt-local cleanup.
func f8CreateTargetLogin(t *testing.T, r *drillRig, w *f8Witness, kind string, old ...f8OldCredential) *f8TargetLogin {
	t.Helper()
	ctx := w.fx.http.ctx
	owner := w.owner
	var nameBytes, passBytes [12]byte
	if _, err := rand.Read(nameBytes[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(passBytes[:]); err != nil {
		t.Fatal(err)
	}
	role := "charter_f8_rec_" + hex.EncodeToString(nameBytes[:])
	if kind == "identity" {
		role = "charter_f8_id_" + hex.EncodeToString(nameBytes[:])
	}
	password := "f8-target-" + hex.EncodeToString(passBytes[:])
	var exists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, role).Scan(&exists); err != nil || exists {
		t.Fatalf("F8 fresh target-only login %s already exists: %v", role, err)
	}
	if _, err := owner.Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := owner.Exec(cleanupCtx, "DROP OWNED BY "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("F8 cleanup target login %s: %v", role, err)
		}
		if _, err := owner.Exec(cleanupCtx, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("F8 cleanup target login %s: %v", role, err)
		}
	})
	if _, err := owner.Exec(ctx, "GRANT USAGE ON SCHEMA "+pgx.Identifier{w.schema}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	probeQuery := `SELECT count(*) FROM synthetic_authority_position`
	switch kind {
	case "records":
		if _, err := owner.Exec(ctx, "GRANT charter_synthetic_inspection TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		// The protected-reads serving grants, applied directly to the login
		// exactly as newReadsHTTP does for the serving credential
		// (internal/server/synthetic_reads_test.go): migration 0017 grants
		// nothing itself, and the composition's exact-match SELECT check
		// requires these on the records login.
		if _, err := owner.Exec(ctx, "GRANT SELECT ON synthetic_read_policies,synthetic_read_requests,synthetic_read_grants,synthetic_read_audit_source TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, "GRANT INSERT ON synthetic_read_requests,synthetic_read_grants,synthetic_read_decisions TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, "GRANT UPDATE(revoked_at) ON synthetic_read_grants TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, "GRANT USAGE ON SEQUENCE synthetic_read_decisions_id_seq TO "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	case "identity":
		probeQuery = `SELECT count(*) FROM tenants`
		for _, table := range []string{"tenants", "users", "identities", "tenant_roles"} {
			if _, err := owner.Exec(ctx, "GRANT SELECT ON "+pgx.Identifier{w.schema, table}.Sanitize()+" TO "+pgx.Identifier{role}.Sanitize()); err != nil {
				t.Fatal(err)
			}
		}
	default:
		t.Fatalf("unknown F8 target login kind %q", kind)
	}
	cfg, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.ConnConfig.RuntimeParams["search_path"] = w.schema
	cfg.ConnConfig.RuntimeParams["application_name"] = "charter_test_f8_" + role
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	login := f8TargetLogin{Role: role}
	var user, session string
	if err := pool.QueryRow(ctx, `SELECT current_user,session_user,current_database(),system_identifier::text,current_schema() FROM pg_control_system()`).Scan(&user, &session, &login.Database, &login.SystemID, &login.Schema); err != nil {
		t.Fatal(err)
	}
	if user != role || session != role || login.Schema != w.schema {
		t.Fatalf("F8 %s authenticated identity mismatch: user=%s session=%s schema=%s", role, user, session, login.Schema)
	}
	var probe int
	if err := pool.QueryRow(ctx, probeQuery).Scan(&probe); err != nil {
		t.Fatalf("F8 %s harmless authorized query failed: %v", role, err)
	}
	login.Inventory = f8ReadRoleInventory(t, ctx, owner, role)
	if !login.Inventory.CanLogin || login.Inventory.Superuser || login.Inventory.CreateRole || login.Inventory.CreateDB || login.Inventory.Replication || login.Inventory.BypassRLS {
		t.Fatalf("F8 %s inventory flags invalid: %+v", role, login.Inventory)
	}
	want := []string{}
	if kind == "records" {
		want = []string{"charter_synthetic_inspection"}
	}
	if !reflect.DeepEqual(login.Inventory.MemberOf, want) || !reflect.DeepEqual(login.Inventory.Inherited, want) {
		t.Fatalf("F8 %s membership mismatch: direct=%v inherited=%v want=%v", role, login.Inventory.MemberOf, login.Inventory.Inherited, want)
	}
	w.checkServingACL(t, role)
	for _, prior := range old {
		var assumable bool
		if err := owner.QueryRow(ctx, `SELECT pg_has_role($1,$2,'MEMBER') OR pg_has_role($1,$2,'USAGE') OR pg_has_role($1,$2,'SET')`, role, prior.Role).Scan(&assumable); err != nil || assumable {
			t.Fatalf("F8 %s can assume old login %s: %v", role, prior.Role, err)
		}
	}
	login.Pool = pool
	t.Logf("F8_TARGET_LOGIN role=%s kind=%s database=%s system=%s", role, kind, login.Database, login.SystemID)
	return &login
}

// f8PrivilegePair is one (table, privilege) projection compared between the
// restored old role and the fresh target-only login.
type f8PrivilegePair struct {
	Table     string `json:"table"`
	Privilege string `json:"privilege"`
}

// f8RecordsPrivilegePairs / f8IdentityPrivilegePairs encode the standard
// synthetic-runtime grant shape (internal/testdb/synthetic_runtime.go) on a
// has_table_privilege basis: the records login via the
// charter_synthetic_inspection group, the identity login via its direct
// 4-table SELECT. Whole-table UPDATE is absent by design (the runtime grants
// only column-scoped UPDATE), and serving-stack-only privileges
// (synthetic_read_grants and friends) are out of scope for a fresh
// target-only login.
var f8RecordsPrivilegePairs = []f8PrivilegePair{
	{"instance", "SELECT"}, {"schema_migrations", "SELECT"}, {"tenants", "SELECT"},
	{"users", "SELECT"}, {"tenant_roles", "SELECT"}, {"projects", "SELECT"},
	{"holds", "SELECT"}, {"holds", "INSERT"},
	{"hold_custodians", "SELECT"}, {"hold_custodians", "INSERT"},
	{"matter_hold_epochs", "SELECT"}, {"matter_hold_epochs", "INSERT"},
	{"retention_items", "SELECT"}, {"retention_items", "INSERT"},
	{"retention_policies", "SELECT"},
	{"tenant_protection", "SELECT"}, {"tenant_protection", "INSERT"},
	{"hold_version_claims", "SELECT"}, {"hold_version_claims", "INSERT"},
	{"disposal_plans", "SELECT"}, {"audit_log", "INSERT"},
	{"synthetic_read_policies", "SELECT"}, {"synthetic_read_requests", "SELECT"},
	{"synthetic_read_grants", "SELECT"}, {"synthetic_read_audit_source", "SELECT"},
	{"synthetic_read_requests", "INSERT"}, {"synthetic_read_grants", "INSERT"},
	{"synthetic_read_decisions", "INSERT"},
}
var f8IdentityPrivilegePairs = []f8PrivilegePair{
	{"tenants", "SELECT"}, {"users", "SELECT"}, {"identities", "SELECT"}, {"tenant_roles", "SELECT"},
}

// f8CompareRestoredPrivileges compares effective catalog privileges of the
// fresh login against the restored old role it replaces.
func f8CompareRestoredPrivileges(t *testing.T, w *f8Witness, oldRole, freshRole string, pairs []f8PrivilegePair) {
	t.Helper()
	ctx := w.fx.http.ctx
	for _, p := range pairs {
		var oldPriv, freshPriv bool
		if err := w.owner.QueryRow(ctx, `SELECT has_table_privilege($1,$2,$3),has_table_privilege($4,$2,$3)`, oldRole, pgx.Identifier{w.schema, p.Table}.Sanitize(), p.Privilege, freshRole).Scan(&oldPriv, &freshPriv); err != nil {
			t.Fatal(err)
		}
		if oldPriv != freshPriv {
			t.Fatalf("F8 fresh login %s effective %s on %s=%t differs from restored role %s=%t", freshRole, p.Privilege, p.Table, freshPriv, oldRole, oldPriv)
		}
	}
}

// f8ProveIsolation runs the negative controls against the fresh logins: real
// SET ROLE escalation attempts against every old login and the image owner
// must fail, schema CREATE must fail, and the old credentials must still be
// refused after the fresh logins exist.
func f8ProveIsolation(t *testing.T, r *drillRig, w *f8Witness, fresh []*f8TargetLogin, old []f8OldCredential) {
	t.Helper()
	ctx, cancel := context.WithTimeout(w.fx.http.ctx, 15*time.Second)
	defer cancel()
	for _, login := range fresh {
		for _, prior := range old {
			if _, err := login.Pool.Exec(ctx, "SET ROLE "+pgx.Identifier{prior.Role}.Sanitize()); err == nil {
				t.Fatalf("F8 %s assumed old login %s", login.Role, prior.Role)
			}
		}
		if _, err := login.Pool.Exec(ctx, "SET ROLE "+pgx.Identifier{w.owner.Config().ConnConfig.User}.Sanitize()); err == nil {
			t.Fatalf("F8 %s assumed the image owner", login.Role)
		}
		if _, err := login.Pool.Exec(ctx, "CREATE TABLE "+pgx.Identifier{w.schema, "f8_escalation_probe"}.Sanitize()+" (x int)"); err == nil {
			t.Fatalf("F8 %s created a table in the trusted schema", login.Role)
		}
	}
	cfg, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	for _, prior := range old {
		f8RequireExcludedLogin(t, ctx, w.owner, cfg.ConnConfig, prior.Role, prior.Password)
	}
}

// f8RequireExcludedLogin proves one old login is durably NOLOGIN with zero
// sessions and that a real fresh authentication attempt is refused 28000.
func f8RequireExcludedLogin(t *testing.T, ctx context.Context, owner *pgxpool.Pool, base *pgx.ConnConfig, role, password string) {
	t.Helper()
	var noLogin bool
	if err := owner.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, role).Scan(&noLogin); err != nil || !noLogin {
		t.Fatalf("F8 old login %s is not durably NOLOGIN: %v", role, err)
	}
	var sessions int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename=$1`, role).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("F8 old login %s has sessions: %d %v", role, sessions, err)
	}
	reconnect := base.Copy()
	reconnect.User = role
	reconnect.Password = password
	reconnect.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, reconnect)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "28000" {
		t.Fatalf("F8 old login %s reconnect was not refused 28000: %v", role, err)
	}
}

func f8RequireExcludedOldLogins(t *testing.T, ctx context.Context, owner *pgxpool.Pool, base *pgx.ConnConfig, creds []f8OldCredential) {
	t.Helper()
	for _, c := range creds {
		f8RequireExcludedLogin(t, ctx, owner, base, c.Role, c.Password)
	}
}

// f8ReexcludeCopiedRoles re-runs the pgB old-login exclusion under a new
// control owner and records fresh receipts bound to that owner.
func f8ReexcludeCopiedRoles(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, creds []f8OldCredential, controlID string, generation uint64, barrier pp10BarrierReceipt) []f8CopyBarrier {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
	defer cancel()
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot.Kind != "handoff" || head.ControlSlot.ID != controlID || head.ControlSlot.Generation != generation {
		t.Fatalf("F8 pgB re-exclusion lacks the exact handoff owner: %v", err)
	}
	cfg, err := pgxpool.ParseConfig(r.copyURL)
	if err != nil {
		t.Fatal(err)
	}
	receipts := make([]f8CopyBarrier, 0, len(creds))
	for _, c := range creds {
		f8RequireExcludedLogin(t, ctx, fx.http.e.st.DB, cfg.ConnConfig, c.Role, c.Password)
		receipts = append(receipts, f8CopyBarrier{ControlID: controlID, Generation: generation, Lineage: barrier.Lineage, Database: barrier.Database, SystemID: barrier.SystemID, Schema: barrier.Schema, Role: c.Role, Backends: []pp10DrainedBackend{}, ReconnectSQLState: "28000"})
	}
	t.Logf("F8_COPY_REEXCLUSION %s", mustPP10JSON(t, receipts))
	return receipts
}

// f8RequireForbiddenSnapshot proves a serving head read returns the genuine
// authenticated forbidden-with-snapshot challenge bound to the pinned genesis
// and the named active control owner, not a transport or nonce failure.
func f8RequireForbiddenSnapshot(t *testing.T, serving *authority.Client, operator *authority.Client, ctx context.Context, tenant, controlKind, controlID string, generation uint64) authority.HeadInfo {
	t.Helper()
	owner, err := operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	_, err = serving.Head(ctx, tenant)
	var forbidden *authority.APIError
	if !errors.As(err, &forbidden) || forbidden.Code != "forbidden" || forbidden.Head == nil {
		t.Fatalf("F8 serving head was not an authenticated forbidden-with-snapshot: %v", err)
	}
	if forbidden.Head.GenesisDigest != owner.GenesisDigest || forbidden.Head.SlotHead != owner.SlotHead || forbidden.Head.AuthorityHead != owner.AuthorityHead || forbidden.Head.AuthorityHeadDigest != owner.AuthorityHeadDigest || !forbidden.Head.RecoveryActive || forbidden.Head.ControlSlot.Kind != controlKind || forbidden.Head.ControlSlot.ID != controlID || forbidden.Head.ControlSlot.Generation != generation {
		t.Fatalf("F8 forbidden snapshot does not match the active %s owner: %+v vs %+v", controlKind, forbidden.Head, owner)
	}
	return *forbidden.Head
}

func f8RequireUnchangedChain(t *testing.T, fx *pp10ContinuityFixture, prior []authority.Record) {
	t.Helper()
	_, chain := f8Chain(t, fx)
	if len(chain) != len(prior) || !reflect.DeepEqual(chain, prior) {
		t.Fatal("F8 gate request changed the signed chain")
	}
}

// f8RequireChainPrefix proves the signed chain retains its exact prior
// prefix across a protocol stage and returns the extended chain.
func f8RequireChainPrefix(t *testing.T, fx *pp10ContinuityFixture, prior []authority.Record) []authority.Record {
	t.Helper()
	_, chain := f8Chain(t, fx)
	if len(chain) < len(prior) || !reflect.DeepEqual(chain[:len(prior)], prior) {
		t.Fatal("F8 signed chain prefix changed")
	}
	return chain
}

// f8RequireHandoffGrant verifies the handoff added exactly one positioned
// authority record granting K2, fencing K1, targeting the pgB image, that
// the archived signed prefix is retained, the control slot is cleared, and
// pgB acknowledged the grant at that exact position.
func f8RequireHandoffGrant(t *testing.T, fx *pp10ContinuityFixture, fenced authority.Digest, prior []authority.Record, priorHead authority.HeadInfo, owner authority.HeadInfo, next authority.Digest, targetImage string) {
	t.Helper()
	head, chain := f8Chain(t, fx)
	if head.AuthorityHead != priorHead.AuthorityHead+1 {
		t.Fatalf("F8 handoff head=%d want=%d", head.AuthorityHead, priorHead.AuthorityHead+1)
	}
	if head.ActiveLineage != next || head.ControlSlot != (authority.ControlSlot{}) {
		t.Fatalf("F8 handoff did not complete clearance: active=%q slot=%+v", head.ActiveLineage, head.ControlSlot)
	}
	if len(chain) < len(prior) || !reflect.DeepEqual(chain[:len(prior)], prior) {
		t.Fatal("F8 handoff changed the archived signed prefix")
	}
	grants := 0
	for _, rec := range chain[len(prior):] {
		if !rec.Kind.IsAuthority() {
			continue
		}
		grants++
		var grant authority.LineageGrantPayload
		if grants > 1 || rec.Kind != authority.KindLineageGrant || rec.Position != priorHead.AuthorityHead+1 || json.Unmarshal(rec.Payload, &grant) != nil || grant.HandoffID != owner.ControlSlot.ID || grant.Generation != owner.ControlSlot.Generation || grant.NewLineage != next || grant.FencedLineage != fenced || grant.TargetImage != targetImage {
			t.Fatalf("F8 handoff grant record mismatch: position=%d kind=%s", rec.Position, rec.Kind)
		}
	}
	if grants != 1 {
		t.Fatalf("F8 handoff authority records=%d want=1", grants)
	}
	var position, acked uint64
	if err := fx.http.records.QueryRow(fx.http.ctx, `SELECT position,acked_position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&position, &acked); err != nil {
		t.Fatal(err)
	}
	if position != head.AuthorityHead || acked != head.AuthorityHead {
		t.Fatalf("F8 pgB markers did not acknowledge the grant: position=%d acked=%d head=%d", position, acked, head.AuthorityHead)
	}
}

// f8StorageWitness is the disclosure cell's additive per-instance wrapper: it
// counts every attempted protection write (on, off, delete) including
// attempts the backend rejects, and forwards reads unchanged.
type f8StorageWitness struct {
	records.RecordsStorage
	ons, offs, deletes atomic.Int64
}

func (w *f8StorageWitness) SetLegalHold(ctx context.Context, key, version string, on bool) error {
	if on {
		w.ons.Add(1)
	} else {
		w.offs.Add(1)
	}
	return w.RecordsStorage.SetLegalHold(ctx, key, version, on)
}

func (w *f8StorageWitness) DeleteVersion(ctx context.Context, key, version string) error {
	w.deletes.Add(1)
	return w.RecordsStorage.DeleteVersion(ctx, key, version)
}

func (w *f8StorageWitness) counters() (int64, int64, int64) {
	return w.ons.Load(), w.offs.Load(), w.deletes.Load()
}

// f8AttachStorageWitness wraps the service's RecordsStorage in place and
// records the exact service/storage pointer identities: the composed
// drillGatedStack stack retains this service pointer, so no unwrapped
// instance exists on the measured paths.
func f8AttachStorageWitness(t *testing.T, service *records.Service, label string) *f8StorageWitness {
	t.Helper()
	if service == nil || service.Storage == nil {
		t.Fatalf("F8 %s storage witness attach: service or storage missing", label)
	}
	w := &f8StorageWitness{RecordsStorage: service.Storage}
	service.Storage = w
	t.Logf("F8_STORAGE_WITNESS %s service=%p storage=%p", label, service, w)
	return w
}

func f8RequireNoStorageWrites(t *testing.T, w *f8StorageWitness, phase string) {
	t.Helper()
	if w == nil {
		t.Fatalf("F8 %s: storage witness is missing", phase)
	}
	ons, offs, deletes := w.counters()
	if ons != 0 || offs != 0 || deletes != 0 {
		t.Fatalf("F8 %s: attempted storage writes on=%d off=%d delete=%d", phase, ons, offs, deletes)
	}
}

// f8CalibrateStorageWitness proves each counter increments exactly once on an
// isolated sacrificial version even when the backend rejects the write, the
// other counters do not move, and the fixture object is never touched.
func f8CalibrateStorageWitness(t *testing.T, ctx context.Context, w *f8StorageWitness, label string) {
	t.Helper()
	const probeKey, probeVersion = "f8-sacrificial-storage-calibration", "probe-v1"
	if err := w.SetLegalHold(ctx, probeKey, probeVersion, true); err == nil {
		t.Fatalf("%s storage on-calibration unexpectedly succeeded", label)
	}
	if ons, offs, deletes := w.counters(); ons != 1 || offs != 0 || deletes != 0 {
		t.Fatalf("%s storage on-calibration counters on=%d off=%d delete=%d", label, ons, offs, deletes)
	}
	if err := w.SetLegalHold(ctx, probeKey, probeVersion, false); err == nil {
		t.Fatalf("%s storage off-calibration unexpectedly succeeded", label)
	}
	if ons, offs, deletes := w.counters(); ons != 1 || offs != 1 || deletes != 0 {
		t.Fatalf("%s storage off-calibration counters on=%d off=%d delete=%d", label, ons, offs, deletes)
	}
	if err := w.DeleteVersion(ctx, probeKey, probeVersion); err == nil {
		t.Fatalf("%s storage delete-calibration unexpectedly succeeded", label)
	}
	if ons, offs, deletes := w.counters(); ons != 1 || offs != 1 || deletes != 1 {
		t.Fatalf("%s storage delete-calibration counters on=%d off=%d delete=%d", label, ons, offs, deletes)
	}
	w.ons.Store(0)
	w.offs.Store(0)
	w.deletes.Store(0)
	f8RequireNoStorageWrites(t, w, label+" storage calibrated")
}
