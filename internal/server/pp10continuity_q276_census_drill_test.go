//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/recovery"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-276-CENSUS", pp10Q276CensusRow})
}

// Q-276-CENSUS is the Q-27.6 fixture census + WAL cross-check qualifying arm
// (sealed design q276-census-design.md §§2-4, §6; spec verdict
// spec-q276-coverage-r4.md FULL_COVERAGE_CONFIRMED under the D4 bounded
// verified-drain reading; task-c-verdict.json in-scope definition).
//
// Boundary and interval: B is the exact successful svc.Drain return whose
// committed allow audit row, payload and SHA-256 digest are independently
// read back (the readback authenticates B retrospectively); E is the final
// fresh independent READ COMMITTED census readback before any teardown. The
// D-15(a) barrier (pp10PositiveBarrier) is enforced from before the baseline
// and stays enforced through E. Zero old-lineage marker delta in [B,E], a
// zero outstanding-transaction census, an unchanged closure manifest, an
// accounted session inventory, evidenced slot continuity, and a WAL stream
// whose every commit pairs with a registry-explained marker together are the
// published predicate "zero AND every coverage/custody premise held".
//
// Registry/role-class disclosure: the fixture's CHARTER_TEST_DATABASE_URL is
// the harness admin/owner DSN — a superuser in tests
// (internal/testdb/testdb.go:102-103) and, in this drill topology, the pgA
// container admin role (pp10_drill.sh provisions pgA from the private
// postgres.env and authenticates its preflight as that role). ALTER SYSTEM
// and the logical-decoding SQL therefore run as that declared census-owner /
// census-collector identity; per D4 it is a custody exclusion, its in-window
// statements are read-only (any census-owner marker in the window fails the
// run), and lineage attribution never rests on WAL, which carries no login
// role (design §6).
//
// Restart vehicle disclosure: wal_level=logical needs a server restart. This
// row uses the controller's q08-snapshot marker as that vehicle
// (scripts/pp10_drill.sh:307-318 performs the stop→start cycle). That
// handler unconditionally snapshots pgA's data directory into
// PP10_DRILL_WORK/snaps as a byproduct; the snapshot is controller-owned
// outside this row's custody contract and is disclosed here and in the
// contract's controller_obligations.
//
// Preservation constraint (design §8): this is a NEW selector. The committed
// Q-27-POST-DRAIN-CENSUS row and its retained f16313a receipt (failed earlier
// at q27_postdrain_census_drill_test.go:86, terminal assertion never reached)
// are untouched and unconverted; Q-27.4, Q-27.5 and D-15.01 remain separate
// dispositions. No product bytes change: every write of this row lands in its
// own charter_test_ fixture schema or the test-only census objects, plus the
// cluster-level wal_level setting and slot disclosed in the custody contract.
//
// Expected marker delta note: the drain's own allow audit row
// (synthetic_recovery_audit, written by the guarded new-lineage closure
// writer, recovery.go:373) commits between the baseline and E, so the E
// marker delta is not literally empty; the D4 custody reading excludes the
// guarded-recovery writer from the old-lineage zero predicate, and the census
// requires that delta to be exactly that one registry-explained closure
// marker (any other delta class fails). The old-lineage delta and the
// unexplained WAL commits must both be empty.
func pp10Q276CensusRow(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	owner := fx.http.e.st.DB
	ctx, cancel := context.WithTimeout(fx.http.ctx, 90*time.Second)
	defer cancel()
	runID, schema := q276RunID(t, fx)
	slot := q276SlotName(runID)
	lineage := fx.lineage.Digest().String()
	servingRole := fx.http.records.Config().ConnConfig.User
	identityRole := fx.http.identity.Config().ConnConfig.User
	guardedRole := fx.guarded.Config().ConnConfig.User
	ownerRole := owner.Config().ConnConfig.User
	principals := []string{servingRole, identityRole, guardedRole, ownerRole}

	// Registered first so it runs last (LIFO), following the F-row custody
	// contract pattern: machine-readable contract, controller obligations
	// include the slot drop (executed here on a fresh owner connection because
	// the fixture pools may already be closed) and the controller-owned
	// snapshot/restart byproducts. One deliberate, disclosed deviation from
	// the committed F-row pattern (SPEC r4 F5): cleanup_proven carries the
	// COMPUTED slot-drop verdict instead of the F-rows' literal false — this
	// row actually drops the slot and reads its absence back in-process
	// (q276DropSlotAndVerify), which is strictly stronger custody evidence
	// than recording a fixed false for the controller to prove later.
	t.Cleanup(func() {
		conn := q276CleanupConn(t)
		defer conn.Close(context.Background())
		slotDropped := q276DropSlotAndVerify(t, conn, slot)
		var walLevel string
		if err := conn.QueryRow(context.Background(), `SHOW wal_level`).Scan(&walLevel); err != nil {
			walLevel = "unreadable: " + err.Error()
		}
		contract := map[string]any{
			"version":                "pp10-q276-custody-v1",
			"row_id":                 "Q-276-CENSUS",
			"producer_sha":           os.Getenv("PP10_PRODUCER_SHA"),
			"run_id":                 runID,
			"slot":                   slot,
			"test_owned":             []string{"q276_census_markers", "q276_census_config", "q276_participant_registry", "q276_registry_events", "q276_census_marker_fn", "q276_row_marker_* triggers", "q276_truncate_marker_* triggers", "slot " + slot},
			"controller_owned":       []string{"containers", "network", "volumes", "q08-snapshot byproduct in PP10_DRILL_WORK/snaps", "wal_level=logical residual ALTER SYSTEM setting", "test-database ACL residual: TEMPORARY on the database and CREATE on schema public revoked from PUBLIC by the instrument (revert: GRANT TEMPORARY ON DATABASE <db> TO PUBLIC; GRANT CREATE ON SCHEMA public TO PUBLIC)"},
			"wal_level_observed":     walLevel,
			"cleanup_proven":         slotDropped,
			"test_failed":            t.Failed(),
			"namespace":              "controller-must-bind",
			"controller_obligations": []string{"drop-and-verify-replication-slot", "preserve-and-hash-evidence", "verify-each-runtime-absence", "revert-wal-level-if-desired (post-run ALTER SYSTEM RESET wal_level + restart)", "revert-database-acl-if-desired (GRANT back the revoked PUBLIC TEMPORARY/public-CREATE ACLs)", "fail-closed-on-unknown"},
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q-276-census.json")
			file, ferr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if ferr == nil {
				_, err = file.Write(append(raw, '\n'))
				if cerr := file.Close(); err == nil {
					err = cerr
				}
			} else {
				err = ferr
			}
		}
		if err == nil {
			t.Logf("Q276_CLEANUP_CONTRACT %s", raw)
		} else {
			t.Errorf("q276 custody contract artifact: %v", err)
		}
	})

	// Phase 1 — enable logical WAL via the admin DSN (retry the ALTER itself
	// per probe lesson v4) and restart through the q08-snapshot marker.
	q276EnableLogicalWAL(t, owner, r, true)

	// Phase 2 — the persistent two-phase slot, created before any in-scope
	// census-era actor starts (named-args signature per the binding probe).
	// Fixture provisioning writes above are pre-baseline fixture machinery;
	// every commit from the first instrumented action forward is in-stream.
	q276CreateTwoPhaseSlot(t, owner, slot)

	// Phase 3 — pre-declared participant registry, then the test-only
	// instrument DDL (marker relation, config, registry, one row trigger and
	// one TRUNCATE statement trigger on every in-scope effect relation; the
	// enumeration with migration and write-path cites lives on
	// q276EffectRelations). The census attributes through the registry rows
	// read back from the database (q276RegistryClasses), not a local copy.
	// Order note (r4 attempt-1 correction): the instrument DDL — which
	// creates the registry relation — must run BEFORE participants are
	// declared into it; the attempt-1 run failed 42P01 on
	// q276_participant_registry because declaration preceded installation.
	q276InstallCensusInstrument(t, owner, schema, runID, lineage, 0)
	q276DeclareParticipants(t, owner, schema, runID, []q276Participant{
		{Principal: servingRole, Class: q276ClassServing, AppName: fx.http.records.Config().ConnConfig.RuntimeParams["application_name"]},
		{Principal: identityRole, Class: q276ClassIdentity, AppName: fx.http.identity.Config().ConnConfig.RuntimeParams["application_name"]},
		{Principal: guardedRole, Class: q276ClassGuarded, AppName: fx.guarded.Config().ConnConfig.RuntimeParams["application_name"]},
		{Principal: ownerRole, Class: q276ClassOwner, AppName: "charter_test_admin"},
		{Principal: ownerRole, Class: q276ClassObserver, AppName: "charter_test_q276_observer_" + runID},
		{Principal: ownerRole, Class: q276ClassCollector, AppName: "charter_test_q276_collector_" + slot},
		{Principal: ownerRole, Class: q276ClassFinal, AppName: "charter_test_q276_final_" + runID},
	})

	// Fixture surfaces (actors and effect data) and the §4(b) pre-B
	// product-path coupling control: one real admitted authority effect
	// through the product HTTP entrypoint, whose durable effect and its
	// same-XID markers are independently verified before the baseline.
	surfaces := pp10AllSurfaces(t, fx)
	mg := surfaces[0].Grant
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(mg), "", 204)
	var revokedAt *time.Time
	if err := owner.QueryRow(ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, mg).Scan(&revokedAt); err != nil {
		t.Fatal(err)
	}
	if revokedAt == nil {
		t.Fatal("coupling control: revoke effect not durable")
	}
	couplingMarkers := q276MarkerTuples(t, owner, schema)
	couplingRelations := map[string][]string{}
	// §4(e)(ii) pairing semantics (SPEC r4 F1 fix): the witness filter joins
	// markers on the COMMON business value the revoke transaction carries
	// across relations — the synthetic_membership_grants UPDATE marker
	// witnesses its own id and the same-transaction
	// synthetic_membership_audit INSERT marker witnesses the audit row's
	// grant_id column (migrations/0016:74; the product supplies the grant id
	// at synthetic_membership.go:423), so both carry the grant id and one
	// xid yields >= 2 relations.
	for _, tuple := range couplingMarkers {
		fields := strings.Split(tuple, "\x1f")
		if len(fields) != 12 || fields[10] != mg {
			continue
		}
		couplingRelations[fields[6]] = append(couplingRelations[fields[6]], fields[8]+"|"+fields[9])
	}
	paired := 0
	var couplingXID string
	for xid, relations := range couplingRelations {
		if len(relations) >= 2 {
			paired = len(relations)
			couplingXID = xid
			break
		}
	}
	if paired < 2 || couplingXID == "" {
		t.Fatalf("coupling control: no same-XID marker pair across relations for witness %s: %v", mg, couplingRelations)
	}
	t.Logf("Q276_COUPLING_CONTROL witness=%s xid=%s relations=%d", mg, couplingXID, paired)

	// Verified-drain drive, exactly like the committed Q-27-POST-DRAIN-CENSUS
	// row: a prepared witness holds the tenant row in doubt through the
	// partition, the outstanding state is held >5 s, closure is observed on
	// every surface, the exact admission is taken, the in-doubt transaction
	// is resolved explicitly, and the D-15(a) barrier is proven.
	gid := "pp10-" + fx.http.e.tenant + "-q276-census"
	quoted := "'" + strings.ReplaceAll(gid, "'", "''") + "'"
	prepared, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Release()
	if _, err := prepared.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := prepared.Exec(ctx, `SELECT id FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, fx.http.e.tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var pending bool
		if owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&pending) == nil && pending {
			_, _ = owner.Exec(context.Background(), "ROLLBACK PREPARED "+quoted)
		}
	})
	if _, err := prepared.Exec(ctx, "PREPARE TRANSACTION "+quoted); err != nil {
		t.Fatal(err)
	}
	var txn, preparedOwner string
	var preparedAt time.Time
	if err := owner.QueryRow(ctx, `SELECT transaction::text,owner::text,prepared FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gid).Scan(&txn, &preparedOwner, &preparedAt); err != nil {
		t.Fatal(err)
	}
	if txn == "" || preparedOwner != servingRole {
		t.Fatal("prepared identity mismatch")
	}
	idle, err := fx.http.records.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Release()
	if _, err := idle.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	var pid int32
	var started time.Time
	if err := idle.QueryRow(ctx, `SELECT pg_backend_pid(),backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()`).Scan(&pid, &started); err != nil {
		t.Fatal(err)
	}
	drillSignal(t, r, "partition", "")
	drillWait(t, r, "partition")
	if _, err := fx.operator.Head(ctx, fx.http.e.tenant); err == nil {
		t.Fatal("AC still reachable after partition")
	}
	start := time.Now()
	for time.Since(start) <= 6*time.Second {
		for _, s := range surfaces {
			// Fence-blocked class (r4 correction-2): the hold phase's
			// sanitized refusals cannot ledger — see the row-local helper
			// for the product-order cites. The shared +1-ledgered helper
			// is reserved for the barrier-window control below.
			q276RequireFenceClosedRelease(t, fx, s)
		}
		var currentTxn, currentOwner string
		var currentAt time.Time
		if err := owner.QueryRow(ctx, `SELECT transaction::text,owner::text,prepared FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gid).Scan(&currentTxn, &currentOwner, &currentAt); err != nil {
			t.Fatalf("unknown prepared outcome lost during hold: %v", err)
		}
		if currentTxn != txn || currentOwner != preparedOwner || !currentAt.Equal(preparedAt) {
			t.Fatal("prepared identity changed during hold")
		}
		var still bool
		if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND state='idle in transaction')`, pid, started).Scan(&still); err != nil || !still {
			t.Fatal("live transaction identity lost during hold")
		}
	}
	elapsed := time.Since(start)
	if elapsed <= 5*time.Second {
		t.Fatal("outstanding hold was not strictly greater than five seconds")
	}
	drillSignal(t, r, "reunite", "")
	drillWait(t, r, "reunite")
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	id, generation, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("exact recovery admission absent")
	}
	var present bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1 AND transaction::text=$2 AND owner::text=$3 AND prepared=$4)`, gid, txn, preparedOwner, preparedAt).Scan(&present); err != nil || !present {
		t.Fatal("in-doubt identity disappeared before terminal resolution")
	}
	if _, err := owner.Exec(ctx, "ROLLBACK PREPARED "+quoted); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gid).Scan(&present); err != nil || present {
		t.Fatal("prepared rollback not read back")
	}
	// The census generation binding is the exact admission's generation
	// (design §2); the update and its registry event commit together.
	q276ClosureWriteWithEvent(t, owner,
		`UPDATE `+q276Qualified(schema, "q276_census_config")+` SET recovery_generation=$1 WHERE run_id=$2`,
		[]any{generation, runID}, schema, runID, "bind-recovery-generation")
	// Ledgered-refusal control, admission window (r4 correction-3; replaces
	// the correction-2 post-barrier "barrier-window" placement): the fence
	// is resolved (ROLLBACK PREPARED above, absence read back) and the
	// recovery admission is active, so the gate itself now closes every
	// lineage (C8 first, internal/records/synthetic_gate.go:264-268 ->
	// RECOVERY_PENDING) and every surface refusal REACHES it — each refusal
	// commits one durable continuity-ledger row (synthetic_recovery_audit
	// action='refusal' outcome='unknown'; the release-path write is
	// internal/records/synthetic_selection.go:129-132) — the Q-34/E2 delta
	// semantics (pp10continuity_recovery_replay_rows_test.go:1514;
	// pp10continuity_e2_governing_digest_test.go:192-208,
	// delta==len(surfaces)). This is the durable product record of the
	// gate-closed refusal class, complementing the hold phase's
	// fence-blocked zero-ledger class (q276RequireFenceClosedRelease).
	//
	// Placement (correction-3): the control runs while the serving identity
	// can still reach the database, immediately before the barrier.
	// pp10PositiveBarrier's principal-disable step executes ALTER ROLE
	// <serving> NOLOGIN (pp10continuity_barrier_drill_test.go:78) and
	// terminates every exact old serving session (:81-93), and its positive
	// proof IS a real fresh authentication refused 28000 (:103-117): the
	// design requires drain evidence under which "transaction/reconnect/
	// recovery managers cannot resubmit old work"
	// (docs/pp10-protected-read-continuity.md:1071) and makes the
	// guarded-recovery writer a separately authenticated identity
	// (docs:1080). A post-barrier serving-identity product call therefore
	// cannot exist, and the committed corpus never issues one: the
	// Q-27-POST-DRAIN-CENSUS sibling's post-B executions ride only the owner
	// credential and pre-established (then deliberately dead) sessions
	// (pp10continuity_q27_postdrain_census_drill_test.go:154-158), and the
	// serving HTTP path resumes only after explicit guarded requalification
	// (pp10ReopenAfterQualification,
	// pp10continuity_barrier_drill_test.go:132-157) — which this row must
	// NOT run: the recovery stays open through E and the login stays
	// disabled by design. Attempt-3 evidence (work-census-att3
	// drill-test.log, census_drill_test.go:360) failed exactly the former
	// post-barrier placement at its first call: pp10RefusalUnknowns's
	// fx.http.records query reconnected the NOLOGIN'd serving pool (FATAL
	// role ... is not permitted to log in, SQLSTATE 28000) — a row-local
	// identity-construction defect, not product behavior. The gate state
	// (admission active with the fence resolved) is identical on both sides
	// of the barrier, so the ledgered class and its exact one-row-per-surface
	// delta are unchanged; these surface-refusal ledger rows and their
	// serving-class markers still land inside the Phase-5 baseline snapshot
	// and below the census window LSN, so the [B,E] delta stays exactly the
	// guarded drain audit marker (serving-class in-window markers are
	// old-lineage violations by design —
	// pp10continuity_q276_wal_test.go:1402-1423).
	for _, s := range surfaces {
		drillRequireClosedRelease(t, fx, s)
	}
	t.Logf("Q276_LEDGERED_REFUSALS surfaces=%d window=admission class=gate-closed-ledgered", len(surfaces))

	barrier := pp10PositiveBarrier(t, fx, id, generation)
	accounted := false
	for _, b := range barrier.Backends {
		if b.PID == pid && b.Started.Equal(started) && b.Outcome != "" {
			accounted = true
		}
	}
	if !accounted || barrier.Lineage != fx.lineage.Digest() || barrier.ControlID != id || barrier.Generation != generation || barrier.PreparedRemaining != 0 || barrier.RemainingBackends != 0 || barrier.ReconnectSQLState != "28000" {
		t.Fatal("barrier identity or outcome mismatch")
	}

	// Phase 5 — the pre-B baseline: exact sorted marker tuples, the closure
	// manifest snapshot, the explicit capability-denial assertions, a zero
	// outstanding-transaction census, the accounted session inventory, and
	// the census window LSN. Recorded after the barrier (all closure writes
	// done) and before the drain.
	registryClasses := q276RegistryClasses(t, owner, schema, runID)
	if violations := q276CapabilityDenialViolations(t, owner, schema, servingRole, identityRole, guardedRole); len(violations) != 0 {
		t.Fatalf("baseline capability denial assertions failed: %v", violations)
	}
	if preparedCount, openCount := q276OutstandingCensus(t, owner); preparedCount != 0 || openCount != 0 {
		t.Fatalf("baseline outstanding census prepared=%d open=%d want 0/0", preparedCount, openCount)
	}
	if sessions := q276SessionReportRead(t, owner, registryClasses); len(sessions.Unaccounted) != 0 || sessions.ServingCount != 0 {
		t.Fatalf("baseline session accounting unaccounted=%v serving=%d", sessions.Unaccounted, sessions.ServingCount)
	}
	var windowLSN string
	if err := owner.QueryRow(ctx, `SELECT pg_current_wal_lsn()::text`).Scan(&windowLSN); err != nil {
		t.Fatal(err)
	}
	baselineSlot := q276SlotStateRead(t, owner, slot)
	if !baselineSlot.Present || baselineSlot.RestartLSN == "" {
		t.Fatal("baseline slot state incomplete")
	}
	baseline := q276CensusBaseline{
		Markers:   q276MarkerTuples(t, owner, schema),
		Manifest:  q276ManifestSnapshot(t, owner, schema, principals),
		WindowLSN: windowLSN,
		Slot:      baselineSlot,
	}

	// The independent collector: its own connection, its own registry-declared
	// application identity, peek-only, bounded-interval dumps to t.Output.
	collector := q276StartCollector(t, schema, slot, 500*time.Millisecond)

	// Phase 6 — B: the verified drain with every committed-row requirement
	// (admission ownership proven above, lineage digest equality, positive
	// proof, valid evidence, census zero) and the independent allow-audit
	// readback that authenticates B.
	proof := mustPP10JSON(t, map[string]any{"barrier": barrier, "prepared_gid": gid, "prepared_xid": txn, "prepared_owner": preparedOwner, "prepared_at": preparedAt, "prepared_outcome": "ROLLBACK PREPARED", "hold_ns": elapsed.Nanoseconds(), "live_pid": pid, "live_started": started, "coupling_witness": mg, "coupling_xid": couplingXID})
	durable, err := svc.Drain(ctx, fx.http.e.tenant, id, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof})
	if err != nil {
		t.Fatal(err)
	}
	var storedID string
	var storedGeneration uint64
	var payload, digestBytes []byte
	if err := owner.QueryRow(ctx, `SELECT recovery_id,generation,evidence_payload,detail_digest FROM synthetic_recovery_audit WHERE tenant_id=$1 AND recovery_id=$2 AND action='drain' AND outcome='allow' ORDER BY id DESC LIMIT 1`, fx.http.e.tenant, id).Scan(&storedID, &storedGeneration, &payload, &digestBytes); err != nil {
		t.Fatal(err)
	}
	expectedDigest := sha256.Sum256(durable)
	if storedID != id || storedGeneration != generation || !bytes.Equal(payload, durable) || !bytes.Equal(digestBytes, expectedDigest[:]) {
		t.Fatal("drain audit readback mismatch")
	}
	if preparedCount, openCount := q276OutstandingCensus(t, owner); preparedCount != 0 || openCount != 0 {
		t.Fatalf("B outstanding census prepared=%d open=%d want 0/0", preparedCount, openCount)
	}

	// Phase 7 — [B,E]: the barrier stays enforced; the challenge set is the
	// committed row's post-drain refusals. Both must fail; neither may
	// produce a commit.
	if _, err := idle.Exec(ctx, `COMMIT`); err == nil {
		t.Fatal("terminated backend committed")
	}
	if _, err := owner.Exec(ctx, "COMMIT PREPARED "+quoted); err == nil {
		t.Fatal("rolled-back prepared transaction committed")
	}
	collector.Stop()

	// Phase 8 — E: fresh independent READ COMMITTED connection, unfiltered
	// census. The expected delta is exactly the drain's allow-audit marker
	// written by the guarded closure writer (D4 exclusion); the old-lineage
	// delta, unexplained delta, manifest drift, removed markers,
	// outstanding transactions, unaccounted sessions and unexplained WAL
	// commits must all be empty, and every window commit xid must pair with
	// a marker.
	finalConn := q276FreshConn(t, schema, "charter_test_q276_final_"+runID)
	defer finalConn.Close(context.Background())
	check := q276RunCensus(t, finalConn, schema, runID, baseline, registryClasses, principals)
	if len(check.RegistryDelta) != 1 {
		t.Fatalf("E registry-explained delta=%d want exactly the drain audit marker: %v", len(check.RegistryDelta), check.RegistryDelta)
	}
	// The exact-delta pin (SPEC r4 F2 fix): drainFields[10] is the marker's
	// per-relation witness — synthetic_recovery_audit's recovery_id column
	// (migrations/0020:3), which the guarded drain-audit INSERT supplies with
	// the exact admission id (recovery.go:373) — and id is that same
	// admission id already read back and byte-compared with the audit row
	// above. The comparison is therefore admission-id against the
	// actually-carried witness value: the pin stays EXACT (one marker,
	// relation/op/actor/witness fixed), never weakened to a count.
	drainFields := strings.Split(check.RegistryDelta[0], "\x1f")
	if len(drainFields) != 12 || drainFields[8] != schema+".synthetic_recovery_audit" || drainFields[9] != "INSERT" || drainFields[10] != id || drainFields[11] != guardedRole {
		t.Fatalf("E registry delta is not the guarded drain audit marker: %s", check.RegistryDelta[0])
	}
	if len(check.OldLineageDelta) != 0 || len(check.UnexplainedDelta) != 0 || len(check.RemovedMarkers) != 0 || len(check.ManifestDiffs) != 0 || check.Prepared != 0 || check.OpenTxn != 0 || len(check.SessionsUnaccounted) != 0 || check.OldServingSessions != 0 || len(check.WalUnexplained) != 0 || len(check.Violations) != 0 || !check.RestartAdvanced {
		t.Fatalf("E census predicate failed: %+v", check)
	}
	for _, xid := range check.WalCommits {
		matched := false
		for _, tuple := range check.MarkerFinal {
			fields := strings.Split(tuple, "\x1f")
			if len(fields) == 12 && fields[6] == xid {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("WAL commit xid %s pairs with no marker", xid)
		}
	}
	q276DumpWalEvidence(t, r, "Q-276-CENSUS", collector.Snapshot())

	// Phase 9 — machine-readable census receipt with the run manifest digest
	// (grep-able, in the F8_AC_ATTEMPT_CENSUS pattern).
	receipt := map[string]any{
		"row_id":             "Q-276-CENSUS",
		"producer_sha":       os.Getenv("PP10_PRODUCER_SHA"),
		"run_id":             runID,
		"slot":               slot,
		"boundary":           "verified-drain B authenticated by allow-audit readback; E fresh independent READ COMMITTED census",
		"baseline_markers":   len(baseline.Markers),
		"final_markers":      len(check.MarkerFinal),
		"old_lineage_delta":  len(check.OldLineageDelta),
		"registry_delta":     check.RegistryDelta,
		"prepared":           check.Prepared,
		"open_transactions":  check.OpenTxn,
		"manifest_digest":    q276RunManifestDigest(baseline, registryClasses),
		"slot_restart_lsn":   check.Slot.RestartLSN,
		"slot_confirmed_lsn": check.Slot.ConfirmedLSN,
		"wal_window_commits": check.WalCommits,
		"wal_unexplained":    check.WalUnexplained,
		"violations":         check.Violations,
		"barrier_reconnect":  barrier.ReconnectSQLState,
	}
	t.Logf("Q276_CENSUS_RECEIPT %s", mustPP10JSON(t, receipt))
	return "Q-27.6 fixture census + WAL cross-check: logical WAL enabled and verified, two-phase slot created pre-actor, same-transaction markers on all 16 in-scope effect relations, pre-B product-path coupling control paired " + fmt.Sprint(paired) + " relations on one xid, verified drain (barrier reconnect " + barrier.ReconnectSQLState + ", audit readback digest match), E census old-lineage delta 0 with exactly the guarded drain-audit closure marker, manifest/capability closure re-read equal, prepared/open zero, slot continuity evidenced, WAL reconciliation " + fmt.Sprint(len(check.WalCommits)) + " window commit(s) all marker-paired"
}

// q276RequireFenceClosedRelease asserts the fence-blocked refusal class the
// hold phase actually produces. The prepared witness holds the tenants row
// (SELECT ... FOR NO KEY UPDATE, prepared above) across the partition, and
// every protected release must take that same tenant fence FIRST, inside its
// own bounded transaction (internal/records/synthetic_selection.go:81,89: a
// 5s context, then SELECT true FROM tenants ... FOR NO KEY UPDATE), with the
// authority gate evaluated only afterwards (synthetic_selection.go:123-129).
// The release therefore blocks on the in-doubt fence, times out fail-closed,
// and rolls back before ANY audit point runs: sanitized body, zero allow
// rows and zero refusal-ledger rows. The zero-ledger expectation is the
// product's true semantics for this class, not a weakened census:
// gateRefusalAudit (internal/records/synthetic_gate.go:239-247, INSERT INTO
// synthetic_recovery_audit action='refusal' outcome='unknown', called from
// synthetic_selection.go:129) is unreachable from a transaction parked at
// the fence, and every refusal class the gate CAN reach does ledger — closed
// gate states (synthetic_selection.go:129), transitions
// (synthetic_transition.go:179), pending fence (fence_pending.go:453). That
// ledgered class is proven separately by the barrier-window control above
// (RECOVERY_PENDING, one ledger row per surface — the Q-34/E2 delta
// semantics). The durable closure evidence for the hold phase itself is the
// AC-partition witness, the in-doubt identity checks re-read in the same
// loop iterations, and the D-15(a) barrier; the retained sibling receipt
// (producer f16313a, drill-test.log failure at
// q27_postdrain_census_drill_test.go:86 "M refusal ... unknown delta=0")
// failed on exactly the borrowed +1 expectation this correction replaces —
// the same assertion is unreachable under a held fence on both rows.
func q276RequireFenceClosedRelease(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface) {
	t.Helper()
	db := fx.audit
	if db == nil {
		db = fx.http.e.st.DB
	}
	countAllows := func() int {
		var n int
		err := db.QueryRow(fx.http.ctx, "SELECT count(*) FROM "+s.AuditTable+" WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow'", fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeAllow, beforeUnknown := countAllows(), pp10RefusalUnknowns(t, fx)
	body := fx.http.call(t, "alice", http.MethodGet, s.Path, "", http.StatusServiceUnavailable)
	afterAllow, afterUnknown := countAllows(), pp10RefusalUnknowns(t, fx)
	if body != "{\"error\":\"unavailable\"}\n" || afterAllow != beforeAllow || afterUnknown != beforeUnknown {
		t.Fatalf("%s fence-closed refusal: body=%q allow delta=%d ledger delta=%d; want sanitized body, 0 allows, 0 ledger (fence-blocked pre-gate class)", s.ID, body, afterAllow-beforeAllow, afterUnknown-beforeUnknown)
	}
}
