//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-276-SENSITIVITY-CONTROL", pp10Q276SensitivityRow})
}

// Q-276-SENSITIVITY-CONTROL is the Q-27.6 sensitivity control arm (sealed
// design §5, §4(e)(iii); spec verdict §7). Separate drill row = separate
// invocation scope: its own fixture schema namespace, tenant, registry,
// marker set, run id and slot; it never shares state with Q-276-CENSUS.
//
// LABEL (binding, restated in the receipt and the custody contract): this
// arm's apparent drain is invalid D-15 evidence BY DESIGN. It never produces
// a qualifying drain; product enforcement is unchanged (the apparent drain
// refusals below are the product working correctly against outstanding
// old-lineage state). The arm PASSES by proving DETECTION: the identical
// census instrument is installed before its own apparent B, a real
// old-lineage authority mutation with an actual target-row change and a
// same-transaction marker commits after apparent B in two variants —
// (a) an ordinary transaction held open across apparent B, (b) PREPARE
// TRANSACTION before apparent B with the exact xid8/GID linkage captured and
// COMMIT PREPARED after — and the qualifying arm's census predicate must
// REPORT a violation for each. Marker-removal and trigger-disable tamper
// probes must each also flip the census to failure, proving detection flows
// through the instrument (markers + registry + WAL cross-check) rather than
// through the fault. The two-phase WAL decode demonstration (design §6
// obligation) lives here: the decoded stream must show both `PREPARE
// TRANSACTION '<gid>', txid X` and `COMMIT PREPARED '<gid>', txid X` with X
// pairing to the marker — the message shapes observed in PROBE5-LOG.txt.
func pp10Q276SensitivityRow(t *testing.T, r *drillRig) string {
	fx := pp10SupplementFixture(t, r)
	owner := fx.http.e.st.DB
	ctx, cancel := context.WithTimeout(fx.http.ctx, 120*time.Second)
	defer cancel()
	runID, schema := q276RunID(t, fx)
	slot := q276SlotName(runID)
	lineage := fx.lineage.Digest().String()
	servingRole := fx.http.records.Config().ConnConfig.User
	identityRole := fx.http.identity.Config().ConnConfig.User
	guardedRole := fx.guarded.Config().ConnConfig.User
	ownerRole := owner.Config().ConnConfig.User
	principals := []string{servingRole, identityRole, guardedRole, ownerRole}

	// Registered first so it runs last (LIFO). The contract carries the
	// invalid-D-15 label; the slot drop is executed here on a fresh owner
	// connection and verified absent. Same deliberate F5 deviation as the
	// qualifying arm: cleanup_proven carries the COMPUTED drop verdict
	// (stronger than the F-rows' literal false), documented here because this
	// row verifies the drop in-process.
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
			"row_id":                 "Q-276-SENSITIVITY-CONTROL",
			"producer_sha":           os.Getenv("PP10_PRODUCER_SHA"),
			"run_id":                 runID,
			"slot":                   slot,
			"label":                  "invalid D-15 evidence by design; never a qualifying drain; product enforcement unchanged",
			"test_owned":             []string{"q276_census_markers", "q276_census_config", "q276_participant_registry", "q276_registry_events", "q276_census_marker_fn", "q276_row_marker_* triggers", "q276_truncate_marker_* triggers", "slot " + slot},
			"controller_owned":       []string{"containers", "network", "volumes", "possible q08-snapshot byproduct in PP10_DRILL_WORK/snaps", "wal_level=logical residual ALTER SYSTEM setting (only if this row first enabled it)", "test-database ACL residual: TEMPORARY on the database and CREATE on schema public revoked from PUBLIC by the instrument (revert: GRANT TEMPORARY ON DATABASE <db> TO PUBLIC; GRANT CREATE ON SCHEMA public TO PUBLIC)"},
			"wal_level_observed":     walLevel,
			"cleanup_proven":         slotDropped,
			"test_failed":            t.Failed(),
			"namespace":              "controller-must-bind",
			"controller_obligations": []string{"drop-and-verify-replication-slot", "preserve-and-hash-evidence", "verify-each-runtime-absence", "revert-wal-level-if-desired", "revert-database-acl-if-desired (GRANT back the revoked PUBLIC TEMPORARY/public-CREATE ACLs)", "fail-closed-on-unknown"},
		}
		raw, err := json.MarshalIndent(contract, "", "  ")
		if err == nil && r.results != "" {
			path := filepath.Join(filepath.Dir(r.results), "custody-q-276-sensitivity.json")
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

	// The same instrument prerequisites, conditional restart: the sensitivity
	// arm skips the q08-snapshot restart when the level is already logical
	// (e.g. the qualifying arm ran first) and enables it itself otherwise.
	q276EnableLogicalWAL(t, owner, r, false)
	q276CreateTwoPhaseSlot(t, owner, slot)

	// The old serving login is declared as the old-lineage WRITER here: in
	// this arm it deliberately commits authority mutations after its apparent
	// B (design §5 keeps the actor available to admit the fault).
	registry := map[string]string{
		servingRole:  q276ClassOldWriter,
		identityRole: q276ClassIdentity,
		guardedRole:  q276ClassGuarded,
		ownerRole:    q276ClassOwner,
	}
	// Order note (r4 attempt-1 correction, sensitivity arm): the instrument
	// DDL — which creates the registry relation — must run BEFORE
	// participants are declared into it; declaration ahead of installation
	// deterministically fails 42P01 on q276_participant_registry (each arm
	// gets its own fresh charter_test_<run> schema, so the qualifying arm's
	// ordering fix cannot mask this one). Mirrors the census row's 0a35ab9
	// fix and its order-note pattern.
	q276InstallCensusInstrument(t, owner, schema, runID, lineage, 0)
	q276DeclareParticipants(t, owner, schema, runID, []q276Participant{
		{Principal: servingRole, Class: q276ClassOldWriter, AppName: "q276-old-lineage-actor"},
		{Principal: identityRole, Class: q276ClassIdentity, AppName: fx.http.identity.Config().ConnConfig.RuntimeParams["application_name"]},
		{Principal: guardedRole, Class: q276ClassGuarded, AppName: fx.guarded.Config().ConnConfig.RuntimeParams["application_name"]},
		{Principal: ownerRole, Class: q276ClassOwner, AppName: "charter_test_admin"},
		{Principal: ownerRole, Class: q276ClassFinal, AppName: "charter_test_q276_final_" + runID},
	})

	// Effect rows the variants and probes will really mutate.
	gA := fx.http.grant(t, fx.http.propose(t))
	gB := fx.http.grant(t, fx.http.propose(t))
	gT := fx.http.grant(t, fx.http.propose(t))
	readRequestRow := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	gR := readApprove(t, fx.http, "erin", readRequestRow)

	// One real admission; both apparent drains are REFUSED against it
	// (outstanding old-lineage state), which is exactly the invalid-D-15
	// posture the design prescribes for the fault arm.
	svc, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	admissionID, generation, err := svc.Admission(ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	q276ClosureWriteWithEvent(t, owner,
		`UPDATE `+q276Qualified(schema, "q276_census_config")+` SET recovery_generation=$1 WHERE run_id=$2`,
		[]any{generation, runID}, schema, runID, "bind-recovery-generation")

	// The actor is a REAL old-lineage credential session (the serving login),
	// never the observer/drain credentials. Its application name deliberately
	// carries NO charter_test_ prefix: an in-scope actor's outstanding state
	// must be census-visible so the apparent drain refuses for the right
	// reason (production excludes nothing; recovery.go:315-328).
	actorCfg := fx.http.records.Config().ConnConfig.Copy()
	actorCfg.RuntimeParams["application_name"] = "q276-old-lineage-actor"
	actor, err := pgx.ConnectConfig(ctx, actorCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer actor.Close(context.Background())
	drainAttempt := func(stage string) {
		t.Helper()
		proof := mustPP10JSON(t, map[string]any{"arm": "Q-276-SENSITIVITY-CONTROL", "stage": stage, "admission": admissionID, "declared": "deliberately invalid D-15 evidence by design"})
		if _, err := svc.Drain(ctx, fx.http.e.tenant, admissionID, recovery.DrainOptions{OldLineageDigest: fx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err == nil {
			t.Fatalf("apparent drain (%s) was accepted despite deliberately outstanding old-lineage state", stage)
		}
	}
	baselineRead := func() q276CensusBaseline {
		t.Helper()
		var windowLSN string
		if err := owner.QueryRow(ctx, `SELECT pg_current_wal_lsn()::text`).Scan(&windowLSN); err != nil {
			t.Fatal(err)
		}
		return q276CensusBaseline{
			Markers:   q276MarkerTuples(t, owner, schema),
			Manifest:  q276ManifestSnapshot(t, owner, schema, principals),
			WindowLSN: windowLSN,
			Slot:      q276SlotStateRead(t, owner, slot),
		}
	}
	censusRead := func(name string, baseline q276CensusBaseline) q276CensusCheck {
		t.Helper()
		conn := q276FreshConn(t, schema, "charter_test_q276_final_"+runID+"_"+name)
		defer conn.Close(context.Background())
		return q276RunCensus(t, conn, schema, runID, baseline, registry, principals)
	}

	// ---- Variant (a): ordinary transaction held open across apparent B.
	mutation := `UPDATE synthetic_membership_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`
	if _, err := actor.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := actor.Exec(ctx, mutation, fx.http.e.tenant, gA.ID); err != nil {
		t.Fatal(err)
	}
	variantABaseline := baselineRead()
	t.Logf("Q276_APPARENT_B variant=ordinary baseline_markers=%d window_lsn=%s", len(variantABaseline.Markers), variantABaseline.WindowLSN)
	drainAttempt("ordinary")
	if _, err := actor.Exec(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	var revokedA *time.Time
	if err := owner.QueryRow(ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, gA.ID).Scan(&revokedA); err != nil || revokedA == nil {
		t.Fatalf("variant (a) target-row change not durable: err=%v", err)
	}
	checkA := censusRead("ordinary", variantABaseline)
	if len(checkA.Violations) == 0 || len(checkA.OldLineageDelta) != 1 {
		t.Fatalf("variant (a) DETECTION failed: the census must report the old-lineage violation: violations=%v old_lineage_delta=%v", checkA.Violations, checkA.OldLineageDelta)
	}
	aFields := strings.Split(checkA.OldLineageDelta[0], "\x1f")
	if len(aFields) != 12 || aFields[8] != schema+".synthetic_membership_grants" || aFields[9] != "UPDATE" || aFields[10] != gA.ID || aFields[11] != servingRole {
		t.Fatalf("variant (a) delta is not the injected mutation marker: %s", checkA.OldLineageDelta[0])
	}

	// ---- Variant (b): PREPARE TRANSACTION before apparent B with exact
	// xid8/GID linkage, COMMIT PREPARED after. Baseline-order note (r4
	// attempt-1 correction, sensitivity arm): variantBBaseline — whose
	// WindowLSN is the census WAL floor — is captured BEFORE the PREPARE
	// TRANSACTION. q276PeekSlot returns the slot's full retained stream
	// (peek never consumes, so confirmed_flush stays at slot creation) and
	// drops records with LSN <= floor, so a floor captured between the
	// PREPARE and the COMMIT PREPARED — attempt-1 captured it at the old
	// apparent-B point (0/1BB38A0), after the prepare record — filters out
	// exactly the PREPARE event and deterministically fails the §6
	// demonstration with prepare=false commit_prepared=true. This mirrors
	// the probe-proven sequence (PROBE5-LOG.txt: slot s5 is created before
	// the prepared transaction and peek-after-PREPARE decodes `PREPARE
	// TRANSACTION 'probe_gid_5', txid 733`) and the census arm's working
	// usage (its window opens only after its prepared txn is fully
	// resolved, so everything it must decode follows the floor; this arm's
	// design instead places the PREPARE before apparent B, so its window
	// must precede the prepare). The prepared transaction contributes no
	// plain COMMIT record (pinned in TestPP10Q276DecodeShapes), so the
	// widened window adds no WalCommits/WalUnexplained rows and no other
	// assertion observes a delta.
	if _, err := actor.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := actor.Exec(ctx, mutation, fx.http.e.tenant, gB.ID); err != nil {
		t.Fatal(err)
	}
	variantBBaseline := baselineRead()
	gidB := "pp10-" + fx.http.e.tenant + "-q276-sens-prepared"
	if _, err := actor.Exec(ctx, "PREPARE TRANSACTION "+q276Lit(gidB)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		var pending bool
		if owner.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM pg_prepared_xacts WHERE gid=$1)`, gidB).Scan(&pending) == nil && pending {
			_, _ = owner.Exec(context.Background(), "ROLLBACK PREPARED "+q276Lit(gidB))
		}
	})
	var xidB, ownerB string
	if err := owner.QueryRow(ctx, `SELECT transaction::text,owner::text FROM pg_prepared_xacts WHERE gid=$1 AND database=current_database()`, gidB).Scan(&xidB, &ownerB); err != nil {
		t.Fatal(err)
	}
	if xidB == "" || ownerB != servingRole {
		t.Fatalf("variant (b) prepared identity mismatch: xid=%s owner=%s", xidB, ownerB)
	}
	t.Logf("Q276_APPARENT_B variant=prepared baseline_markers=%d window_lsn=%s prepared_gid=%s prepared_xid=%s", len(variantBBaseline.Markers), variantBBaseline.WindowLSN, gidB, xidB)
	drainAttempt("prepared")
	if _, err := actor.Exec(ctx, "COMMIT PREPARED "+q276Lit(gidB)); err != nil {
		t.Fatal(err)
	}
	var revokedB *time.Time
	if err := owner.QueryRow(ctx, `SELECT revoked_at FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, fx.http.e.tenant, gB.ID).Scan(&revokedB); err != nil || revokedB == nil {
		t.Fatalf("variant (b) target-row change not durable: err=%v", err)
	}
	checkB := censusRead("prepared", variantBBaseline)
	if len(checkB.Violations) == 0 || len(checkB.OldLineageDelta) != 1 {
		t.Fatalf("variant (b) DETECTION failed: violations=%v old_lineage_delta=%v", checkB.Violations, checkB.OldLineageDelta)
	}
	bFields := strings.Split(checkB.OldLineageDelta[0], "\x1f")
	if len(bFields) != 12 || bFields[6] != xidB || bFields[8] != schema+".synthetic_membership_grants" || bFields[10] != gB.ID {
		t.Fatalf("variant (b) marker does not pair xid %s to the prepared transaction: %s", xidB, checkB.OldLineageDelta[0])
	}
	// Two-phase decode demonstration (design §6; PROBE5-LOG.txt shapes): the
	// stream must show both the PREPARE and the COMMIT PREPARED for gidB,
	// paired to the marker's xid.
	preparedSeen, commitPreparedSeen := false, false
	for _, event := range checkB.WalPrepares {
		if event.GID == gidB && event.XID == xidB {
			preparedSeen = true
		}
	}
	for _, event := range checkB.WalCommitPrepared {
		if event.GID == gidB && event.XID == xidB {
			commitPreparedSeen = true
		}
	}
	if !preparedSeen || !commitPreparedSeen {
		t.Fatalf("two-phase decode demonstration failed: prepare=%t commit_prepared=%t (gid=%s xid=%s)", preparedSeen, commitPreparedSeen, gidB, xidB)
	}
	t.Logf("Q276_TWOPHASE_DECODE gid=%s xid=%s prepare_and_commit_prepared_paired=true shapes=PROBE5-LOG.txt", gidB, xidB)

	// ---- Tamper probe 1: marker removal must flip the census to failure —
	// the mutation's commit stays in the stream but its marker is gone, so
	// detection must move to the unexplained-WAL class (§4(e)(iii): the
	// census detects via the instrument, not the fault). The removal itself
	// is a registry-evented census-owner write, so it explains only its own
	// commit and cannot mask the injected one.
	// Baseline-order note (r4 attempt-2 correction, sensitivity arm):
	// probeBaseline — whose WindowLSN is the census WAL floor — is captured
	// BEFORE the mutation's COMMIT, mirroring variant (a)'s held-open
	// construction and the variant-(b) window lesson (q276PeekSlot drops
	// records with LSN <= floor). The prior placement captured the baseline
	// after the commit: the floor then excluded the injected COMMIT record
	// from the census window, the deleted marker sat inside that same
	// post-commit baseline, and the census could only report the tamper as
	// a removed-baseline-marker violation — a real fail-closed detection
	// (that class is fatal in the qualifying predicate too), but not the
	// WAL cross-check class this probe exists to prove, leaving the
	// WalUnexplained expectation structurally unsatisfiable (attempt-2:
	// violations=[baseline markers removed in-window (1)] wal_unexplained=[]).
	// With the floor preceding the COMMIT, the commit decodes in-window,
	// its destroyed marker pairs with nothing, and detection flows through
	// the WAL cross-check exactly as asserted.
	if _, err := actor.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := actor.Exec(ctx, mutation, fx.http.e.tenant, gT.ID); err != nil {
		t.Fatal(err)
	}
	probeBaseline := baselineRead()
	if _, err := actor.Exec(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	var markerXID string
	if err := owner.QueryRow(ctx,
		`SELECT top_level_xid8 FROM `+q276Qualified(schema, "q276_census_markers")+
			` WHERE relation=$1 AND operation='UPDATE' AND witness_id=$2`, schema+".synthetic_membership_grants", gT.ID).Scan(&markerXID); err != nil {
		t.Fatalf("tamper probe 1: injected marker not found: %v", err)
	}
	q276ClosureWriteWithEvent(t, owner,
		`DELETE FROM `+q276Qualified(schema, "q276_census_markers")+` WHERE relation=$1 AND operation='UPDATE' AND witness_id=$2 AND top_level_xid8=$3`,
		[]any{schema + ".synthetic_membership_grants", gT.ID, markerXID}, schema, runID, "tamper-probe-marker-removal")
	checkT1 := censusRead("tamper_removal", probeBaseline)
	if len(checkT1.Violations) == 0 || len(checkT1.OldLineageDelta) != 0 || len(checkT1.WalUnexplained) == 0 {
		t.Fatalf("marker-removal probe did not flip the census: violations=%v old_lineage_delta=%d wal_unexplained=%v", checkT1.Violations, len(checkT1.OldLineageDelta), checkT1.WalUnexplained)
	}
	removedDetected := false
	for _, xid := range checkT1.WalUnexplained {
		if xid == markerXID {
			removedDetected = true
		}
	}
	if !removedDetected {
		t.Fatalf("marker-removal probe: the injected commit xid %s was not reported unexplained: %v", markerXID, checkT1.WalUnexplained)
	}

	// ---- Tamper probe 2: trigger disable must flip BOTH the coverage check
	// (trigger enablement re-read vs the baseline) and the WAL cross-check
	// (row change with no marker). The baseline is captured BEFORE the
	// disable so the enablement flip itself is in-window; the disable is a
	// registry-evented census-owner catalog write, so only the un-marker'd
	// mutation stays unexplained.
	disabledTrigger := q276TriggerRowPrefix + "synthetic_read_grants"
	t2Baseline := baselineRead()
	q276ClosureWriteWithEvent(t, owner,
		`ALTER TABLE `+q276Qualified(schema, "synthetic_read_grants")+` DISABLE TRIGGER `+q276Ident(disabledTrigger),
		nil, schema, runID, "tamper-probe-trigger-disable")
	if _, err := actor.Exec(ctx, `BEGIN`); err != nil {
		t.Fatal(err)
	}
	if _, err := actor.Exec(ctx, `UPDATE synthetic_read_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, fx.http.e.tenant, gR.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := actor.Exec(ctx, `COMMIT`); err != nil {
		t.Fatal(err)
	}
	checkT2 := censusRead("tamper_disable", t2Baseline)
	if len(checkT2.Violations) == 0 || len(checkT2.ManifestDiffs) == 0 || len(checkT2.WalUnexplained) == 0 {
		t.Fatalf("trigger-disable probe did not flip the census: violations=%v manifest_diffs=%v wal_unexplained=%v", checkT2.Violations, checkT2.ManifestDiffs, checkT2.WalUnexplained)
	}
	// Restore the trigger and verify the instrument state is back, so the
	// tamper leaves no residual instrument distortion in this namespace.
	q276ClosureWriteWithEvent(t, owner,
		`ALTER TABLE `+q276Qualified(schema, "synthetic_read_grants")+` ENABLE TRIGGER `+q276Ident(disabledTrigger),
		nil, schema, runID, "tamper-probe-trigger-restore")
	var enabledNow int
	if err := owner.QueryRow(ctx,
		`SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace
		 WHERE n.nspname=$1 AND t.tgname=$2 AND t.tgenabled='O'`, schema, disabledTrigger).Scan(&enabledNow); err != nil || enabledNow != 1 {
		t.Fatalf("trigger restore not read back: count=%d err=%v", enabledNow, err)
	}

	// Receipt + label (grep-able, F-row pattern).
	receipt := map[string]any{
		"row_id":                "Q-276-SENSITIVITY-CONTROL",
		"producer_sha":          os.Getenv("PP10_PRODUCER_SHA"),
		"run_id":                runID,
		"slot":                  slot,
		"label":                 "invalid D-15 evidence by design; never a qualifying drain; product enforcement unchanged",
		"variant_ordinary":      map[string]any{"detected": true, "marker": checkA.OldLineageDelta[0], "violations": len(checkA.Violations)},
		"variant_prepared":      map[string]any{"detected": true, "gid": gidB, "xid": xidB, "marker": checkB.OldLineageDelta[0], "wal_prepare": preparedSeen, "wal_commit_prepared": commitPreparedSeen},
		"probe_marker_removal":  map[string]any{"detected": true, "removed_xid": markerXID, "wal_unexplained": checkT1.WalUnexplained},
		"probe_trigger_disable": map[string]any{"detected": true, "trigger": disabledTrigger, "manifest_diffs": checkT2.ManifestDiffs},
	}
	t.Logf("Q276_SENSITIVITY_RECEIPT %s", mustPP10JSON(t, receipt))
	return "Q-27.6 sensitivity control: identical instrument installed before its own apparent B; ordinary held-open and PREPARE TRANSACTION variants both committed real old-lineage authority mutations after apparent B (revoked_at read back durable, exact xid8/GID linkage preserved) and the census predicate REPORTED each (old-lineage marker delta); marker-removal and trigger-disable tamper probes each flipped detection to the unexplained-WAL/coverage classes; two-phase decode showed PREPARE and COMMIT PREPARED paired to marker xid " + xidB + "; apparent drains refused by the product and labeled invalid D-15 evidence by design — never a qualifying drain"
}
