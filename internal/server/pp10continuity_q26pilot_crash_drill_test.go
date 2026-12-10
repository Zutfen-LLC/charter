//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Q-26.7 real-process-crash instrument at the recovery-replay prepare-ACK
// boundary (Charter #74 closure pilot, lane Q26; clause ledger
// revised-dispositions-r3.tsv Q-26.7.01, PARTIAL @2000742).
//
// Clause: prepare-ACK interruption for revoke/disable/remap narrowing steps
// was executed with INJECTED errors (recovery.StepFault returning true in
// pp10RecoveryBoundaryCase / pp10RecoveryRow26 disable+remap arms), "but not
// real process crashes". This file adds the faithful REAL process-crash
// instrument: invocation A terminates the runner process itself (os.Exit 23)
// in the exact prepare-ACK boundary state, and invocation B (fresh rig)
// restores the boundary snapshot, recognizes the crashed state exactly, and
// proves resume semantics. The pattern mirrors the proven D-09 pair
// (pp10continuity_e1_crash_drill_test.go) including its disclosed scoping.
//
// Boundary semantics (product source, internal/recovery/recovery.go:760-768):
// Step() appends the replay-prepare record to the AC (durable, ACKed), then
// consults StepFault(StepBoundaryPrepareAck) BEFORE any PostgreSQL apply.
// At that instant: AC prepare PRESENT, AC progress ABSENT, PG step receipt
// ABSENT (pp10CheckReplayStep wantReceipt=false for this boundary,
// pp10continuity_recovery_replay_rows_test.go:769-771), PG apply ABSENT
// (governing rows still at the step's BeforeDigest), PG cursor still at the
// captured image position. The packet's parenthetical "prepared receipt
// present" is therefore read as the AC prepare record (the only receipt-like
// durable artifact at this boundary); the PG-side receipt is absent by
// product construction and is asserted absent, not present.
//
// Reserved-arm guard: this is a recovery-replay narrowing crash, distinct
// from the reserved Q-35 CRASH arm (handoff pre-PG terminal-ACK loss). No
// Q-35 reserved-arm machinery (handoff.AckFault, q35DropHandoffTerminal,
// RACE/PG-UNKNOWN/SURFACES-LATER/HISTORICAL-GRANT arms) is imported, copied,
// modified, enabled or executed; the handoff composition is not used.
//
// Crash design WITHOUT script changes (scripts/pp10_drill.sh unchanged):
//
//	Invocation A (boundary row alone, expected non-zero exit BY
//	DESIGN): a real narrowing is sourced (revoke: membership revoke
//	through the product endpoint with exact Applied timestamp and
//	grant+cursor restored to the authenticated pre-image; disable/
//	remap: AC narrowing source appended via pp10AppendNarrowingSource
//	— the Row-26 shape — with the PG subject row untouched at its
//	before-image), the PRE-STEP pgA snapshot is taken via the EXISTING
//	q07-snapshot marker (snaps/q07, SNAP=${name%%-*}) BEFORE recovery
//	Admission, the pinned recovery is admitted/drained/fenced
//	(physical barrier), and the narrowing step is armed with
//	StepFault(StepBoundaryPrepareAck). The seam fires after the AC
//	prepare append and before PG apply; Step returns the injected
//	error with its transaction rolled back having made zero PG
//	writes. The row then verifies the exact boundary read-only (AC
//	prepare exact, progress absent, PG receipt absent, apply absent,
//	cursor exact, governing == BeforeDigest, gate recovery-pending),
//	takes the BOUNDARY pgA snapshot via the EXISTING q08-snapshot
//	marker (snaps/q08), writes the bridge receipt
//	(q26pilot-crash-boundary.json next to the results file), logs the
//	grep-able Q26PILOT-BOUNDARY-STATE / Q26PILOT-DESIGNED-CRASH lines,
//	and terminates ITSELF with os.Exit(23). The process never resumes
//	the step in-process: resume-after-crash is proven only in B. The
//	runner container dies with the test binary — a real process crash
//	of the recovery executor at the prepare-ACK boundary; the script's
//	wait fails and the controller records DESIGNED-CRASH evidence from
//	the exit code + pre-kill log lines (E1 precedent).
//
//	Invocation B (resume row alone, GREEN): the controller stages
//	A's snaps/q07 + snaps/q08 into B's W/snaps and the bridge receipt
//	into B's W/out BEFORE B runs (controller obligation in the
//	custody contract; B alone, no *-snapshot marker before the row).
//	Leg 1 re-drives the pinned protocol on B's own rig for ALL THREE
//	kinds (revoke/disable/remap parameter loop): PrepareAck fault,
//	exact boundary check, fresh-Service resume to receipt+progress,
//	applied-exactly-once after-state assertion, Attest+Complete, gate
//	reopen. Leg 2 restores the boundary snapshot via q08-rollback and
//	asserts the crashed PG boundary exactly (system identity,
//	governing == BeforeDigest, cursor tuple exact, step receipt
//	absent, kind subject still in its pre-apply state, drain-audit
//	bound to the crashed rid present, census exact). Leg 3 (positive
//	control) restores the pre-step snapshot via q07-rollback and
//	asserts the discriminators flip (no drain audit for the rid,
//	census back to the pre-step inventory) while governing and
//	cursor stay byte-identical — the flip is fence/drain custody,
//	not governing state, exactly as product semantics dictate.
//
// AC-host continuity across invocations is impossible with the existing
// markers (fresh AC store/genesis per invocation; the A AC prepare chain
// cannot be resumed on B's AC — same impossibility disclosed at
// pp10continuity_e1_crash_drill_test.go:61-68). The A-side AC evidence
// (exact prepare record, progress absence, head, gate) is therefore
// recorded in the bridge receipt from A's live verified chain read, the
// restored PG boundary is asserted from its own durable bytes, and the
// live resume semantics run on B's rig (leg 1). This scoping is
// disclosed in the custody contract and the row note, never hidden.
//
// Kind coverage: each narrowing kind carries its OWN real-process-crash
// A+B pair at the same reviewed HEAD, selected by row id (no env, no
// re-pointing commit between pairs):
//
//	revoke:  Q26-CRASH-BOUNDARY          + Q26-CRASH-RESUME
//	         (step q26pilot-boundary-step — the original pilot pair, intact)
//	disable: Q26-CRASH-BOUNDARY-DISABLE  + Q26-CRASH-RESUME-DISABLE
//	remap:   Q26-CRASH-BOUNDARY-REMAP    + Q26-CRASH-RESUME-REMAP
//
// The bounds are per-PAIR, so three pairs are required and sufficient:
// one invocation A terminates exactly once (os.Exit ends the only
// executor process; the drill rig handshake is single-shot —
// newDrillRig's keygen marker provisions the one AC container and
// genesis per invocation, pp10continuity_drill_test.go:140-148, so a
// per-kind child executor cannot re-handshake inside the same script
// run), and the q07/q08 snapshot slots are singletons
// (SNAP=${name%%-*}). The controller therefore runs pair(disable)
// then pair(remap) back-to-back at one reviewed HEAD (fresh
// namespaces/roots per leg, never a shared invocation): each B
// fail-closes on bridge Kind + StepID + subject table + producer SHA,
// so a bridge staged into the wrong kind's pair is rejected, never
// silently accepted. Within any single B invocation, leg 1 remains
// the injected-fault re-drive loop over all three kinds (resume
// semantics on B's own rig); the process-crash evidence in that
// invocation is A's os.Exit(23) plus legs 2–3 recognizing the restored
// crash-kind boundary — for disable/remap those legs assert the
// kind subject's exact pre-apply state (user enabled / project at
// its original matter), not the revoke grant state.
package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-BOUNDARY", drillRowQ26PilotCrashBoundary},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-RESUME", drillRowQ26PilotCrashResume},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-BOUNDARY-DISABLE", drillRowQ26PilotCrashBoundaryDisable},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-RESUME-DISABLE", drillRowQ26PilotCrashResumeDisable},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-BOUNDARY-REMAP", drillRowQ26PilotCrashBoundaryRemap},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"Q26-CRASH-RESUME-REMAP", drillRowQ26PilotCrashResumeRemap},
	)
}

const q26pilotBridgeFile = "q26pilot-crash-boundary.json"

// q26pilotCrashKindShape binds one crash kind to its row pair and step
// id. The kind is selectable ONLY by the registered row id (env-free):
// the controller runs each pair back-to-back at one reviewed HEAD, and
// invocation B fail-closes on Kind + StepID + subject table + producer
// SHA, so no pair can consume another kind's staged bridge.
type q26pilotCrashKindShape struct {
	Kind         string
	BoundaryRow  string
	ResumeRow    string
	StepID       string
	SubjectTable string
}

func q26pilotCrashShape(kind string) q26pilotCrashKindShape {
	switch kind {
	case "revoke":
		return q26pilotCrashKindShape{Kind: "revoke", BoundaryRow: "Q26-CRASH-BOUNDARY", ResumeRow: "Q26-CRASH-RESUME", StepID: q26pilotStepID, SubjectTable: "synthetic_membership_grants"}
	case "disable":
		return q26pilotCrashKindShape{Kind: "disable", BoundaryRow: "Q26-CRASH-BOUNDARY-DISABLE", ResumeRow: "Q26-CRASH-RESUME-DISABLE", StepID: "q26pilot-boundary-disable-step", SubjectTable: "users"}
	case "remap":
		return q26pilotCrashKindShape{Kind: "remap", BoundaryRow: "Q26-CRASH-BOUNDARY-REMAP", ResumeRow: "Q26-CRASH-RESUME-REMAP", StepID: "q26pilot-boundary-remap-step", SubjectTable: "projects"}
	}
	return q26pilotCrashKindShape{Kind: kind}
}

// q26pilotStepID is the revoke pair's step id, retained for the original
// pilot rows (Q26-CRASH-BOUNDARY / Q26-CRASH-RESUME) unchanged.
const q26pilotStepID = "q26pilot-boundary-step"

// q26pilotBridge is the durable cross-invocation receipt. Census and
// credential shapes are reused from the proven D-09 bridge mechanics
// (e1CrashBridgeCensus / e1CrashPoolCredentials, same package) so the
// restored-image readback discipline is byte-for-byte the proven one.
type q26pilotBridge struct {
	Version          string                 `json:"version"`
	Producer         string                 `json:"producer_sha"`
	Kind             string                 `json:"kind"`
	StepID           string                 `json:"step_id"`
	BoundarySnapshot string                 `json:"boundary_snapshot"`
	PreStepSnapshot  string                 `json:"pre_step_snapshot"`
	RestoreMarkers   []string               `json:"restore_markers"`
	SnapshotNaming   string                 `json:"snapshot_marker_naming"`
	Tenant           string                 `json:"tenant"`
	SystemID         string                 `json:"pg_system_identifier"`
	Credentials      e1CrashPoolCredentials `json:"credentials"`
	RecoveryID       string                 `json:"recovery_id"`
	Generation       uint64                 `json:"generation"`
	FenceID          string                 `json:"fence_id"`
	GrantTable       string                 `json:"grant_table"`
	GrantID          string                 `json:"grant_id"`
	// TargetMatter/OriginalMatter bind the remap pair only (empty for
	// revoke/disable): the project's matter before the crashed step and
	// the exact matter it would have been remapped to. B legs 2–3 assert
	// the restored row still carries OriginalMatter and not TargetMatter.
	TargetMatter       string              `json:"target_matter,omitempty"`
	OriginalMatter     string              `json:"original_matter,omitempty"`
	SourcePosition     uint64              `json:"source_position"`
	SourceDigest       string              `json:"source_digest"`
	SourcePayload      json.RawMessage     `json:"source_payload"`
	PreparePosition    uint64              `json:"prepare_position"`
	PrepareSlot        uint64              `json:"prepare_slot"`
	PrepareDigest      string              `json:"prepare_digest"`
	PreparePayload     json.RawMessage     `json:"prepare_payload"`
	BeforeDigest       string              `json:"before_digest"`
	AfterDigest        string              `json:"after_digest"`
	CursorPosition     uint64              `json:"cursor_position"`
	CursorAcked        uint64              `json:"cursor_acked"`
	CursorDigest       string              `json:"cursor_digest"`
	CursorRoot         string              `json:"cursor_root"`
	PreStepCensus      e1CrashBridgeCensus `json:"pre_step_census"`
	BoundaryCensus     e1CrashBridgeCensus `json:"boundary_census"`
	Head               authority.HeadInfo  `json:"head"`
	ChainLen           int                 `json:"chain_len"`
	PreparePresent     bool                `json:"prepare_present"`
	ProgressAbsent     bool                `json:"progress_absent"`
	GateState          string              `json:"gate_state"`
	ResumeRedriveKinds []string            `json:"resume_redrive_kinds"`
}

// q26pilotRegisterCustody registers the custody contract FIRST (before any
// acquisition) so partial setups still emit the machine-readable contract
// with cleanup_proven:false and the controller obligations (r4 pattern).
func q26pilotRegisterCustody(t *testing.T, shape q26pilotCrashKindShape, row string, selfTerminating bool) {
	t.Helper()
	t.Cleanup(func() {
		contract := map[string]any{
			"version":      "pp10-q26pilot-crash-custody-v1",
			"row_id":       row,
			"kind":         shape.Kind,
			"producer_sha": os.Getenv("PP10_PRODUCER_SHA"),
			"invocation_disclosure": map[string]any{
				"self_terminating": selfTerminating,
				"note":             fmt.Sprintf("%s self-terminates the runner (os.Exit 23) in the exact prepare-ACK boundary state (AC prepare durable, PG unapplied): the results JSON is intentionally absent for that invocation and verify_selected_rows is intentionally not reached; t.Cleanup never runs past os.Exit by design, so rig teardown is the script trap's obligation on the non-zero exit and the attempt directory (snaps/q07, snaps/q08, out/q26pilot-crash-boundary.json) is retained as evidence. %s assumes AC-host continuity is impossible across invocations (fresh genesis per invocation): A-side AC evidence rides the bridge receipt, restored PG bytes are asserted directly, and live resume semantics (all three kinds) run on the resume rig. This pair's crash kind is %s; the other kinds' process crashes live in their own pairs at the same HEAD (singleton q07/q08 and one-exit bounds are per-pair).", shape.BoundaryRow, shape.ResumeRow, shape.Kind),
			},
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
				fmt.Sprintf("invocation-A-alone: run %s as the only row of its drill invocation and record DESIGNED-CRASH evidence from the non-zero exit plus the Q26PILOT-BOUNDARY-STATE/Q26PILOT-DESIGNED-CRASH log lines", shape.BoundaryRow),
				fmt.Sprintf("bridge-staging: copy invocation A's W/snaps/q07 and W/snaps/q08 into the resume invocation's W/snaps, and invocation A's W/out/q26pilot-crash-boundary.json into the resume invocation's W/out, BEFORE running %s (launch the resume drill script in the background, poll every 1-2s for the attempt dir <work>/attempt-*/out + snaps/ to appear, cp -a the staged snapshots and bridge (0600) into it, then wait for the drill exit; the bridge read happens after fixture setup, so an early poll-stage cannot race the rollback markers)", shape.ResumeRow),
				fmt.Sprintf("resume-invocation-alone: run %s as the only row of its drill invocation; no *-snapshot marker may fire in that invocation before it (a later snapshot would overwrite the staged boundary snapshots)", shape.ResumeRow),
			},
			"inherited_fixture_note": "rig fixture ownership (containers, network, volumes, AC store) is controller-owned; this row proves only its in-test acquisitions; cleanup_proven stays false until the controller's inventory-after verifies each absence",
			"cleanup_proven":         false,
			"test_failed":            t.Failed(),
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("Q26 custody contract encoding: %v", err)
			return
		}
		t.Logf("Q26PILOT_CUSTODY %s", data)
	})
}

// q26pilotFindRecord scans the verified chain for the exact prepare (and
// confirms progress absence) for the crashed step.
func q26pilotFindPrepare(t *testing.T, fx *pp10ContinuityFixture, rid, stepID string) (authority.Record, authority.ReplayPreparePayload) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var prep *authority.Record
	var payload authority.ReplayPreparePayload
	progress := 0
	for i := range chain {
		rec := chain[i]
		if rec.Kind == authority.KindReplayPrepare {
			var p authority.ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == stepID {
				if prep != nil {
					t.Fatalf("Q26 crash boundary: duplicate prepare for step %s", stepID)
				}
				x := rec
				prep = &x
				payload = p
			}
		}
		if rec.Kind == authority.KindReplayProgress {
			var p authority.ReplayProgressPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid && p.StepID == stepID {
				progress++
			}
		}
	}
	if prep == nil {
		t.Fatalf("Q26 crash boundary: AC prepare for step %s absent after StepFault", stepID)
	}
	if progress != 0 {
		t.Fatalf("Q26 crash boundary: AC progress for step %s present (%d) at prepare-ACK boundary", stepID, progress)
	}
	return *prep, payload
}

// drillRowQ26PilotCrashBoundary is invocation A for the revoke pair,
// retained unchanged in row id and step id. The disable/remap pairs
// delegate to the same kind-parameterized implementation.
func drillRowQ26PilotCrashBoundary(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashBoundaryKind(t, r, "revoke")
}

func drillRowQ26PilotCrashBoundaryDisable(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashBoundaryKind(t, r, "disable")
}

func drillRowQ26PilotCrashBoundaryRemap(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashBoundaryKind(t, r, "remap")
}

// drillRowQ26PilotCrashBoundaryKind is invocation A: park at the
// deterministic prepare-ACK boundary, verify it read-only, snapshot
// both sides (q07 pre-step before Admission, q08 boundary after the
// faulted Step), emit the bridge receipt carrying this kind's exact
// subject identity, and self-terminate (expected non-zero exit).
func drillRowQ26PilotCrashBoundaryKind(t *testing.T, r *drillRig, kind string) string {
	shape := q26pilotCrashShape(kind)
	if shape.BoundaryRow == "" {
		t.Fatalf("Q26 crash boundary unknown kind %q", kind)
	}
	q26pilotRegisterCustody(t, shape, shape.BoundaryRow, true)
	fx := newPP10DrillFixture(t, r, r.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	_, systemID := q11DatabaseIdentity(t, fx, fx.audit)
	position, acked, digest, root := pp10ImageMarkers(t, fx)
	var source authority.Record
	subjectID := ""
	targetMatter := ""
	originalMatter := ""
	switch kind {
	case "revoke":
		m := pp10SurfaceByID(t, surfaces, "M")
		subjectID = m.Grant
		fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(m.Grant), "", http.StatusNoContent)
		chain, err := fx.operator.Chain(ctx, tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range chain {
			if rec.Kind == authority.KindRevoke && rec.Position > acked {
				source = rec
			}
		}
		if source.Kind == "" {
			t.Fatal("Q26 crash boundary: source membership revoke absent from AC chain")
		}
		// Authenticated pre-image in PG (product revoke still durable in
		// AC): the exact shape pp10RecoveryBoundaryCase captures its
		// gap from.
		pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	case "disable":
		subjectID = fx.http.e.users["alice"]
		// Recovery writer owns user-disable replay (Row-26 fixture
		// grant); executed before the pre-step census/snapshot so the
		// q07/q08 images carry it exactly as the proven redrive does.
		fx.http.exec(t, `GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery`)
		source = pp10AppendNarrowingSource(t, fx, "disable", subjectID, "")
	case "remap":
		subjectID = fx.http.e.p1
		targetMatter = fx.http.otherMatter
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, tenant, subjectID).Scan(&originalMatter); err != nil {
			t.Fatalf("Q26 crash boundary remap: original matter read: %v", err)
		}
		if originalMatter == "" || originalMatter == targetMatter {
			t.Fatalf("Q26 crash boundary remap: fixture before-image matter %q must be non-empty and differ from target %q", originalMatter, targetMatter)
		}
		source = pp10AppendNarrowingSource(t, fx, "remap", subjectID, targetMatter)
	}
	if source.Kind == "" {
		t.Fatalf("Q26 crash boundary %s: source record absent", kind)
	}
	prePos, preAck, preDigest, preRoot := pp10ImageMarkers(t, fx)
	if prePos != position || preAck != acked || string(preDigest) != string(digest) || string(preRoot) != string(root) {
		t.Fatal("Q26 crash boundary: restored pre-image cursor mismatch")
	}
	preCensus := e1CrashCensusRead(t, fx.audit, ctx, tenant)
	// PRE-STEP snapshot (q07) BEFORE Admission/step arming: the restored
	// image carries no recovery custody for the coming rid at all.
	drillSignal(t, r, "q07-snapshot", "")
	drillWait(t, r, "q07-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	// Recovery setup WITHOUT closed-surface HTTP reads between the q07
	// snapshot and the crash: the boundary window stays read-only after
	// the fault (physical barrier + fence only), so the q08 image is the
	// fence/drain custody delta and nothing else.
	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	replayBarrier(t, fx, svc, rid, generation)
	cap, err := svc.CaptureAndFence(ctx, tenant, rid, generation)
	if err != nil {
		t.Fatalf("Q26 crash boundary capture/fence: %v", err)
	}
	if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest || cap.ImagePosition != acked {
		t.Fatalf("Q26 crash boundary did not capture the exact one-record gap: gap=%d image=%d acked=%d", len(cap.Gap), cap.ImagePosition, acked)
	}
	var step recovery.StepPlan
	switch kind {
	case "revoke":
		step = pp10ReplayExactRevoke(t, fx, source, shape.StepID, "", 0)
	case "disable":
		step = pp10NarrowingReplayStep(t, fx, "disable", subjectID, "", shape.StepID, "", 0, source.Position)
	case "remap":
		step = pp10NarrowingReplayStep(t, fx, "remap", subjectID, targetMatter, shape.StepID, "", 0, source.Position)
	}
	if step.BeforeDigest != preCensus.governing {
		t.Fatalf("Q26 crash boundary: step BeforeDigest %s != pre-step governing %s (close-surface reads must not drift the boundary window)", step.BeforeDigest, preCensus.governing)
	}
	// Deterministic prepare-ACK seam: the AC prepare append ACKs, then
	// StepFault fires before PG apply (recovery.go:766-768). The fault
	// returns an injected error in-process exactly like the Q-26 native
	// row; the crash delta is that this process now dies in that state
	// instead of resuming (fresh-Service retry) inside the same process.
	injected := 0
	recovery.StepFault = func(boundary string) bool {
		if boundary == recovery.StepBoundaryPrepareAck {
			injected++
			return true
		}
		return false
	}
	stepErr := svc.Step(ctx, tenant, rid, cap.FenceID, step)
	recovery.StepFault = nil
	if stepErr == nil || injected != 1 {
		t.Fatalf("Q26 crash boundary seam not observed exactly once: calls=%d err=%v", injected, stepErr)
	}
	// Boundary verification (read-only): exact AC prepare, no progress,
	// no PG receipt, no apply, cursor exact, governing at BeforeDigest.
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, false, false)
	prepare, prepPayload := q26pilotFindPrepare(t, fx, rid, step.ID)
	if prepPayload.Generation != generation || prepPayload.FenceID != cap.FenceID || prepPayload.StepIndex != step.Index || prepPayload.Operation != step.Operation || prepPayload.BeforeDigest != step.BeforeDigest || prepPayload.AfterDigest != step.AfterDigest || string(prepPayload.Affected) != string(step.Affected) {
		t.Fatal("Q26 crash boundary: AC prepare payload does not bind the exact step")
	}
	// Kind subject still in its exact pre-apply state (read-only).
	subjectActiveToken := ""
	switch kind {
	case "revoke":
		var revoked bool
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2`, tenant, subjectID).Scan(&revoked); err != nil || revoked {
			t.Fatalf("Q26 crash boundary: narrowing already applied before the crash (revoked=%t err=%v)", revoked, err)
		}
		subjectActiveToken = "grant_active=true"
	case "disable":
		var disabled bool
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT disabled_at IS NOT NULL FROM users WHERE tenant_id=$1 AND id=$2`, tenant, subjectID).Scan(&disabled); err != nil || disabled {
			t.Fatalf("Q26 crash boundary disable: narrowing already applied before the crash (disabled=%t err=%v)", disabled, err)
		}
		subjectActiveToken = "user_active=true"
	case "remap":
		var matter string
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, tenant, subjectID).Scan(&matter); err != nil || matter != originalMatter {
			t.Fatalf("Q26 crash boundary remap: narrowing already applied or before-image drifted before the crash (matter=%s want_original=%s err=%v)", matter, originalMatter, err)
		}
		subjectActiveToken = "project_matter_original=true"
	}
	gov, err := records.GoverningDigest(ctx, fx.http.e.st.DB, tenant)
	if err != nil || gov != step.BeforeDigest {
		t.Fatalf("Q26 crash boundary: governing drifted from BeforeDigest at the boundary: got=%s want=%s err=%v", gov, step.BeforeDigest, err)
	}
	postPos, postAck, postDigest, postRoot := pp10ImageMarkers(t, fx)
	if postPos != prePos || postAck != preAck || string(postDigest) != string(preDigest) || string(postRoot) != string(preRoot) {
		t.Fatal("Q26 crash boundary: PG cursor moved across the prepare-ACK fault")
	}
	if n := e1CrashCount(t, fx.http.e.st.DB, ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, rid, step.ID); n != 0 {
		t.Fatalf("Q26 crash boundary: PG step receipt present (%d) at prepare-ACK boundary", n)
	}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chainAtBoundary, err := fx.operator.Chain(ctx, tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !head.RecoveryActive || head.ControlSlot.Kind != "recovery" || head.ControlSlot.ID != rid || head.ControlSlot.Generation != generation {
		t.Fatalf("Q26 crash boundary: AC recovery ownership changed at the boundary: %+v", head.ControlSlot)
	}
	gateState := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant)
	if gateState != records.GateRecoveryPending {
		t.Fatalf("Q26 crash boundary: guarded gate=%s want %s", gateState, records.GateRecoveryPending)
	}
	boundaryCensus := e1CrashCensusRead(t, fx.audit, ctx, tenant)
	// The faulted Step made zero PG writes: boundary census differs from
	// the pre-step census only by the admission+drain+fence audit rows.
	if boundaryCensus.receipts != preCensus.receipts || boundaryCensus.steps != preCensus.steps || boundaryCensus.invalidations != preCensus.invalidations || boundaryCensus.governing != preCensus.governing || boundaryCensus.recoveryAuditRows != preCensus.recoveryAuditRows+3 || boundaryCensus.completionAudits != preCensus.completionAudits {
		t.Fatalf("Q26 crash boundary census delta is not exactly admission+drain+fence audits: pre=%+v boundary=%+v", e1CrashCensusBridge(preCensus), e1CrashCensusBridge(boundaryCensus))
	}
	credentials := e1CrashCredentials(t, fx)
	// BOUNDARY snapshot (q08): PG bytes at the crashed boundary.
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	bridge := q26pilotBridge{
		Version:            "pp10-q26pilot-crash-boundary-v1",
		Producer:           os.Getenv("PP10_PRODUCER_SHA"),
		Kind:               kind,
		StepID:             step.ID,
		BoundarySnapshot:   "q08",
		PreStepSnapshot:    "q07",
		RestoreMarkers:     []string{"q08-rollback", "q07-rollback"},
		SnapshotNaming:     "SNAP=${name%%-*}: snaps/q08 (boundary) and snaps/q07 (pre-step), scripts/pp10_drill.sh:307-334",
		Tenant:             tenant,
		SystemID:           systemID,
		Credentials:        credentials,
		RecoveryID:         rid,
		Generation:         generation,
		FenceID:            cap.FenceID,
		GrantTable:         shape.SubjectTable,
		GrantID:            subjectID,
		TargetMatter:       targetMatter,
		OriginalMatter:     originalMatter,
		SourcePosition:     source.Position,
		SourceDigest:       hex.EncodeToString(source.Digest[:]),
		SourcePayload:      mustPP10JSON(t, source),
		PreparePosition:    prepare.Position,
		PrepareSlot:        prepare.Slot,
		PrepareDigest:      hex.EncodeToString(prepare.Digest[:]),
		PreparePayload:     mustPP10JSON(t, prepPayload),
		BeforeDigest:       hex.EncodeToString(step.BeforeDigest[:]),
		AfterDigest:        hex.EncodeToString(step.AfterDigest[:]),
		CursorPosition:     prePos,
		CursorAcked:        preAck,
		CursorDigest:       hex.EncodeToString(preDigest),
		CursorRoot:         hex.EncodeToString(preRoot),
		PreStepCensus:      e1CrashCensusBridge(preCensus),
		BoundaryCensus:     e1CrashCensusBridge(boundaryCensus),
		Head:               head,
		ChainLen:           len(chainAtBoundary),
		PreparePresent:     true,
		ProgressAbsent:     true,
		GateState:          string(gateState),
		ResumeRedriveKinds: []string{"revoke", "disable", "remap"},
	}
	bridgePath := filepath.Join(filepath.Dir(r.results), q26pilotBridgeFile)
	data, err := json.MarshalIndent(bridge, "", "  ")
	if err != nil {
		t.Fatalf("Q26 crash bridge encoding: %v", err)
	}
	if err := os.WriteFile(bridgePath, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("Q26 crash bridge write: %v", err)
	}
	t.Logf("Q26PILOT-BOUNDARY-STATE row=%s kind=%s snapshot=q08 pre_step_snapshot=q07 recovery_id=%s generation=%d fence_id=%s step_id=%s source_position=%d source_digest=0x%s prepare_position=%d prepare_slot=%d prepare_digest=0x%s progress=absent pg_receipt=absent apply=absent %s cursor=%d/%d before_digest=0x%s gate=%s bridge=%s",
		shape.BoundaryRow, kind, rid, generation, cap.FenceID, step.ID, source.Position, hex.EncodeToString(source.Digest[:]), prepare.Position, prepare.Slot, hex.EncodeToString(prepare.Digest[:]), subjectActiveToken, prePos, preAck, hex.EncodeToString(step.BeforeDigest[:]), gateState, q26pilotBridgeFile)
	t.Logf("Q26PILOT-DESIGNED-CRASH row=%s self-terminating the runner in the exact prepare-ACK boundary state (os.Exit 23, non-zero BY DESIGN); controller: record DESIGNED-CRASH evidence from this exit, retain the attempt, bridge snaps/q07 + snaps/q08 + %s into the %s invocation", shape.BoundaryRow, q26pilotBridgeFile, shape.ResumeRow)
	// Let the testing output dispatcher flush the marker lines before the
	// process dies (the lines above are the designed evidence).
	time.Sleep(500 * time.Millisecond)
	os.Exit(23)
	return "unreachable: the crash invocation never returns (designed self-termination)"
}

// drillRowQ26PilotCrashResume is invocation B for the revoke pair,
// retained unchanged in row id and step id.
func drillRowQ26PilotCrashResume(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashResumeKind(t, r, "revoke")
}

func drillRowQ26PilotCrashResumeDisable(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashResumeKind(t, r, "disable")
}

func drillRowQ26PilotCrashResumeRemap(t *testing.T, r *drillRig) string {
	return drillRowQ26PilotCrashResumeKind(t, r, "remap")
}

// drillRowQ26PilotCrashResumeKind is invocation B (GREEN) for one
// kind's pair: leg 1 re-drives all three narrowing kinds on this rig
// (PrepareAck fault + fresh-Service resume to exact completion);
// leg 2 restores the boundary snapshot and recognizes the crashed
// kind's state exactly; leg 3 restores the pre-step snapshot as the
// positive control (discriminators flip).
func drillRowQ26PilotCrashResumeKind(t *testing.T, r *drillRig, kind string) string {
	shape := q26pilotCrashShape(kind)
	if shape.ResumeRow == "" {
		t.Fatalf("Q26 crash resume unknown kind %q", kind)
	}
	q26pilotRegisterCustody(t, shape, shape.ResumeRow, false)
	bridgePath := filepath.Join(filepath.Dir(r.results), q26pilotBridgeFile)
	rawBridge, err := os.ReadFile(bridgePath)
	if err != nil {
		t.Fatalf("Q26 crash resume requires the staged bridge receipt out/%s (controller obligation: copy invocation A's out/%s into this invocation's out/): %v", q26pilotBridgeFile, q26pilotBridgeFile, err)
	}
	var bridge q26pilotBridge
	// Replay-prepare records are slot-addressed authority-chain records
	// with Position 0 (like intent records); the exact identity is the
	// slot (dev1-a live evidence: prepare_slot=18, prepare_position=0).
	if json.Unmarshal(rawBridge, &bridge) != nil || bridge.Version != "pp10-q26pilot-crash-boundary-v1" || bridge.Producer != os.Getenv("PP10_PRODUCER_SHA") || bridge.Kind != kind || bridge.StepID != shape.StepID || bridge.GrantTable != shape.SubjectTable || bridge.GrantID == "" || bridge.BoundarySnapshot != "q08" || bridge.PreStepSnapshot != "q07" || bridge.RecoveryID == "" || bridge.SystemID == "" || bridge.SourcePosition == 0 || bridge.PrepareSlot == 0 || !bridge.PreparePresent || !bridge.ProgressAbsent {
		t.Fatalf("Q26 crash resume bridge receipt malformed or foreign for kind %s: version=%s producer_match=%t kind=%s step=%s subject_table=%s boundary=%s prepare_present=%t progress_absent=%t", kind, bridge.Version, bridge.Producer == os.Getenv("PP10_PRODUCER_SHA"), bridge.Kind, bridge.StepID, bridge.GrantTable, bridge.BoundarySnapshot, bridge.PreparePresent, bridge.ProgressAbsent)
	}
	if kind == "remap" && (bridge.TargetMatter == "" || bridge.OriginalMatter == "" || bridge.TargetMatter == bridge.OriginalMatter) {
		t.Fatalf("Q26 crash resume remap bridge matter binding malformed: original=%q target=%q", bridge.OriginalMatter, bridge.TargetMatter)
	}
	var prepPayload authority.ReplayPreparePayload
	afterDigest := e1DecodeHex(t, bridge.AfterDigest)
	prepareDigest := e1DecodeHex(t, bridge.PrepareDigest)
	if json.Unmarshal(bridge.PreparePayload, &prepPayload) != nil || prepPayload.RecoveryID != bridge.RecoveryID || prepPayload.StepID != bridge.StepID || prepPayload.Generation != bridge.Generation || prepPayload.FenceID != bridge.FenceID || prepPayload.AfterDigest.String() != strings.ToLower(bridge.AfterDigest) || len(e1DecodeHex(t, bridge.BeforeDigest)) != 32 || len(afterDigest) != 32 || len(prepareDigest) != 32 {
		t.Fatalf("Q26 crash resume bridge prepare payload does not rebind the exact step: %+v", prepPayload)
	}
	// ---------- Leg 1: pinned-protocol re-drive for every kind on this rig
	// (live, before any restore touches this invocation's pgA).
	for _, kind := range []string{"revoke", "disable", "remap"} {
		q26pilotRedriveKind(t, r, kind)
	}
	// ---------- Leg 2: restore the BOUNDARY snapshot (q08-rollback) and
	// recognize the crashed prepare-ACK state exactly.
	fx := newPP10DrillFixture(t, r, r.lineage)
	e1AncestryTrackFixture(t, fx, "q26pilot-main")
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	owner := e1CrashBridgePool(t, bridge.Credentials.Owner, bridge.Credentials.Schema, "q26pilot-resume-owner")
	q26pilotRequireBoundaryImage(t, owner, &bridge)
	// ---------- Leg 3: positive control — restore the PRE-STEP snapshot
	// (q07-rollback): the recovery-custody discriminators flip off.
	drillSignal(t, r, "q07-rollback", "")
	drillWait(t, r, "q07-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	ownerPre := e1CrashBridgePool(t, bridge.Credentials.Owner, bridge.Credentials.Schema, "q26pilot-resume-prestep")
	q26pilotRequirePreStepImage(t, ownerPre, &bridge)
	t.Logf("Q26PILOT-CRASH-RESUME-RECOGNIZED row=%s kind=%s snapshot=q08 prepare_present=true progress=absent pg_receipt=absent apply=absent cursor=%d/%d census_exact=true redrive_kinds=revoke,disable,remap", shape.ResumeRow, bridge.Kind, bridge.CursorPosition, bridge.CursorAcked)
	subjectPreApply := map[string]string{"revoke": "grant still active", "disable": "user still enabled (disabled_at null)", "remap": "project still at its original matter (target matter absent)"}[kind]
	return fmt.Sprintf("crash resume (%s pair): leg1 re-drive executed the prepare-ACK fault + fresh-Service resume to exact completion for revoke, disable and remap (receipt+progress exact, narrowing applied exactly once per kind, gate reopened); leg2 restored boundary snapshot carries exactly the crashed prepare-ACK PG state (no step receipt, %s, cursor and governing at the bridged before-state, admission+drain+fence audit custody present, census exact) while the A-side AC prepare evidence rides the validated bridge receipt; leg3 pre-step snapshot flips the custody discriminators (no drain audit for the crashed rid, pre-step census) with governing and cursor byte-identical — recognition is non-vacuous. Scope: the process-crash artifact in THIS pair is %s (A os.Exit(23) plus legs 2-3 above; one os.Exit per invocation, single-shot keygen handshake, singleton q07/q08 slots are per-pair bounds); leg1 arms are injected-fault re-drives on this rig (resume semantics), not the crash artifact — the other kinds' real process crashes are covered by their own separate A+B pairs at this same HEAD, not by this pair alone; the reserved Q-35 CRASH arm was not imported, copied, modified, enabled or executed", kind, subjectPreApply, kind)
}

// q26pilotRedriveKind executes one kind of the leg-1 parameter loop on a
// fresh supplement fixture: source the narrowing, capture/fence, fault at
// prepare-ACK once, verify the boundary, resume under a fresh Service to
// exact completion, and assert the exact after-state applied once.
func q26pilotRedriveKind(t *testing.T, r *drillRig, kind string) {
	t.Helper()
	fx := pp10SupplementFixture(t, r)
	e1AncestryTrackFixture(t, fx, "q26pilot-redrive-"+kind)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	var source authority.Record
	var step recovery.StepPlan
	switch kind {
	case "revoke":
		m := pp10SurfaceByID(t, surfaces, "M")
		position, acked, digest, root := pp10ImageMarkers(t, fx)
		fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(m.Grant), "", http.StatusNoContent)
		chain, err := fx.operator.Chain(ctx, tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range chain {
			if rec.Kind == authority.KindRevoke && rec.Position > acked {
				source = rec
			}
		}
		if source.Kind == "" {
			t.Fatal("Q26 re-drive revoke: source absent")
		}
		pp10RestoreGrantAndCursor(t, fx, "synthetic_membership_grants", m.Grant, position, acked, digest, root)
	case "disable":
		fx.http.exec(t, `GRANT UPDATE (disabled_at) ON users TO charter_synthetic_recovery`)
		source = pp10AppendNarrowingSource(t, fx, "disable", fx.http.e.users["alice"], "")
	case "remap":
		source = pp10AppendNarrowingSource(t, fx, "remap", fx.http.e.p1, fx.http.otherMatter)
	default:
		t.Fatalf("Q26 re-drive unknown kind %q", kind)
	}
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrier := replayBarrierStart(t, r, fx, svc, surfaces)
	if len(cap.Gap) != 1 || cap.Gap[0].Digest != source.Digest {
		t.Fatalf("Q26 re-drive %s did not capture the exact one-record gap: gap=%d source=%d", kind, len(cap.Gap), source.Position)
	}
	switch kind {
	case "revoke":
		step = pp10ReplayExactRevoke(t, fx, source, "q26pilot-redrive-revoke-step", "", 0)
	case "disable":
		step = pp10NarrowingReplayStep(t, fx, "disable", fx.http.e.users["alice"], "", "q26pilot-redrive-disable-step", "", 0, source.Position)
	case "remap":
		step = pp10NarrowingReplayStep(t, fx, "remap", fx.http.e.p1, fx.http.otherMatter, "q26pilot-redrive-remap-step", "", 0, source.Position)
	}
	injected := 0
	recovery.StepFault = func(boundary string) bool {
		if boundary == recovery.StepBoundaryPrepareAck {
			injected++
			return true
		}
		return false
	}
	stepErr := svc.Step(ctx, tenant, rid, cap.FenceID, step)
	recovery.StepFault = nil
	if stepErr == nil || injected != 1 {
		t.Fatalf("Q26 re-drive %s prepare-ACK fault not observed exactly once: calls=%d err=%v", kind, injected, stepErr)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, false, false)
	fresh, err := recovery.NewService(fx.operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.Step(ctx, tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("Q26 re-drive %s exact resume after prepare-ACK boundary: %v", kind, err)
	}
	pp10CheckReplayStep(t, fx, rid, generation, cap.FenceID, step, true, true)
	// Applied exactly once: the kind after-state is present exactly once
	// and the receipt count is exactly one (checked above via receipt).
	switch kind {
	case "revoke":
		m := pp10SurfaceByID(t, surfaces, "M")
		if n := e1CrashCount(t, fx.http.e.st.DB, ctx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NOT NULL`, tenant, m.Grant); n != 1 {
			t.Fatalf("Q26 re-drive revoke applied grant rows=%d want 1", n)
		}
	case "disable":
		if n := e1CrashCount(t, fx.http.e.st.DB, ctx, `SELECT count(*) FROM users WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NOT NULL`, tenant, fx.http.e.users["alice"]); n != 1 {
			t.Fatalf("Q26 re-drive disable applied user rows=%d want 1", n)
		}
	case "remap":
		var matter string
		if err := fx.http.e.st.DB.QueryRow(ctx, `SELECT matter_id::text FROM projects WHERE tenant_id=$1 AND id=$2`, tenant, fx.http.e.p1).Scan(&matter); err != nil || matter != fx.http.otherMatter {
			t.Fatalf("Q26 re-drive remap did not apply the exact after-state: matter=%s err=%v", matter, err)
		}
	}
	if err := fresh.Attest(ctx, tenant, rid, generation); err != nil {
		t.Fatalf("Q26 re-drive %s attestation: %v", kind, err)
	}
	if err := fresh.Complete(ctx, tenant, rid, generation); err != nil {
		t.Fatalf("Q26 re-drive %s completion: %v", kind, err)
	}
	pp10AssertCompletedRecovery(t, fx, rid, generation, cap.Gap)
	pp10ReopenAfterQualification(t, fx, barrier)
	pp10RequireGateState(t, fx, records.GateOpenCurrent)
	t.Logf("Q26PILOT-REDRIVE kind=%s prepare_ack_fault=1 boundary_exact=true resumed=true receipt=1 progress=1 applied_exactly_once=true completed=true gate=open", kind)
}

// q26pilotRequireSubjectPreApply asserts the restored image's kind
// subject is in its exact pre-apply state: revoke grant still active,
// disable user still enabled, remap project still at its bridged
// original matter (and not yet at the target matter).
func q26pilotRequireSubjectPreApply(t *testing.T, owner *pgxpool.Pool, bridge *q26pilotBridge, phase string) {
	t.Helper()
	ctx, tenant := context.Background(), bridge.Tenant
	switch bridge.Kind {
	case "revoke":
		if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_membership_grants WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, tenant, bridge.GrantID); n != 1 {
			t.Fatalf("Q26 resume %s grant is not in the exact active pre-apply state (active rows=%d)", phase, n)
		}
	case "disable":
		if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM users WHERE tenant_id=$1 AND id=$2 AND disabled_at IS NULL`, tenant, bridge.GrantID); n != 1 {
			t.Fatalf("Q26 resume %s user is not in the exact enabled pre-apply state (enabled rows=%d)", phase, n)
		}
	case "remap":
		if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM projects WHERE tenant_id=$1 AND id=$2 AND matter_id::text=$3`, tenant, bridge.GrantID, bridge.OriginalMatter); n != 1 {
			t.Fatalf("Q26 resume %s project is not at the exact bridged original matter (rows=%d)", phase, n)
		}
		if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM projects WHERE tenant_id=$1 AND id=$2 AND matter_id::text=$3`, tenant, bridge.GrantID, bridge.TargetMatter); n != 0 {
			t.Fatalf("Q26 resume %s project already carries the target matter (rows=%d) — narrowing applied before the crash claim", phase, n)
		}
	default:
		t.Fatalf("Q26 resume %s bridge kind %q has no authored subject check", phase, bridge.Kind)
	}
}

// q26pilotRequireBoundaryImage asserts the restored q08 image carries the
// crashed prepare-ACK PG state exactly.
func q26pilotRequireBoundaryImage(t *testing.T, owner *pgxpool.Pool, bridge *q26pilotBridge) {
	t.Helper()
	ctx, tenant := context.Background(), bridge.Tenant
	var system string
	if err := owner.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&system); err != nil {
		t.Fatal(err)
	}
	if system != bridge.SystemID {
		t.Fatalf("Q26 resume boundary image is not the crashed pgA: system=%s want=%s", system, bridge.SystemID)
	}
	var pos, ack uint64
	var ackDigest, ackRoot []byte
	if err := owner.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack, &ackDigest, &ackRoot); err != nil {
		t.Fatal(err)
	}
	if pos != bridge.CursorPosition || ack != bridge.CursorAcked || hex.EncodeToString(ackDigest) != strings.ToLower(bridge.CursorDigest) || hex.EncodeToString(ackRoot) != strings.ToLower(bridge.CursorRoot) {
		t.Fatalf("Q26 resume boundary cursor mismatch: position=%d acked=%d want=%d/%d", pos, ack, bridge.CursorPosition, bridge.CursorAcked)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, bridge.RecoveryID, bridge.StepID); n != 0 {
		t.Fatalf("Q26 resume boundary unexpectedly carries a PG step receipt (rows=%d)", n)
	}
	q26pilotRequireSubjectPreApply(t, owner, bridge, "boundary")
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2 AND generation=$3`, tenant, bridge.RecoveryID, bridge.Generation); n != 1 {
		t.Fatalf("Q26 resume boundary drain-audit custody for the crashed rid rows=%d want 1", n)
	}
	census := e1CrashCensusRead(t, owner, ctx, tenant)
	if census.receipts != bridge.BoundaryCensus.Receipts || census.completionAudits != bridge.BoundaryCensus.CompletionAudits || census.recoveryAuditRows != bridge.BoundaryCensus.RecoveryAuditRows || census.steps != bridge.BoundaryCensus.Steps || census.invalidations != bridge.BoundaryCensus.Invalidations || census.governing.String() != strings.ToLower(bridge.BoundaryCensus.Governing) {
		t.Fatalf("Q26 resume boundary inventory differs from the bridged census: got=%+v want=%+v", e1CrashCensusBridge(census), bridge.BoundaryCensus)
	}
	if census.governing.String() != strings.ToLower(bridge.BeforeDigest) {
		t.Fatalf("Q26 resume boundary governing != bridged BeforeDigest: got=%s want=%s", census.governing, bridge.BeforeDigest)
	}
	enabled := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND t.tgenabled IN ('O','A') AND ((c.relname='synthetic_control_acknowledgments' AND t.tgname='control_ack_immutable') OR (c.relname='synthetic_recovery_audit' AND t.tgname='recovery_audit_immutable'))`)
	if enabled != 2 {
		t.Fatalf("Q26 resume boundary image lacks the required immutability triggers: count=%d", enabled)
	}
	t.Logf("Q26PILOT-ANCESTRY-RECOGNIZED row=%s kind=%s snapshot=%s system=%s prepare_present=true progress=absent pg_receipt=absent apply=absent cursor=%d/%d census_exact=true", q26pilotCrashShape(bridge.Kind).ResumeRow, bridge.Kind, bridge.BoundarySnapshot, system, pos, ack)
}

// q26pilotRequirePreStepImage is the positive control: on the restored q07
// image the recovery-custody discriminators flip off (no drain audit for
// the crashed rid, pre-step census), while governing and cursor remain
// byte-identical to the boundary state — proving the recognition above
// distinguishes the crashed boundary from the pre-step image by custody,
// not by governing drift.
func q26pilotRequirePreStepImage(t *testing.T, owner *pgxpool.Pool, bridge *q26pilotBridge) {
	t.Helper()
	ctx, tenant := context.Background(), bridge.Tenant
	var system string
	if err := owner.QueryRow(ctx, `SELECT system_identifier::text FROM pg_control_system()`).Scan(&system); err != nil {
		t.Fatal(err)
	}
	if system != bridge.SystemID {
		t.Fatalf("Q26 resume pre-step image is not the crashed pgA: system=%s want=%s", system, bridge.SystemID)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND recovery_id=$2 AND step_id=$3`, tenant, bridge.RecoveryID, bridge.StepID); n != 0 {
		t.Fatalf("Q26 resume pre-step control unexpectedly carries a PG step receipt (rows=%d)", n)
	}
	if n := e1CrashCount(t, owner, ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='drain' AND outcome='allow' AND recovery_id=$2`, tenant, bridge.RecoveryID); n != 0 {
		t.Fatalf("Q26 resume pre-step control unexpectedly carries the crashed rid drain audit (rows=%d)", n)
	}
	q26pilotRequireSubjectPreApply(t, owner, bridge, "pre-step")
	census := e1CrashCensusRead(t, owner, ctx, tenant)
	if census.receipts != bridge.PreStepCensus.Receipts || census.completionAudits != bridge.PreStepCensus.CompletionAudits || census.recoveryAuditRows != bridge.PreStepCensus.RecoveryAuditRows || census.steps != bridge.PreStepCensus.Steps || census.invalidations != bridge.PreStepCensus.Invalidations || census.governing.String() != strings.ToLower(bridge.PreStepCensus.Governing) {
		t.Fatalf("Q26 resume pre-step inventory differs from the bridged pre-step census: got=%+v want=%+v", e1CrashCensusBridge(census), bridge.PreStepCensus)
	}
	if census.recoveryAuditRows != bridge.BoundaryCensus.RecoveryAuditRows-3 {
		t.Fatalf("Q26 resume pre-step control: recovery audit rows=%d want boundary-3=%d (admission+drain+fence flip)", census.recoveryAuditRows, bridge.BoundaryCensus.RecoveryAuditRows-3)
	}
	var pos, ack uint64
	var ackDigest, ackRoot []byte
	if err := owner.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&pos, &ack, &ackDigest, &ackRoot); err != nil {
		t.Fatal(err)
	}
	if pos != bridge.CursorPosition || ack != bridge.CursorAcked || hex.EncodeToString(ackDigest) != strings.ToLower(bridge.CursorDigest) || hex.EncodeToString(ackRoot) != strings.ToLower(bridge.CursorRoot) {
		t.Fatalf("Q26 resume pre-step cursor mismatch: position=%d acked=%d want=%d/%d", pos, ack, bridge.CursorPosition, bridge.CursorAcked)
	}
	t.Logf("Q26PILOT-ANTIROLLBACK-CONTROL row=%s kind=%s snapshot=%s drain_audit_rid=absent pg_receipt=absent apply=absent cursor=%d/%d governing_unchanged=true discriminators_flipped=3", q26pilotCrashShape(bridge.Kind).ResumeRow, bridge.Kind, bridge.PreStepSnapshot, pos, ack)
}
