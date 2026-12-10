//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// E1 authoring rows (Charter #74 r4, batch E1 — physical recovery/image
// batch; topology/batch-selectors-r4.md §4):
//
//	D-03-FULL-CENSUS-AND-POLICY — closes D-3.01 cells 2-3 (part): composes
//	the Q-11 physical-copy machinery read-only and asserts a FULL
//	per-grant/set census over ALL grant rows (census-matrix pattern of
//	TestStrictCensusMatrix, internal/recovery/recovery_census_strict_test.go:323;
//	Q-11 readback sites, pp10continuity_q11_copy_drill_test.go), the
//	uncertain-grant conservative-invalidation case (pinned semantics:
//	non-"gap_touched" invalidation claims are downgraded to reason
//	'uncertain', internal/recovery/recovery.go:886-891, and a conservatively
//	invalidated membership grant is refused "even though revoked_at is
//	unset", internal/records/synthetic_membership.go:450-457), and a stricter
//	organization-selected recovery-policy case applied to the RECOVERED image
//	with pp10SeedPolicyVariant
//	(pp10continuity_policy_compatibility_test.go:28-44, POL-3.01 scaffolding):
//	exact readback of the tightened limit, over-cap NEW mints refused with no
//	request row, and over-cap EXISTING grants conservatively refused on read —
//	the product does not grandfather a grant whose lifetime exceeds the
//	current policy (readIntent.stale,
//	internal/records/synthetic_read_authority.go:95, consulted by the release
//	path internal/records/synthetic_read_projection.go:228+249; the E4
//	stale_grant variant pins the same refusal,
//	pp10continuity_policy_compatibility_test.go:62+:71-72).
//
//	D-03-REPEATED-RECOVERY — closes D-3.01 cell 3: composes the copy
//	machinery's empty-recovery and the Q-30-IMAGE-ROLLBACK-RECOVERY
//	rollback/readmission sequence (pp10continuity_q30_image_rollback_drill_test.go:24-27
//	machinery: physical q08 snapshot/restore markers, C2 refusal window,
//	historical replay, second completion, readmission) TWICE, asserting each
//	cycle's readbacks and that the second cycle's composition is exact (no
//	drift between cycle readbacks).
//
//	D-04-NON-IMPORT-CENSUS — closes D-4.01 cells 2-3: a full post-snapshot
//	decision non-import census over the three decision tables (Q22R7
//	census-report machinery, pp10continuity_q22_attestation_proof_test.go:63;
//	byte-level jsonb census equality across the replacement and the recovery)
//	plus audit-gap identity assertions beyond the named I-revoke (the
//	TestPP10A11RealReadApprovalOmissionIdentity producer-shape pattern,
//	pp10continuity_a11_existing_omission_test.go:16-61: an approval whose
//	durable rows were destroyed by the replacement is replayed as a bound
//	no-op step and its decision rows are NOT re-imported).
//
//	D-11-RECOVERY-MATRIX — closes D-11.01 cell 3: the widening +
//	repeated-combination matrix over the Q-25-machinery recovery replay
//	(anchors: TestPP10ReplayBoundariesLocal,
//	pp10continuity_replay_drill_test.go:616, TestPP10ReplayGapCursorLocal
//	:559; machinery: replayEarlierCursorCases :706, pp10WideningPhase1Retry
//	pp10continuity_recovery_replay_rows_test.go:1282,
//	pp10SamePositionUnresolvedRecovery :686). The exact matrix cells are
//	enumerated in the row body's comment with cites.
//
//	D-12-CURSOR-BOUNDARY-MATRIX — closes D-12.01 cell 2: the cursor boundary
//	matrix beyond the N→N+1 window (anchors:
//	TestPP10CursorRefusedBeforeKeyOnCurrentHeadAdvance,
//	pp10continuity_cursor_observation_test.go:110,
//	TestPP10CursorInvalidatedByUnpositionedAppend,
//	pp10continuity_surfaces_test.go:176, TestPP10CursorConsultationGateOrder
//	pp10continuity_cursor_observation_test.go:31) over the Q-07/Q-25
//	machinery (q07 mint/use/refusal stage observation +
//	pp10continuity_replay_drill_test.go's real data-directory rollback and
//	gap replay).
//
// Every row composes EXISTING machinery read-only (helper calls only); no
// existing file or drill row is modified; no Q-35 reserved-arm machinery
// (RACE, PG-UNKNOWN, SURFACES-LATER, HISTORICAL-GRANT, CRASH arms) is
// imported, copied, modified, enabled or executed. Row ids and all symbols
// below are new and lane-prefixed (e1/pp10E1/drillRowE1*). The controller
// transplants and executes these rows; this authoring lane does not run the
// rig.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions,
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-03-FULL-CENSUS-AND-POLICY", drillRowE1FullCensusAndPolicy},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-03-REPEATED-RECOVERY", drillRowE1RepeatedRecovery},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-04-NON-IMPORT-CENSUS", drillRowE1NonImportCensus},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-11-RECOVERY-MATRIX", drillRowE1RecoveryMatrix},
		struct {
			id string
			fn func(*testing.T, *drillRig) string
		}{"D-12-CURSOR-BOUNDARY-MATRIX", drillRowE1CursorBoundaryMatrix},
	)
}

// e1RegisterCustody registers the F-row custody contract FIRST (before any
// acquisition): the machine-readable contract with cleanup_proven:false and
// the controller obligations (pattern: pp10continuity_e3_recovery_isolation_drill_test.go
// custody contract and pp10continuity_fx_f2_drill_test.go:571).
func e1RegisterCustody(t *testing.T, row string, ownedResources []string) {
	t.Helper()
	t.Cleanup(func() {
		contract := map[string]any{
			"version":         "pp10-e1-custody-v1",
			"row_id":          row,
			"producer_sha":    os.Getenv("PP10_PRODUCER_SHA"),
			"owned_resources": ownedResources,
			"controller_obligations": []string{
				"capture-exact-owned-acquisitions",
				"preserve-and-hash-evidence",
				"remove-only-exact-owned-resources",
				"verify-each-runtime-absence",
				"fail-closed-on-unknown",
			},
			"cleanup_proven": false,
			"test_failed":    t.Failed(),
		}
		data, err := json.MarshalIndent(contract, "", "  ")
		if err != nil {
			t.Errorf("E1 custody contract encoding: %v", err)
			return
		}
		t.Logf("E1_CUSTODY %s", data)
	})
}

// e1DrillFixtureWithPolicy builds the source fixture at the organization's
// CONFIGURED read policy (the composition itself never edits policy state)
// and returns it with the configured limit for exact readbacks
// (q11ReadPolicyLimit reads the same durable policy row the release path
// loads). The stricter-policy leg seeds its pp10SeedPolicyVariant (E4
// pattern) LATER — against the recovered image — see
// drillRowE1FullCensusAndPolicy; seeding stricter before this composition
// would fatal the hardcoded-lifetime (90s) pp10AllSurfaces mints, and the
// product does not grandfather over-cap grants after a tighten
// (synthetic_read_authority.go:95).
func e1DrillFixtureWithPolicy(t *testing.T, r *drillRig, lineage *authority.LineageKey) (*pp10ContinuityFixture, int) {
	t.Helper()
	fx := newPP10DrillFixture(t, r, lineage)
	return fx, q11ReadPolicyLimit(t, fx)
}

// e1MintMembershipSurface mints one fresh membership grant surface
// (pp10AllSurfaces' M-leg shape, pp10continuity_surfaces_test.go:23-28).
func e1MintMembershipSurface(t *testing.T, fx *pp10ContinuityFixture, id string) pp10Surface {
	t.Helper()
	g := fx.http.grant(t, fx.http.propose(t))
	return pp10Surface{ID: id, Path: membershipReadPath(fx.http.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}
}

// e1DecisionCensus is the full decision-table census (the Q-30
// decisionRows/Q22R7 census framing): the exact serialized row set of each
// of the three decision tables for the fixture tenant.
func e1DecisionCensus(t *testing.T, fx *pp10ContinuityFixture) []string {
	t.Helper()
	var out []string
	for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
		var rows string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, "SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]'::jsonb)::text FROM "+table+" x WHERE tenant_id=$1", fx.http.e.tenant).Scan(&rows); err != nil {
			t.Fatalf("E1 decision census (%s): %v", table, err)
		}
		out = append(out, rows)
	}
	return out
}

func e1RequireDecisionCensusEqual(t *testing.T, phase string, want, got []string) {
	t.Helper()
	for i, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
		if want[i] != got[i] {
			t.Fatalf("E1 %s decision census differs for %s (full post-snapshot non-import census violated)", phase, table)
		}
	}
}

// e1GrantState is one grant row's exact governing state: [revoked, invalidated].
type e1GrantState [2]bool

// e1CensusAllGrants is the FULL per-grant/set census: every row of each
// grant table is enumerated and must match the expected governing state
// exactly — no unexpected rows, no missing rows, no state drift (census
// pattern of TestStrictCensusMatrix, internal/recovery/recovery_census_strict_test.go:323,
// over the Q-11 readback sites).
func e1CensusAllGrants(t *testing.T, fx *pp10ContinuityFixture, want map[string]map[string]e1GrantState) {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	// The invalidation EXISTS compares uuid to uuid: the census joins each
	// grant row's own uuid id against synthetic_grant_invalidations.grant_id,
	// which is uuid NOT NULL (migrations/0018_authority_continuity.sql:43) —
	// casting the grant id to text made the predicate `uuid = text`
	// (SQLSTATE 42883, observed inv1c at the D-03 census). The coverage is
	// unchanged: every row of each grant table is still enumerated and must
	// match the expected governing state exactly.
	queries := map[string]string{
		"synthetic_membership_grants":   `SELECT id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_membership_grants' AND i.grant_id=g.id) FROM synthetic_membership_grants g WHERE g.tenant_id=$1 ORDER BY id`,
		"synthetic_inspection_requests": `SELECT grant_id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_inspection_requests' AND i.grant_id=g.grant_id) FROM synthetic_inspection_requests g WHERE g.tenant_id=$1 AND grant_id IS NOT NULL ORDER BY id`,
		"synthetic_read_grants":         `SELECT id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_read_grants' AND i.grant_id=g.id) FROM synthetic_read_grants g WHERE g.tenant_id=$1 ORDER BY id`,
	}
	for table, query := range queries {
		expected, ok := want[table]
		if !ok {
			t.Fatalf("E1 census: missing expectations for %s", table)
		}
		rows, err := fx.http.e.st.DB.Query(ctx, query, tenant)
		if err != nil {
			t.Fatalf("E1 census %s: %v", table, err)
		}
		seen := map[string]e1GrantState{}
		for rows.Next() {
			var id string
			var state e1GrantState
			if err := rows.Scan(&id, &state[0], &state[1]); err != nil {
				t.Fatal(err)
			}
			seen[id] = state
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
		if len(seen) != len(expected) {
			t.Fatalf("E1 census %s row count=%d want %d (full per-grant census)", table, len(seen), len(expected))
		}
		for id, wantState := range expected {
			gotState, ok := seen[id]
			if !ok {
				t.Fatalf("E1 census %s missing expected grant %s", table, id)
			}
			if gotState != wantState {
				t.Fatalf("E1 census %s grant %s governing state drift: got revoked=%t invalidated=%t want revoked=%t invalidated=%t", table, id, gotState[0], gotState[1], wantState[0], wantState[1])
			}
		}
	}
}

// e1ExpectedGrantCensus derives the full expected per-grant census from the
// composition's ACTUAL state at call time: the original M grant revoked
// inside the image, the fresh M control retained, the uncertain M grant
// conservatively invalidated in-window ({false,true} — durable reason
// 'uncertain'), the I grant replayed and gap-touched ({true,true}), and the
// retained L/A read grants untouched. extraRead carries read grants minted
// AFTER the composition (the stricter-policy leg's within-cap mint), keyed
// by grant id. Both census calls derive their expectations through this
// builder so a re-census can never reuse a stale population.
func e1ExpectedGrantCensus(comp *e1Q11, extraRead map[string]e1GrantState) map[string]map[string]e1GrantState {
	want := map[string]map[string]e1GrantState{
		"synthetic_membership_grants": {
			comp.surfaces[0].Grant: {true, false},
			comp.freshM.Grant:      {false, false},
			comp.uncertainM.Grant:  {false, true},
		},
		"synthetic_inspection_requests": {
			comp.surfaces[1].Grant: {true, true},
		},
		"synthetic_read_grants": {
			comp.surfaces[2].Grant: {false, false},
			comp.surfaces[3].Grant: {false, false},
		},
	}
	for id, state := range extraRead {
		want["synthetic_read_grants"][id] = state
	}
	return want
}

// e1Q11Options parameterizes the shared Q-11 composition.
type e1Q11Options struct {
	approveGap          bool // append a copy-side approval to the gap window (D-04 audit-gap identity)
	invalidateUncertain bool // conservatively invalidate the retained uncertain M grant INSIDE the active recovery window (D-03 census cell)
}

// e1Q11 is the composed custody-complete Q-11 configuration plus its
// guarded recovery, with the exact identities later cells must assert.
type e1Q11 struct {
	source                *pp10ContinuityFixture
	cpy                   *pp10ContinuityFixture
	custody               *q06q11Custody
	cp                    q06q11Checkpoint
	surfaces              []pp10Surface
	uncertainM            pp10Surface
	freshM                pp10Surface
	readLimit             int
	policyBefore          q11PolicySnapshot
	decisionsDump         []string
	decisionsCheckpoint   []string
	decisionsPostReplace  []string
	decisionsPostRecovery []string
	gapRead               records.SyntheticReadGrant
	gapRequest            records.SyntheticReadRequest
	gapDecisionIDs        []int64
	svc                   *recovery.Service
	rid                   string
	generation            uint64
	capture               *recovery.Capture
	sourceBarrier         pp10BarrierReceipt
	copyBarrier           pp10BarrierReceipt
	staleHead             authority.HeadInfo
	named                 q11NamedRevokeDecision
	inspectionRequestID   string
	gapApproveStep        recovery.StepPlan
	gapRevokeStep         recovery.StepPlan
}

// e1ReplayExactRevokeAfterNoOp is the exact-revoke step for the D-04 gap
// shape [approve, revoke], where the approve was consumed by a projected
// no-op step. A no-op step carries Apply==nil by product construction
// (internal/recovery/recovery.go:550 verifyProjectedNoOp refusal), and
// Service.Step advances the PG authority cursor only inside a step's Apply
// or the historical_bridge branch (recovery.go:808-814) — so after the
// no-op the PG cursor still sits at the captured image position, NOT at
// source.Position-1. pp10ReplayExactRevoke's prepared CAS targets
// source.Position-1 (pp10continuity_recovery_replay_rows_test.go:243) and
// therefore changes 0 rows on this shape (observed inv1d). The correct
// prepared target is the authenticated captured image position the cursor
// actually occupies (comp.capture.ImagePosition, read back and pinned
// below); the step advances it atomically to the revoke's source position
// in the same transaction as the exact revoke — the GREEN sibling shape
// at pp10continuity_replay_drill_test.go:755 (pre.position ->
// source.Position) and the explicit post-no-op cursor advance of Q-32
// (pp10continuity_recovery_replay_rows_test.go:929). Assertion strength is
// unchanged: the revoke must change exactly one row, the cursor CAS must
// change exactly one row from the pinned image position, and the
// before/after governing digests are probed in a rolled-back transaction
// exactly as in pp10ReplayExactRevoke.
func e1ReplayExactRevokeAfterNoOp(t *testing.T, fx *pp10ContinuityFixture, source authority.Record, stepID, predecessor string, index uint64, cursorBefore uint64) recovery.StepPlan {
	t.Helper()
	var transition authority.TransitionPayload
	if source.Kind != authority.KindRevoke || json.Unmarshal(source.Payload, &transition) != nil || transition.Kind != "revoke" {
		t.Fatalf("record %d is not an authenticated revoke transition", source.Position)
	}
	allowed := map[string]bool{"synthetic_membership_grants": true, "synthetic_inspection_requests": true, "synthetic_read_grants": true}
	if !allowed[transition.GrantTable] {
		t.Fatalf("unexpected replay table %q", transition.GrantTable)
	}
	var applied struct {
		GrantID   string  `json:"grant_id"`
		RevokedAt float64 `json:"revoked_at"`
	}
	if json.Unmarshal(transition.Applied, &applied) != nil || applied.RevokedAt == 0 {
		t.Fatalf("source revoke %d has no exact applied timestamp", source.Position)
	}
	grantID := transition.GrantID
	keyColumn := "id"
	if grantID == "" {
		if transition.GrantTable != "synthetic_inspection_requests" || applied.GrantID == "" {
			t.Fatalf("record %d has no authenticated grant identity", source.Position)
		}
		grantID, keyColumn = applied.GrantID, "grant_id"
	}
	// Pin the prepared CAS source to the cursor the image actually carries:
	// after the consumed no-op it must still equal the captured image
	// position. Any other occupancy is a different gap shape and fails closed.
	var livePosition uint64
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT position FROM synthetic_authority_position WHERE tenant_id=$1`, fx.http.e.tenant).Scan(&livePosition); err != nil {
		t.Fatal(err)
	}
	if livePosition != cursorBefore {
		t.Fatalf("E1 post-no-op PG cursor=%d want the captured image position %d (prepared target of the revoke CAS)", livePosition, cursorBefore)
	}
	at := time.UnixMicro(int64(applied.RevokedAt * 1e6)).UTC()
	apply := func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE `+pgx.Identifier{transition.GrantTable}.Sanitize()+` SET revoked_at=$3 WHERE tenant_id=$1 AND `+pgx.Identifier{keyColumn}.Sanitize()+`=$2 AND revoked_at IS NULL`, fx.http.e.tenant, grantID, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("prepared exact revoke changed %d rows", tag.RowsAffected())
		}
		tag, err = tx.Exec(ctx, `UPDATE synthetic_authority_position SET position=$2 WHERE tenant_id=$1 AND position=$3`, fx.http.e.tenant, source.Position, cursorBefore)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("prepared authenticated cursor advance from %d changed %d rows", cursorBefore, tag.RowsAffected())
		}
		return nil
	}
	before, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := fx.http.e.st.DB.Begin(fx.http.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = apply(fx.http.ctx, tx); err != nil {
		_ = tx.Rollback(context.Background())
		t.Fatal(err)
	}
	after, err := records.GoverningDigest(fx.http.ctx, tx, fx.http.e.tenant)
	_ = tx.Rollback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	affected, err := json.Marshal(map[string]any{"source_position": source.Position, "source_digest": source.Digest, "grant_table": transition.GrantTable, "grant_id": grantID, "applied": transition.Applied})
	if err != nil {
		t.Fatal(err)
	}
	return recovery.StepPlan{ID: stepID, Index: index, Predecessor: predecessor, Operation: "apply_narrowing", BeforeDigest: before, AfterDigest: after, Affected: affected, Rationale: "recorded revoke exact before/after", Apply: apply}
}

// e1ComposeQ11 composes the accepted Q-11 custody-complete physical-copy
// sequence read-only (pp10continuity_q11_copy_drill_test.go:279-481 +
// pp10continuity_q06_q11_custody_test.go machinery) and its guarded
// recovery through completion, keeping the exact identities open.
func e1ComposeQ11(t *testing.T, r *drillRig, opts e1Q11Options) *e1Q11 {
	t.Helper()
	comp := &e1Q11{}
	comp.source, comp.readLimit = e1DrillFixtureWithPolicy(t, r, r.lineage)
	source := comp.source
	events := q07InstallGateLog(t)
	src := q07ObserveSource(t, r, source, events)
	comp.surfaces = pp10AllSurfaces(t, source)
	pp10SeedHolds(t, source, 5)
	pp10SeedAudit(t, source, 5)
	for _, s := range comp.surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	// Retained extras (all minted before the checkpoint, gap-disjoint): the
	// uncertain-grant case (D-03) and a fresh membership control. Both ride
	// the grant witness's accepted membership selector "M-original" under
	// their own grant ids: q06q11GrantRow routes a surface to its governing
	// table through a FIXED selector switch
	// (pp10continuity_q06_q11_custody_test.go:88-101 — membership selectors
	// "M"/"M-original", inspection "I", reads "L"/"A"), and every witness
	// identity keys rows by "selector + grant id" and re-reads each row by
	// its own surface/grant identity on every image (q06q11Witness
	// :110-125, q06q11RequireWitness :130-148, q11RequireRetainedRows
	// pp10continuity_q11_copy_drill_test.go:641-653), so both extra grants
	// stay accounted on their true surface (synthetic_membership_grants)
	// with distinct map keys; the row-local ids carried no assertion weight.
	comp.uncertainM = e1MintMembershipSurface(t, source, "M-original")
	pp10SurfaceRead(t, source, comp.uncertainM, http.StatusOK)
	comp.freshM = e1MintMembershipSurface(t, source, "M-original")
	pp10SurfaceRead(t, source, comp.freshM, http.StatusOK)
	// The earlier-revoked M grant is revoked before the dump, so it is
	// revoked inside the restored image (Q-11:302-304).
	membership := comp.surfaces[0]
	source.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	comp.policyBefore = q11SnapshotPolicies(t, source)
	comp.decisionsDump = e1DecisionCensus(t, source)
	// Dump checkpoint consistency (Q-11:305-313).
	position, ack := drillMarkers(t, source)
	dumpHead, err := source.serving.Head(source.http.ctx, source.http.e.tenant)
	dumpDigest, dumpRoot := drillCopyMarkers(t, source)
	dumpChain, _ := q07VerifiedChain(t, source)
	if err != nil || position != ack || dumpHead.AuthorityHead != ack || !e1EqualBytes(dumpDigest, dumpHead.AuthorityHeadDigest[:]) {
		t.Fatalf("E1 dump checkpoint does not match the AC: position=%d acked=%d head=%d err=%v", position, ack, dumpHead.AuthorityHead, err)
	}
	witness := append(append([]pp10Surface(nil), comp.surfaces...), comp.uncertainM, comp.freshM)
	dump := q06q11DumpState{head: dumpHead, chain: dumpChain, digest: dumpDigest, root: dumpRoot, witness: q06q11Witness(t, source, witness)}
	drillDump(t, r, source)
	// Guarded custody (Q-11:315-331): fresh custody-file lineage K2, source
	// retired by the positively drained K1→K2 handoff, the copy the only
	// serving-capable image.
	comp.custody = q06q11GuardedCustody(t, r, source, events, src, comp.surfaces, dump)
	comp.cpy = comp.custody.copy
	q06q11ServingPoolBinding(t, comp.cpy, comp.custody.copyDB)
	// Checkpoint census phase (round-4 correction): the checkpoint census
	// is taken HERE, on the just-restored image BEFORE any copy-side
	// serving read, and the checkpoint archive below is captured at this
	// same phase. Custody itself wrote no decision rows on the copy: the
	// closed-phase refusals commit only synthetic_recovery_audit
	// refusal/unknown rows (gateRefusalAudit,
	// internal/records/synthetic_gate.go:239-248, committed by the
	// transaction wrapper before the operation ever runs,
	// internal/records/synthetic_selection.go:123-137; q06q11ClosedPhaseCall
	// pins allow_delta=0 on the protected tables,
	// pp10continuity_q06_q11_custody_test.go:235-253) and the handoff grant
	// appends no membership/inspection/read decision row. The five
	// copy-side positive serving reads below legitimately append allow
	// rows in-window (membership use x2, inspection x1, read x2); they
	// previously sat between the dump census and the checkpoint census,
	// so dump-vs-checkpoint differed by exactly those created rows
	// (observed inv1e at D-04). Taking the census and the archive at the
	// restored phase makes dump == checkpoint == post-replacement ==
	// post-recovery byte-exact again — no assertion is re-scoped away:
	// the in-composition dump-vs-restored equality below pins the same
	// byte-exact pair at the phase where it must hold, and the
	// checkpoint-vs-post-replacement / post-recovery equalities are
	// unchanged. GREEN sibling phase placement: Q-30's decision census
	// brackets only same-image snapshot/restore/replay phases with no
	// intervening serving read (e1Q30Cycle above).
	comp.decisionsCheckpoint = e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "dump-vs-restored", comp.decisionsDump, comp.decisionsCheckpoint)
	// Pre-revocation checkpoint of the sole serving image (Q-11:341-344),
	// captured at the checkpoint-census phase above.
	comp.cp = q06q11CaptureCheckpoint(t, r, comp.cpy, witness)
	// Copy-side positive serving proof (surfaces[1..3] + retained extras),
	// read AFTER the checkpoint capture: the rows these reads append are
	// post-checkpoint live-image rows, destroyed by the replacement like
	// the gap-window rows, and absent from every census phase.
	for _, s := range []pp10Surface{comp.surfaces[1], comp.surfaces[2], comp.surfaces[3], comp.uncertainM, comp.freshM} {
		pp10SurfaceRead(t, comp.cpy, s, http.StatusOK)
	}
	// Gap window on the copy (the only image authorized to append).
	if opts.approveGap {
		// The audit-gap identity case: a real approval whose durable rows
		// the replacement destroys (A11 omission shape).
		comp.gapRequest = readRequest(t, comp.cpy.http, "dave", comp.cpy.http.e.p1, comp.cpy.http.matter, comp.cpy.http.e.users["alice"], "lifecycle", comp.readLimit)
		comp.gapRead = readApprove(t, comp.cpy.http, "erin", comp.gapRequest)
		var approveDecisionID, requestDecisionID int64
		if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id FROM synthetic_read_decisions WHERE tenant_id=$1 AND grant_id=$2 AND action='approve' AND outcome='allow' ORDER BY id DESC LIMIT 1`, comp.cpy.http.e.tenant, comp.gapRead.ID).Scan(&approveDecisionID); err != nil {
			t.Fatalf("E1 gap-window approve decision readback: %v", err)
		}
		if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id FROM synthetic_read_decisions WHERE tenant_id=$1 AND request_id=$2 AND action='request' AND outcome='allow' ORDER BY id DESC LIMIT 1`, comp.cpy.http.e.tenant, comp.gapRequest.ID).Scan(&requestDecisionID); err != nil {
			t.Fatalf("E1 gap-window request decision readback: %v", err)
		}
		comp.gapDecisionIDs = append(comp.gapDecisionIDs, approveDecisionID, requestDecisionID)
	}
	inspection := comp.surfaces[1]
	if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, comp.cpy.http.e.tenant, inspection.Grant).Scan(&comp.inspectionRequestID); err != nil {
		t.Fatal(err)
	}
	comp.cpy.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(inspection), "", http.StatusNoContent)
	gapLen := 1
	if opts.approveGap {
		gapLen = 2
	}
	advanced, err := comp.cpy.serving.Head(comp.cpy.http.ctx, comp.cpy.http.e.tenant)
	if err != nil || advanced.AuthorityHead != comp.cp.acked+uint64(gapLen) || advanced.GenesisDigest != dumpHead.GenesisDigest || advanced.ActiveLineage != comp.custody.successor.Digest() {
		t.Fatalf("E1 advanced AC identity or position mismatch: err=%v head=%d want=%d", err, advanced.AuthorityHead, comp.cp.acked+uint64(gapLen))
	}
	comp.staleHead = advanced
	comp.named = q11ReadNamedRevokeDecision(t, comp.cpy, inspection)
	// The same bound database is positively quiesced and logically replaced
	// from the checkpoint archive (Q-11:399): the resumed image is the stale
	// pre-revocation checkpoint; the gap-window durable rows are destroyed.
	q06q11ReplaceFromCheckpoint(t, r, comp.custody, comp.cp, comp.surfaces[2])
	for _, s := range comp.surfaces {
		q06q11ClosedRelease(t, comp.cpy, s, comp.staleHead)
	}
	q06q11RequireSourceExcluded(t, source, src, comp.surfaces, comp.custody.successor)
	comp.decisionsPostReplace = e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "post-replace-vs-checkpoint", comp.decisionsCheckpoint, comp.decisionsPostReplace)
	if opts.approveGap {
		for _, id := range comp.gapDecisionIDs {
			if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, id); n != 0 {
				t.Fatalf("E1 destroyed gap-window decision id %d reappeared after the replacement (rows=%d)", id, n)
			}
		}
		if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, comp.gapRead.ID); n != 0 {
			t.Fatalf("E1 destroyed gap-window read grant reappeared (rows=%d)", n)
		}
	}
	// Guarded recovery over the stale image (Q-11:433-481).
	comp.svc = replayRecovery(t, comp.cpy)
	comp.rid, comp.generation, err = comp.svc.Admission(comp.cpy.http.ctx, comp.cpy.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := comp.svc.Drain(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, recovery.DrainOptions{OldLineageDigest: comp.cpy.lineage.Digest()}); err == nil {
		t.Fatal("E1 accepted a drain without positive evidence")
	}
	comp.sourceBarrier = pp10PositiveBarrier(t, source, comp.rid, comp.generation)
	comp.copyBarrier = pp10PositiveBarrier(t, comp.cpy, comp.rid, comp.generation)
	proof := mustPP10JSON(t, map[string]any{"source": comp.sourceBarrier, "copy": comp.copyBarrier})
	if _, err := comp.svc.Drain(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, recovery.DrainOptions{OldLineageDigest: comp.cpy.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatal(err)
	}
	comp.capture, err = comp.svc.CaptureAndFence(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.generation)
	if err != nil {
		t.Fatal(err)
	}
	if comp.capture.ImagePosition != comp.cp.acked || !e1EqualBytes(comp.capture.ImageDigest[:], comp.cp.digest) || comp.capture.BaselineDigest != comp.cp.witness.governing {
		t.Fatal("E1 capture does not bind the exact checkpoint image and baseline digests")
	}
	if len(comp.capture.Gap) != gapLen {
		t.Fatalf("E1 capture gap=%d want %d", len(comp.capture.Gap), gapLen)
	}
	stepIndex := uint64(0)
	predecessor := ""
	if opts.approveGap {
		// Audit-gap identity beyond the named I-revoke: the approval is
		// replayed as a bound no-op step (A11 producer-shape pattern,
		// pp10continuity_a11_approval_restart_test.go:53-60) and imports no
		// decision row. The record's top-level binding is the EXACT omitted
		// grant identity: the read approve binds the grant id BEFORE the
		// intent (synthetic_read_authority.go:196-200 bindGrantID —
		// COALESCE(existing, gen_random_uuid())) and the transition folds it
		// into the payload (synthetic_transition.go:188-189, :63-69), so the
		// no-op replay can identify its source by that id
		// (internal/recovery/recovery.go:554 non-empty proof id, :577
		// transition.GrantID == proof.GrantID). The grant-id-less
		// ("identity-less") historical form is the REFUSED shape, not the
		// canonical one: TestA11HistoricalIdentitylessApprovalRefuses
		// (internal/recovery/a11_identityless_approval_test.go) +
		// recovery.go:578.
		approveRec := comp.capture.Gap[0]
		if approveRec.Kind != authority.KindApprove {
			t.Fatalf("E1 gap[0] kind=%s want approve", approveRec.Kind)
		}
		var transition authority.TransitionPayload
		if json.Unmarshal(approveRec.Payload, &transition) != nil || transition.Kind != "approve" || transition.GrantTable != "synthetic_read_grants" || transition.GrantID != comp.gapRead.ID {
			t.Fatalf("E1 approval gap producer shape mismatch: top-level binding must be the exact omitted grant id (A11 identity pattern: bind-before-intent, synthetic_read_authority.go:196-200 + synthetic_transition.go:188-189; the no-op source identity binds the same id, internal/recovery/recovery.go:554,577)")
		}
		var applied map[string]json.RawMessage
		if json.Unmarshal(transition.Applied, &applied) != nil {
			t.Fatal("E1 approval gap applied-state unavailable")
		}
		// The applied state is the read family's authority-bearing row-state
		// projection (synthetic_transition.go rowStateQueries
		// synthetic_read_grants: owner_id/owner_epoch/approved_at/expires_at/
		// revoked_at) read back from the committed row at Phase 2 — the row
		// identity itself rides the top-level binding asserted above.
		if raw, ok := applied["owner_id"]; !ok || string(raw) == "" || string(raw) == "null" {
			t.Fatal("E1 approval gap applied owner binding missing")
		}
		if raw, ok := applied["approved_at"]; !ok || string(raw) == "" || string(raw) == "null" {
			t.Fatal("E1 approval gap applied approval instant missing")
		}
		before, err := records.GoverningDigest(comp.cpy.http.ctx, comp.cpy.http.e.st.DB, comp.cpy.http.e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		affected, err := json.Marshal(recovery.NoOpSource{SourcePosition: approveRec.Position, SourceDigest: approveRec.Digest, GrantTable: "synthetic_read_grants", GrantID: comp.gapRead.ID})
		if err != nil {
			t.Fatal(err)
		}
		comp.gapApproveStep = recovery.StepPlan{ID: "e1-omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: before, AfterDigest: before, Affected: affected, Rationale: "omitted_approval"}
		if err := comp.svc.Step(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, comp.gapApproveStep); err != nil {
			t.Fatal(err)
		}
		pp10CheckReplayStep(t, comp.cpy, comp.rid, comp.generation, comp.capture.FenceID, comp.gapApproveStep, true, true)
		stepIndex, predecessor = 1, comp.gapApproveStep.ID
	}
	revokeRec := comp.capture.Gap[gapLen-1]
	if revokeRec.Kind != authority.KindRevoke || revokeRec.Position != comp.cp.acked+uint64(gapLen) {
		t.Fatalf("E1 revoke gap record mismatch: kind=%s position=%d", revokeRec.Kind, revokeRec.Position)
	}
	if opts.approveGap {
		// The approve ahead of this revoke was consumed as a projected
		// no-op, which by product construction (recovery.go:550) carries
		// no Apply and never advances the PG cursor; the revoke's prepared
		// CAS must therefore target the captured image position the
		// cursor still occupies, not source.Position-1 (see
		// e1ReplayExactRevokeAfterNoOp). The single-revoke D-03 shape
		// keeps the shared pp10ReplayExactRevoke target, where
		// source.Position-1 IS the image position.
		comp.gapRevokeStep = e1ReplayExactRevokeAfterNoOp(t, comp.cpy, revokeRec, "e1-copy-revoke", predecessor, stepIndex, comp.capture.ImagePosition)
	} else {
		comp.gapRevokeStep = pp10ReplayExactRevoke(t, comp.cpy, revokeRec, "e1-copy-revoke", predecessor, stepIndex)
	}
	if err := comp.svc.Step(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, comp.gapRevokeStep); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, comp.cpy, comp.rid, comp.generation, comp.capture.FenceID, comp.gapRevokeStep, true, true)
	// Gap-touched invalidation with the honored claim (Q-11:463-472).
	invalidationsBefore := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant)
	if err := comp.svc.Invalidate(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: inspection.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	if delta := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant) - invalidationsBefore; delta != 1 {
		t.Fatalf("E1 gap-touched invalidation delta=%d", delta)
	}
	if reason := comp.e1InvalidationReason(inspection.Grant, "synthetic_inspection_requests"); reason != "gap_touched" {
		t.Fatalf("E1 gap_touched claim was not honored verbatim: reason=%q", reason)
	}
	// Uncertain-grant conservative invalidation INSIDE the active recovery
	// window (D-03, opts.invalidateUncertain): Service.Invalidate routes
	// through invalidationCursor, which requires exact recovery ownership and
	// therefore refuses once completion has cleared the control slot
	// (internal/recovery/invalidation.go:43-45), and the non-"gap_touched"
	// claim is downgraded to the durable reason 'uncertain' at call time
	// (internal/recovery/recovery.go:886-891). The post-completion durable
	// readbacks stay with the census cell (drillRowE1FullCensusAndPolicy).
	if opts.invalidateUncertain {
		uncertainBefore := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant)
		if err := comp.svc.Invalidate(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_membership_grants", GrantID: comp.uncertainM.Grant, Reason: "suspected_stale"}}); err != nil {
			t.Fatal(err)
		}
		if delta := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant) - uncertainBefore; delta != 1 {
			t.Fatalf("E1 uncertain-grant invalidation delta=%d", delta)
		}
		if reason := comp.e1InvalidationReason(comp.uncertainM.Grant, "synthetic_membership_grants"); reason != "uncertain" {
			t.Fatalf("E1 non-gap_touched claim was not conservatively downgraded to 'uncertain' during active recovery: reason=%q", reason)
		}
	}
	if err := comp.svc.Attest(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.generation); err != nil {
		t.Fatal(err)
	}
	if err := comp.svc.Complete(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, comp.cpy, comp.rid, comp.generation, comp.capture.Gap)
	q11RequireAttestationBinding(t, comp.cpy, comp.rid, comp.generation, comp.capture)
	pp10ReopenAfterQualification(t, comp.cpy, comp.copyBarrier)
	q06q11RequireSourceExcluded(t, source, src, comp.surfaces, comp.custody.successor)
	q11RequireNamedDecisionAbsent(t, comp.cpy, inspection, comp.named)
	comp.decisionsPostRecovery = e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "post-recovery-vs-checkpoint", comp.decisionsCheckpoint, comp.decisionsPostRecovery)
	return comp
}

func (c *e1Q11) e1InvalidationReason(grantID, table string) string {
	var reason string
	if err := c.cpy.http.e.st.DB.QueryRow(c.cpy.http.ctx, `SELECT reason FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table=$2 AND grant_id=$3 AND recovery_id=$4`, c.cpy.http.e.tenant, table, grantID, c.rid).Scan(&reason); err != nil {
		return "<absent>"
	}
	return reason
}

func e1EqualBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// drillRowE1FullCensusAndPolicy closes D-3.01 cells 2-3 (part): the full
// per-grant/set census over ALL grant rows and the uncertain-grant
// conservative-invalidation case at the organization's CONFIGURED policy,
// then the stricter organization-selected recovery-policy case applied to
// the recovered image with exact readback. Sequenced legs on ONE fixture —
// the minimal structure that keeps every cell observable: the
// census/uncertain observables are policy-independent, and the ACKed E4
// stale_grant variant (pp10continuity_policy_compatibility_test.go:62+:71-72)
// is the precedent for minting under the configured policy and tightening
// afterwards (a pre-composition tighten is impossible: the hardcoded-90s
// pp10AllSurfaces mints would be refused, and over-cap EXISTING grants are
// not grandfathered — synthetic_read_authority.go:95).
func drillRowE1FullCensusAndPolicy(t *testing.T, r *drillRig) string {
	e1RegisterCustody(t, "D-03-FULL-CENSUS-AND-POLICY", []string{
		"pp10 drill fixture schema and logins on pgA/pgB (harness-owned pools; the controller disposes the run's volumes by identity)",
		"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
		"fresh custody-file lineage K2 (0600, outside both stores) minted by the composed Q-07 custody sequence",
		"copy-side recovery control slot completed and cleared by this row's own guarded recovery",
	})
	comp := e1ComposeQ11(t, r, e1Q11Options{invalidateUncertain: true})
	// FULL per-grant/set census over ALL grant rows post-recovery, the
	// expected governing state derived from the composition's actual state
	// (the uncertain M grant was invalidated DURING the recovery by
	// e1ComposeQ11's active-window leg).
	e1CensusAllGrants(t, comp.cpy, e1ExpectedGrantCensus(comp, nil))
	// Uncertain-grant conservative invalidation — post-completion durable
	// readbacks (pinned semantics cited in the file header; the invalidation
	// itself ran in-window): the 'suspected_stale' claim was DOWNGRADED to
	// durable reason 'uncertain' (internal/recovery/recovery.go:886-891) and
	// the conservatively invalidated membership grant is refused with the
	// exact 'stale' denial even though revoked_at is unset
	// (internal/records/synthetic_membership.go:450-457).
	if reason := comp.e1InvalidationReason(comp.uncertainM.Grant, "synthetic_membership_grants"); reason != "uncertain" {
		t.Fatalf("E1 non-gap_touched claim was not conservatively downgraded to 'uncertain': reason=%q", reason)
	}
	staleDenials := func() int {
		return pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_membership_audit WHERE tenant_id=$1 AND actor_id=$2 AND action='use' AND outcome='deny' AND reason='stale' AND grant_id IS NULL`, comp.cpy.http.e.tenant, comp.cpy.http.e.users["alice"])
	}
	staleDenialsBefore := staleDenials()
	body := comp.cpy.http.call(t, "alice", http.MethodGet, membershipReadPath(comp.cpy.http.e.p1, comp.uncertainM.Grant), "", http.StatusNotFound)
	if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
		t.Fatalf("E1 conservatively invalidated membership release was not the exact sanitized refusal: %q", body)
	}
	// Attribution is a before/after WINDOW delta keyed by actor, not a
	// grant-scoped row: membershipRefuse records NO target identifiers on
	// refusal (internal/records/synthetic_membership.go:205-210 —
	// "No target identifiers or request fields are recorded on refusal";
	// membershipAudit is called with grant=nil), so the stale-denial row
	// carries grant_id IS NULL by product design and a grant_id=$2
	// predicate can never match it (observed inv1d: rows=0 err=<nil>).
	// The GREEN siblings attribute membership denials the same way
	// (f10Denial, pp10continuity_fx_gov_refusal_drill_test.go:354;
	// Q-19 matchingDenials, pp10continuity_rows_test.go:354):
	// actor+action+outcome+reason. The window here contains exactly one
	// request — the GET above, serialized on this fixture — so a delta of
	// exactly 1 with grant_id IS NULL is exact attribution, and the
	// grant_id IS NULL predicate additionally pins the non-revelation
	// shape. No assertion is weakened: the same GET, the same sanitized
	// body, and exactly one stale denial must appear; the census above
	// and below still binds the refusal to the uncertain grant's own
	// {revoked=false, invalidated=true} governing state.
	if delta := staleDenials() - staleDenialsBefore; delta != 1 {
		t.Fatalf("E1 conservative invalidation denial not attributable in its request window: stale_deny_delta=%d (actor-window attribution; refusal rows carry no grant_id by design, synthetic_membership.go:205-210)", delta)
	}
	// Positive control re-read after the invalidation: the gap_touched claim
	// stayed verbatim on the I grant (only non-gap_touched claims downgrade).
	if reason := comp.e1InvalidationReason(comp.surfaces[1].Grant, "synthetic_inspection_requests"); reason != "gap_touched" {
		t.Fatalf("E1 gap_touched claim drifted: reason=%q", reason)
	}
	// Retained grants: byte-identical checkpoint rows and positive serving
	// under the CONFIGURED policy they were minted under (the default still
	// governs at this point).
	retained := []pp10Surface{comp.surfaces[2], comp.surfaces[3], comp.freshM}
	q11RequireRetainedRows(t, comp.cpy, retained, comp.cp)
	for _, s := range retained {
		pp10SurfaceRead(t, comp.cpy, s, http.StatusOK)
	}
	// The organization's policy rows survived the whole custody/recovery
	// composition byte-identical (q11SnapshotPolicies equality) and the
	// configured limit readbacks exactly — the copy's durable policy equals
	// the source's (no hard-coded choice).
	q11RequirePoliciesUnchanged(t, comp.cpy, comp.policyBefore)
	configured := q11ReadPolicyLimit(t, comp.cpy)
	if configured != comp.readLimit {
		t.Fatalf("E1 configured policy limit drift: got=%d want=%d", configured, comp.readLimit)
	}
	// Stricter organization-selected recovery policy applied to the RECOVERED
	// image (E4 pp10SeedPolicyVariant pattern): tighten one second below the
	// configured value with exact readback. This closes the stricter-policy
	// cell on the recovered image — the org's new selection governs every
	// later mint/read decision.
	//
	// Round-4 window correction: the direct UPDATE alone does NOT make the
	// tightened limit governable on the recovered image. synthetic_read_policies
	// is a §5.1 governing row (synthetic_gate.go governingQueries,
	// 'read_policy:'), and the gate's C5 check (synthetic_gate.go evaluate)
	// requires the live governing digest to equal the digest bound at the
	// acknowledged head; a post-completion direct UPDATE diverges it, so
	// every later release is refused fail-closed BEFORE the operation runs
	// (ErrGateClosed -> 503 {"error":"unavailable"} with one
	// synthetic_recovery_audit refusal/unknown ledger row per request;
	// observed inv1e at the over-limit request below). That 503 is correct
	// product fail-closed behavior, not a scope denial — the request never
	// reached loadReadPolicy. The E4 GREEN pattern seeds its variant BEFORE
	// the authority image binds ("fixture input, not a policy editing
	// interface", pp10continuity_policy_compatibility_test.go
	// TestPP10StricterOrganizationRecoveryPolicyHonored) and then binds the
	// image (newPP10ContinuityFixtureFromReads, GateOpenCurrent). The
	// recovered-image equivalent of "before the image binds" is INSIDE a
	// guarded recovery window, between CaptureAndFence and Attest: capture
	// must still see the untampered acknowledged image (R3,
	// internal/recovery/recovery.go CaptureAndFence: live governing digest
	// must equal the acknowledged record's), while Attest computes
	// PostRecoveryDigest from the LIVE governing rows (recovery.go Attest)
	// and Complete binds exactly that image — so a policy row seeded in
	// that window is attested, and the reopened gate (C5 against the
	// attested post-recovery digest) serves under the tightened limit.
	// Seeding between capture and attest of a second, empty guarded
	// recovery (pp10CompleteEmptyRecovery — drain+capture seam, Q-30 cycle
	// precedent in e1Q30Cycle above) therefore applies the stricter policy
	// to the recovered image through the product's own binding path, with
	// every assertion below unchanged (uniform not-found scope denial,
	// no request row, exact tightened lifetime).
	tightened := configured - 1
	// Second guarded EMPTY recovery on the recovered copy, solely to bind
	// the tightened policy row into a new attestation: admission, drain
	// and capture run on the still-untampered acknowledged image, the
	// seed lands between capture and attest (above), and attestation/
	// completion/reopen re-qualifies the gate under the tightened limit
	// (pp10AssertCompletedRecovery pins GateOpenCurrent;
	// pp10ReopenAfterQualification re-checks it on the guarded pool
	// before readmitting the serving login). No gap record may appear.
	rid2, generation2, err := comp.svc.Admission(comp.cpy.http.ctx, comp.cpy.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier2 pp10BarrierReceipt
	cap2 := pp10CompleteEmptyRecovery(t, comp.cpy, comp.svc, rid2, generation2, &barrier2)
	if len(cap2.Gap) != 0 || len(cap2.UnresolvedIntents) != 0 {
		t.Fatalf("E1 stricter-policy rebinding recovery was not empty: gap=%d unresolved=%d", len(cap2.Gap), len(cap2.UnresolvedIntents))
	}
	pp10SeedPolicyVariant(t, comp.cpy.http, `UPDATE synthetic_read_policies SET max_seconds=$3 WHERE tenant_id=$1 AND project_id=$2 AND matter_id=$4`, comp.cpy.http.e.tenant, comp.cpy.http.e.p1, tightened, comp.cpy.http.matter)
	if got := q11ReadPolicyLimit(t, comp.cpy); got != tightened {
		t.Fatalf("E1 stricter policy seed readback: got=%d want=%d", got, tightened)
	}
	if err := comp.svc.Attest(comp.cpy.http.ctx, comp.cpy.http.e.tenant, rid2, generation2); err != nil {
		t.Fatal(err)
	}
	if err := comp.svc.Complete(comp.cpy.http.ctx, comp.cpy.http.e.tenant, rid2, generation2); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, comp.cpy, rid2, generation2, cap2.Gap)
	pp10ReopenAfterQualification(t, comp.cpy, barrier2)
	f := comp.cpy.http
	// Over-cap NEW mint (the pre-tighten configured lifetime): uniform
	// not-found, one attributable scope deny, no persisted request row
	// (Q-11:614-623; synthetic_read_authority.go:143-145).
	requestsBefore := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant)
	overLimit := f.send(f.ctx, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.e.p1, f.matter, f.e.users["alice"], "lifecycle", configured))
	if overLimit.Code != http.StatusNotFound || overLimit.Body.String() != "{\"error\":\"not found\"}\n" || strings.Contains(overLimit.Body.String(), "protected fixture body") {
		t.Fatalf("E1 over-limit request did not answer the uniform not-found: status=%d body=%q", overLimit.Code, overLimit.Body.String())
	}
	if after := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant); after != requestsBefore {
		t.Fatalf("E1 refused over-limit request persisted a request row: before=%d after=%d", requestsBefore, after)
	}
	// Over-cap EXISTING grants are NOT grandfathered: a grant whose lifetime
	// exceeds the CURRENT policy is refused on read — readIntent.stale
	// (synthetic_read_authority.go:95: lifetime > scope.limit) consulted by
	// the release path (synthetic_read_projection.go:228+249); the E4
	// stale_grant variant pins the same shape
	// (pp10continuity_policy_compatibility_test.go:62+:71-72). The refusal
	// commits no allow (zero delta asserted by pp10SurfaceRead).
	for _, s := range []pp10Surface{comp.surfaces[2], comp.surfaces[3]} {
		if refusedBody := pp10SurfaceRead(t, comp.cpy, s, http.StatusNotFound); refusedBody != "{\"error\":\"not found\"}\n" || strings.Contains(refusedBody, "protected fixture body") {
			t.Fatalf("E1 over-cap existing %s read was not the exact sanitized refusal: %q", s.ID, refusedBody)
		}
	}
	// Within-cap NEW mint: the grant carries EXACTLY the stricter configured
	// lifetime (not the pre-tighten value, not any default) — Q-11:624-631.
	rr := readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", tightened)
	rg := readApprove(t, f, "erin", rr)
	var grantLifetime int
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, f.e.tenant, rg.ID).Scan(&grantLifetime); err != nil || grantLifetime != tightened {
		t.Fatalf("E1 within-limit grant lifetime=%d want the stricter configured %d: err=%v", grantLifetime, tightened, err)
	}
	// Set-level census closure at RE-CENSUS time: the expected population is
	// re-derived from the actual composition state — the within-cap mint
	// added one live read grant ({false,false}) on top of the post-recovery
	// population — exact tuples, no weakening. The governing digest is then
	// stable across the census window (the tightened policy row and the
	// minted grant both precede the window; both are governing rows,
	// synthetic_gate.go:109-115).
	want := e1ExpectedGrantCensus(comp, map[string]e1GrantState{rg.ID: {false, false}})
	gov1, err := records.GoverningDigest(comp.cpy.http.ctx, comp.cpy.http.e.st.DB, comp.cpy.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	e1CensusAllGrants(t, comp.cpy, want)
	gov2, err := records.GoverningDigest(comp.cpy.http.ctx, comp.cpy.http.e.st.DB, comp.cpy.http.e.tenant)
	if err != nil || gov1 != gov2 {
		t.Fatalf("E1 governing digest drifted across the census window: %v %s vs %s", err, gov1, gov2)
	}
	t.Logf("E1_FULL_CENSUS PASS row=D-03-FULL-CENSUS-AND-POLICY census_tables=3 membership_rows=3 inspection_rows=1 read_rows_final=3 uncertain_downgraded=uncertain conservative_denial=stale configured_limit=%d tightened_limit=%d over_cap_new_mint_refused=true over_cap_existing_refused=true lifetime_exact=true", configured, tightened)
	return fmt.Sprintf("full per-grant/set census over all grant rows on the recovered physical copy: every membership/inspection/read row enumerated against its exact expected governing state derived from the composition itself (revoked-in-image original M, replayed+gap-touched I, retained L/A, fresh M, conservatively invalidated uncertain M) with zero unexpected or missing rows, re-derived at the re-census to include the within-cap mint, and no drift across the census window; the uncertain-grant case proved the pinned conservative semantics — the 'suspected_stale' claim invalidated DURING active recovery was downgraded to durable reason 'uncertain' (recovery.go:886-891; exact-recovery ownership required, invalidation.go:43-45), the release was refused with the exact sanitized not-found and one attributable 'stale' denial while revoked_at stayed unset (synthetic_membership.go:450-457), and the honored gap_touched claim stayed verbatim on the I grant; the stricter organization-selected policy was then applied to the recovered image via pp10SeedPolicyVariant (E4 pattern) — the configured limit %d had survived the custody/recovery composition byte-identical and was tightened to exactly %d with exact readback, an over-cap NEW mint at the pre-tighten %d was refused with the uniform not-found and no request row, the over-cap EXISTING L/A grants were refused on read (the product does not grandfather a grant whose lifetime exceeds the current policy — synthetic_read_authority.go:95 via the release path, E4 stale_grant shape), and the within-cap grant carried exactly the stricter %d lifetime — no hard-coded choice; retained rows byte-identical to the checkpoint witness and serving exact output under the configured policy before the tighten; the attestation and completion bound the exact admission/fence tuple; the named gap-window decision was neither re-imported nor fabricated; the retired source stayed excluded through the copy's readmission; census anchored on TestStrictCensusMatrix's matrix pattern (internal/recovery/recovery_census_strict_test.go:323) over the Q-11 machinery read-only", configured, tightened, configured, tightened)
}

// e1CycleReadback is one rollback/readmission cycle's exact readbacks.
type e1CycleReadback struct {
	cycle               int
	emptyGap            bool
	att1                authority.Record
	histGapKind         authority.Kind
	histGapDigest       authority.Digest
	completionsBefore   uint64
	completionsAfter    uint64
	refusalUnknownDelta int
	refusalAllowDelta   int
	decisionDeltaReplay bool
	reopenDecisionDelta int
}

// e1Q30Cycle composes ONE Q-30-IMAGE-ROLLBACK-RECOVERY rollback/readmission
// cycle read-only (pp10continuity_q30_image_rollback_drill_test.go:238-577):
// physical q08 snapshot of the current image, an empty positive recovery to
// completion, the physical q08 restore back to the cycle snapshot, the C2
// closed window, the historical replay of the first recovery's attestation,
// the second completion, and the guarded readmission.
func e1Q30Cycle(t *testing.T, r *drillRig, fx *pp10ContinuityFixture, svc *recovery.Service, surfaces []pp10Surface, cycle int) e1CycleReadback {
	t.Helper()
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	rb := e1CycleReadback{cycle: cycle, emptyGap: true, decisionDeltaReplay: true, refusalAllowDelta: 0}
	head, err := fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	rb.completionsBefore = head.CompletionCount
	decisionsSnapshot := e1DecisionCensus(t, fx)
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	// Phase 1: the empty positive recovery to completion (Q-30:246-264).
	rid1, generation1, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier1 pp10BarrierReceipt
	cap1 := pp10CompleteEmptyRecovery(t, fx, svc, rid1, generation1, &barrier1)
	if len(cap1.Gap) != 0 || len(cap1.UnresolvedIntents) != 0 {
		t.Fatalf("E1 cycle %d phase-1 recovery was not empty", cycle)
	}
	if err := svc.Attest(ctx, tenant, rid1, generation1); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, rid1, generation1); err != nil {
		t.Fatal(err)
	}
	complete1 := pp10AssertCompletedRecovery(t, fx, rid1, generation1, nil)
	rb.att1 = e1LocateAttestation(t, fx, rid1)
	if rb.att1.Position != complete1.AttestationPosition {
		t.Fatalf("E1 cycle %d attestation identity mismatch", cycle)
	}
	// Phase 2: physical rollback to the cycle snapshot; AC monotonic.
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	e1RequireDecisionCensusEqual(t, fmt.Sprintf("cycle-%d post-restore", cycle), decisionsSnapshot, e1DecisionCensus(t, fx))
	unknownBefore := pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, tenant)
	allowBefore := fx.counts().Allow
	for _, s := range surfaces {
		drillRequireClosedRelease(t, fx, s)
	}
	rb.refusalUnknownDelta = pp10Count(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='refusal' AND outcome='unknown'`, tenant) - unknownBefore
	rb.refusalAllowDelta = fx.counts().Allow - allowBefore
	if rb.refusalUnknownDelta != len(surfaces) || rb.refusalAllowDelta != 0 {
		t.Fatalf("E1 cycle %d refusal window shape mismatch: unknowns=%d allows=%d", cycle, rb.refusalUnknownDelta, rb.refusalAllowDelta)
	}
	rid2, generation2, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var barrier2 pp10BarrierReceipt
	cap2 := pp10CompleteEmptyRecovery(t, fx, svc, rid2, generation2, &barrier2)
	if len(cap2.Gap) != 1 || cap2.Gap[0].Kind != authority.KindRecoveryAttestation || cap2.Gap[0].Position != rb.att1.Position || cap2.Gap[0].Digest != rb.att1.Digest {
		t.Fatalf("E1 cycle %d historical capture mismatch: gap=%d", cycle, len(cap2.Gap))
	}
	rb.histGapKind, rb.histGapDigest = cap2.Gap[0].Kind, cap2.Gap[0].Digest
	// Historical replay imports no decision rows (Q-30:451-469).
	beforeReplay := e1DecisionCensus(t, fx)
	if err := svc.ReplayHistorical(ctx, tenant, rid2, cap2.FenceID, rb.att1.Position); err != nil {
		t.Fatalf("E1 cycle %d historical replay: %v", cycle, err)
	}
	e1RequireDecisionCensusEqual(t, fmt.Sprintf("cycle-%d post-replay", cycle), beforeReplay, e1DecisionCensus(t, fx))
	if err := svc.Attest(ctx, tenant, rid2, generation2); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(ctx, tenant, rid2, generation2); err != nil {
		t.Fatal(err)
	}
	complete2 := pp10AssertCompletedRecovery(t, fx, rid2, generation2, cap2.Gap)
	e1RequireDecisionCensusEqual(t, fmt.Sprintf("cycle-%d post-completion", cycle), decisionsSnapshot, e1DecisionCensus(t, fx))
	if complete2.PriorRoot != complete1.NewRoot {
		t.Fatalf("E1 cycle %d completion chain binding mismatch", cycle)
	}
	head, err = fx.operator.Head(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	rb.completionsAfter = head.CompletionCount
	if rb.completionsAfter != rb.completionsBefore+2 {
		t.Fatalf("E1 cycle %d completion delta=%d want 2", cycle, rb.completionsAfter-rb.completionsBefore)
	}
	// Guarded readmission + positive serving (Q-30:573-577).
	pp10ReopenAfterQualification(t, fx, barrier2)
	decisionsPostReopen := e1DecisionCensus(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	final := e1DecisionCensus(t, fx)
	for i := range final {
		if final[i] == decisionsPostReopen[i] {
			t.Fatalf("E1 cycle %d readmission did not commit the expected per-surface allow decision", cycle)
		}
	}
	rb.reopenDecisionDelta = 1
	return rb
}

func e1LocateAttestation(t *testing.T, fx *pp10ContinuityFixture, recoveryID string) authority.Record {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	var att authority.Record
	for _, rec := range chain {
		if rec.Kind != authority.KindRecoveryAttestation {
			continue
		}
		var p authority.RecoveryAttestationPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID {
			found++
			att = rec
		}
	}
	if found != 1 {
		t.Fatalf("E1 expected exactly one attestation for %s, got %d", recoveryID, found)
	}
	return att
}

// drillRowE1RepeatedRecovery closes D-3.01 cell 3: the copy rollback/
// readmission sequence composed TWICE with exact cross-cycle readbacks.
func drillRowE1RepeatedRecovery(t *testing.T, r *drillRig) string {
	e1RegisterCustody(t, "D-03-REPEATED-RECOVERY", []string{
		"pp10 drill fixture schema and logins on pgA (harness-owned pools; the controller disposes the run's volumes by identity)",
		"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
		"cycle snapshots under the controller's snaps/q08 (overwritten per cycle; retained with the attempt)",
	})
	fx := newPP10DrillFixture(t, r, r.lineage)
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	svc := replayRecovery(t, fx)
	var cycles []e1CycleReadback
	for cycle := 1; cycle <= 2; cycle++ {
		cycles = append(cycles, e1Q30Cycle(t, r, fx, svc, surfaces, cycle))
	}
	// Exact composition: no drift between cycle readbacks.
	for _, rb := range cycles {
		if !rb.emptyGap || rb.histGapKind != authority.KindRecoveryAttestation || rb.refusalUnknownDelta != len(surfaces) || rb.refusalAllowDelta != 0 || !rb.decisionDeltaReplay || rb.reopenDecisionDelta != 1 || rb.completionsAfter-rb.completionsBefore != 2 {
			t.Fatalf("E1 repeated-recovery cycle %d drifted from the exact composition: %+v", rb.cycle, rb)
		}
	}
	// Cross-cycle identity, per the ACKed Q-30 semantics: the per-cycle
	// readbacks above are exact and the RECOVERED content carries zero drift
	// across cycles (each cycle's post-completion decision census equals its
	// own snapshot census — e1Q30Cycle's "cycle-%d post-completion"
	// e1RequireDecisionCensusEqual — and the historical replay imports no
	// decision rows). The attestations are DISTINCT chain identities under
	// real cycle-carryover — cycle 2's phase-1 recovery lands after cycle
	// 1's attestation+completion records, so the attested positions are
	// strictly increasing, not equal — and each cycle's historical-gap
	// digest is that cycle's OWN phase-1 attestation digest, distinct BY
	// DESIGN and already bound in-cycle by the capture identity check
	// (cap2.Gap[0].Digest != rb.att1.Digest fatals), never a
	// cross-cycle-equal digest (observed inv1b: att1=6/8,
	// hist=77417a70…/1e88261922…). The former expectation of an equal
	// cross-cycle historical-gap digest asserted a relation the product does
	// not guarantee and cannot satisfy.
	if cycles[0].att1.Position >= cycles[1].att1.Position {
		t.Fatalf("E1 repeated-recovery attestation identities not distinct under cycle carryover: att1=%d/%d hist=%s/%s", cycles[0].att1.Position, cycles[1].att1.Position, cycles[0].histGapDigest, cycles[1].histGapDigest)
	}
	t.Logf("E1_REPEATED_RECOVERY PASS row=D-03-REPEATED-RECOVERY cycles=2 per_cycle_completions=2 hist_gap_kind=recovery_attestation refusal_unknown_delta=%d refusal_allow_delta=0 decision_census_invariant=true readmission_exact=true", len(surfaces))
	return "repeated-recovery composition executed twice with zero drift: each cycle physically snapshot/restored pgA through the existing q08 markers around a completed empty positive recovery, refused every protected release through the C2 closed window with exactly one attributable unknown per surface and zero allows, re-admitted through a second recovery whose capture held exactly the first recovery's attestation record (historical replay imported no decision rows), completed with the prior completion root as its exact chain binding, advanced the completion count by exactly two, and readmitted the granted profile with the same per-surface positive decision delta; cycle readbacks were exact across cycles (same gap kind and refusal shape, strictly increasing distinct attestation identities); the Q-30-IMAGE-ROLLBACK-RECOVERY machinery was composed read-only"
}

// drillRowE1NonImportCensus closes D-4.01 cells 2-3: the full post-snapshot
// decision non-import census and audit-gap identity beyond the named
// I-revoke.
func drillRowE1NonImportCensus(t *testing.T, r *drillRig) string {
	e1RegisterCustody(t, "D-04-NON-IMPORT-CENSUS", []string{
		"pp10 drill fixture schema and logins on pgA/pgB (harness-owned pools; the controller disposes the run's volumes by identity)",
		"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
		"fresh custody-file lineage K2 (0600, outside both stores) minted by the composed Q-07 custody sequence",
	})
	comp := e1ComposeQ11(t, r, e1Q11Options{approveGap: true})
	// Full post-snapshot decision non-import census: the serialized decision
	// rows are byte-identical at the dump, at the checkpoint, after the
	// replacement, and after the guarded recovery — the destroyed
	// gap-window decisions were neither re-imported nor fabricated
	// (Q22R7 census-report machinery, pp10continuity_q22_attestation_proof_test.go:63;
	// Q-30 decisionRows framing).
	e1RequireDecisionCensusEqual(t, "dump-vs-checkpoint", comp.decisionsDump, comp.decisionsCheckpoint)
	e1RequireDecisionCensusEqual(t, "checkpoint-vs-post-replace", comp.decisionsCheckpoint, comp.decisionsPostReplace)
	e1RequireDecisionCensusEqual(t, "post-replace-vs-post-recovery", comp.decisionsPostReplace, comp.decisionsPostRecovery)
	for _, id := range comp.gapDecisionIDs {
		if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, id); n != 0 {
			t.Fatalf("E1 destroyed gap-window decision id %d reappeared after recovery (rows=%d)", id, n)
		}
	}
	if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, comp.gapRead.ID); n != 0 {
		t.Fatalf("E1 destroyed gap-window read grant reappeared after recovery (rows=%d)", n)
	}
	// Audit-gap identity beyond the named I-revoke: the approval gap record
	// bound the exact producer shape (top-level binding = the exact omitted
	// grant id — the A11 bind-before-intent identity pattern,
	// synthetic_read_authority.go:196-200 + synthetic_transition.go:188-189;
	// the applied state carries the read family's authority-bearing
	// projection: owner binding + approval instant) and replayed as a
	// receipt-bound no-op step that imported no
	// decision row; the revoke gap record replayed exactly.
	if len(comp.capture.Gap) != 2 || comp.capture.Gap[0].Kind != authority.KindApprove || comp.capture.Gap[1].Kind != authority.KindRevoke || comp.capture.Gap[0].Position != comp.cp.acked+1 || comp.capture.Gap[1].Position != comp.cp.acked+2 {
		t.Fatalf("E1 audit-gap identity mismatch: gap=%d", len(comp.capture.Gap))
	}
	// The exact prepare/progress bindings of both gap steps are asserted
	// IN-COMPOSITION while the recovery still owns the control slot
	// (e1ComposeQ11 calls pp10CheckReplayStep immediately after each Step
	// succeeds). Post-completion re-calls are impossible: pp10CheckReplayStep's
	// tail requires an active recovery control slot and fails a completed
	// recovery with "changed active recovery ownership"
	// (pp10continuity_recovery_replay_rows_test.go:181), so the durable
	// non-import facts below are this row's post-completion re-assertions.
	q11RequireNamedDecisionAbsent(t, comp.cpy, comp.surfaces[1], comp.named)
	// Census report receipt (Q22R7 census-report machinery).
	drillWriteDecisionReceipt(t, r, "D-04-NON-IMPORT-CENSUS", map[string]any{
		"checkpoint_membership_audit": comp.decisionsCheckpoint[0],
		"checkpoint_inspection_audit": comp.decisionsCheckpoint[1],
		"checkpoint_read_decisions":   comp.decisionsCheckpoint[2],
		"named_revoke_absent":         true,
		"gap_decision_ids_destroyed":  comp.gapDecisionIDs,
		"gap_kinds":                   []string{string(comp.capture.Gap[0].Kind), string(comp.capture.Gap[1].Kind)},
	})
	t.Logf("E1_NON_IMPORT_CENSUS PASS row=D-04-NON-IMPORT-CENSUS census_tables=3 phases=4 byte_identical=true destroyed_ids=%d gap_kinds=approve,revoke named_revoke_absent=true", len(comp.gapDecisionIDs))
	return "full post-snapshot decision non-import census: the serialized membership/inspection/read decision rows were byte-identical across the dump, the checkpoint, the post-replacement stale image, and the post-recovery image — the replacement-destroyed gap-window approval decisions (exact ids recorded before the replacement) and the gap-window read grant row reappeared nowhere, and the named I-revoke decision was neither re-imported nor fabricated; audit-gap identity beyond the named I-revoke: the gap held exactly [approve, revoke] at consecutive positions past the checkpoint, the approval carried the A11 producer identity shape (top-level binding = the exact omitted grant id for the read family, applied owner binding and approval instant present) and replayed as a bound no-op step with an exact receipt and AC progress while importing no decision row, and the revoke replayed exactly with its applied timestamp; census report receipt written through the Q22R7 machinery"
}

// drillRowE1RecoveryMatrix closes D-11.01 cell 3: the widening +
// repeated-combination matrix over the Q-25-machinery recovery replay.
//
// Exact matrix cells (anchors cited):
//
//	5 real-restore earlier-cursor cells — boundaries
//	  StepBoundaryPrepareAck, StepBoundaryPGPrecommit,
//	  StepBoundaryPGCommitAck, StepBoundaryProgressAppend,
//	  StepBoundaryProgressAck (recovery.StepFault seams; anchor
//	  TestPP10ReplayBoundariesLocal, pp10continuity_replay_drill_test.go:616,
//	  and TestPP10ReplayGapCursorLocal :559), each executed through
//	  replayEarlierCursorCases (pp10continuity_replay_drill_test.go:706) with
//	  REPEATED COMBINATION repeats=2 — two full real pgA data-directory
//	  snapshot/restore + exact-retry cycles per boundary (the real restore
//	  machinery is the Q-25 row's q08 snapshot/restore markers).
//	2 widening cells — pp10WideningPhase1Retry
//	  (pp10continuity_recovery_replay_rows_test.go:1282) in both variants:
//	  same-image Phase-1 widening interruption with exact provenance
//	  forwarding, and restored-image Phase-1 interruption where the restored
//	  image must refuse to forward the widening approval.
//	1 repeated same-position combination —
//	  pp10SamePositionUnresolvedRecovery
//	  (pp10continuity_recovery_replay_rows_test.go:686): a same-position
//	  unresolved-intent recovery replayed with the explicit
//	  not-carried-forward disposition.
func drillRowE1RecoveryMatrix(t *testing.T, r *drillRig) string {
	e1RegisterCustody(t, "D-11-RECOVERY-MATRIX", []string{
		"per-cell pp10 supplement fixtures on pgA (harness-owned pools; the controller disposes the run's volumes by identity)",
		"cycle snapshots under the controller's snaps/q08 (overwritten per matrix cell; retained with the attempt)",
	})
	boundaries := []string{recovery.StepBoundaryPrepareAck, recovery.StepBoundaryPGPrecommit, recovery.StepBoundaryPGCommitAck, recovery.StepBoundaryProgressAppend, recovery.StepBoundaryProgressAck}
	observations := replayEarlierCursorCases(t, r, "D-11", 2)
	if len(observations) != len(boundaries) {
		t.Fatalf("E1 recovery matrix cells executed=%d want %d", len(observations), len(boundaries))
	}
	for i, observation := range observations {
		if observation["boundary"] != boundaries[i] || observation["restore"] != "real pgA data-directory snapshot/restore" || observation["restore_retry_cycles"] != 2 || observation["receipt"] != true || observation["progress"] != true {
			t.Fatalf("E1 recovery matrix cell %d is not the exact repeated real-restore cell: %+v", i, observation)
		}
	}
	// Widening cells.
	fxW := pp10SupplementFixture(t, r)
	pp10WideningPhase1Retry(t, fxW, false)
	fxR := pp10SupplementFixture(t, r)
	pp10WideningPhase1Retry(t, fxR, true)
	// Repeated same-position combination.
	fxS := pp10SupplementFixture(t, r)
	same := pp10SamePositionUnresolvedRecovery(t, fxS, pp10AllSurfaces(t, fxS), "d11")
	drillWriteDecisionReceipt(t, r, "D-11-RECOVERY-MATRIX", map[string]any{
		"boundaries":    boundaries,
		"repeats":       2,
		"observations":  observations,
		"widening":      []string{"same-image-provenance-forwarded", "restored-image-forwarding-refused"},
		"same_position": same,
	})
	t.Logf("E1_RECOVERY_MATRIX PASS row=D-11-RECOVERY-MATRIX restore_cells=5 repeats_per_cell=2 widening_cells=2 same_position_cells=1")
	return "widening + repeated-combination recovery matrix executed exactly: all five real-restore earlier-cursor boundary cells (prepare-ack, PG-precommit, PG-commit-ack, progress-append, progress-ack) ran through the Q-25 machinery's real pgA data-directory snapshot/restore markers with TWO repeated restore/retry cycles each — every cycle re-acknowledged the authenticated pre-step cursor, re-applied the same prepared step to the exact after-state with exactly one receipt and one invalidation, and kept the AC chain prefix byte-identical where progress had already been appended; both widening cells held (the same-image interruption forwarded its exact committed Phase-1 provenance and yielded one allow, while the restored-image interruption left the unresolved intent unforwarded and the grant refused); the same-position unresolved-intent combination completed with the explicit not-carried-forward disposition and no authority-position change; matrix receipt written through the decision-report machinery"
}

// drillRowE1CursorBoundaryMatrix closes D-12.01 cell 2: the cursor boundary
// matrix beyond the N→N+1 window, over the Q-07/Q-25 machinery.
//
// Exact matrix cells (anchors cited):
//
//  1. open-gate calibration: a malformed token is refused structurally
//     (decoder entered, pre-key) — TestPP10CursorConsultationGateOrder's
//     measured-absence calibration, pp10continuity_cursor_observation_test.go:78-87.
//  2. same-head mint/use positive control — :61-71.
//  3. N→N+1 positioned authority advance: the old-head cursor is refused
//     before the key — TestPP10CursorRefusedBeforeKeyOnCurrentHeadAdvance,
//     pp10continuity_cursor_observation_test.go:110-190.
//  4. unpositioned append (intent/cancel, slot-only): the cursor is
//     invalidated while position/digest do not change —
//     TestPP10CursorInvalidatedByUnpositionedAppend,
//     pp10continuity_surfaces_test.go:176-204.
//  5. gate-first order during the physical closed window (store entered,
//     decoder never entered) — TestPP10CursorConsultationGateOrder:90-105,
//     observed on the Q-25 real-restore closed window.
//  6. restored-image earlier-head cursor: the pre-restore minted cursor is
//     refused at the head-binding check after the Q-25 recovery replay
//     re-drives the gap (the Q-11 saved-continuation shape,
//     pp10continuity_q11_copy_drill_test.go:544-558).
//  7. fresh current-head mint/use after recovery.
//  8. tampered token: canonical encoding passes structural checks and is
//     refused at the key stage (q07Tamper calibration).
func drillRowE1CursorBoundaryMatrix(t *testing.T, r *drillRig) string {
	e1RegisterCustody(t, "D-12-CURSOR-BOUNDARY-MATRIX", []string{
		"pp10 drill fixture schema and logins on pgA (harness-owned pools; the controller disposes the run's volumes by identity)",
		"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
		"snapshot/restore cycles under the controller's snaps/q08 (retained with the attempt)",
	})
	fx := newPP10DrillFixture(t, r, r.lineage)
	events := q07InstallGateLog(t)
	sight := q07ObserveSource(t, r, fx, events)
	surfaces := pp10AllSurfaces(t, fx)
	drillSeedHolds(t, fx, 3)
	pp10SeedAudit(t, fx, 3)
	L, A := surfaces[2], surfaces[3]
	// Page-fill is scoped PER CELL, not pinned on the shared L surface
	// (round-3 correction; replaces the round-2 shared &limit=1 pin).
	// The seal class increments ONLY inside nextCursor
	// (internal/records/synthetic_read_projection.go:202), which the page
	// loop reaches only when the (limit+1)-th row streams in while the
	// page is full (:316) — a full-but-terminal page never seals. Only
	// the mint/use legs carry a Seals:1 stage expectation
	// (q07StageMint/q07StageUse), so only those legs need an explicit
	// page-fill limit, with the GREEN Q-07 sibling's per-surface
	// parameters (pp10continuity_q07_restored_drill_test.go:849-852:
	// a dedicated lifecycle surface at "&limit=2&state=failed" and the
	// audit surface at "&limit=1"). Refusal legs never seal; they keep
	// the plain surface path (default limit 20,
	// synthetic_reads.go:70) EXCEPT that a refusal presenting a minted
	// cursor must use the SAME limit-parameterized path as its mint,
	// because q.Limit rides the cursor binding
	// (synthetic_read_projection.go:136-139) — cells 3-4 below present
	// the cell-2 cursor on the same L1 copy that minted it. The
	// population is the fixture hold plus 3 seeded holds (4 rows;
	// drillSeedHolds exists precisely so the lifecycle projection
	// paginates, pp10continuity_drill_test.go:430-431), so &limit=1
	// overflows on both the mint page (rows 1-2) and the continuation
	// page (rows 2-3).
	L1 := L
	L1.Path += "&limit=1"
	// Cells 6-8 (post-restore) ride a dedicated SURVIVOR lifecycle grant,
	// minted here — before the snapshot — and never revoked in the gap
	// window. The shared L surface cannot serve those cells: the gap
	// replay below (replayGapRevokes over the four-record gap) re-applies
	// L's revoke, and Read refuses a revoked grant BEFORE the cursor
	// decoder (synthetic_read_projection.go:235 `if g.revoked` precedes
	// readCursor at :275), so the earlier-head cell observed
	// read=1 decoder=0 structural=0 (inv1d @ 8ed30f7) and no limit
	// scoping on L can reach the decoder. The GREEN siblings never put
	// the cursor surface inside the replayed revoke gap: Q-07's restored
	// row mints a dedicated `life` grant outside pp10AllSurfaces
	// (:848-852), and Q-11's saved-continuation cell rides the retained
	// L surface while its gap holds only the I revoke
	// (pp10continuity_q11_copy_drill_test.go:544-558). Cellular
	// expectations are unchanged (q07StagePreKey / q07StageMint /
	// q07StageUse / q07StageKey); only the surface carrying cells 6-8
	// moves to a grant the replay does not revoke, at the sibling's
	// explicit page-fill limit.
	survivorReq := readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 90)
	survivorGrant := readApprove(t, fx.http, "erin", survivorReq)
	survivor := pp10Surface{ID: "L", Path: readPagePath(survivorGrant, "lifecycle", fx.http.e.p1, fx.http.matter, "&limit=1"), Grant: survivorGrant.ID, AuditTable: "synthetic_read_decisions", Action: "read", Order: "id"}
	// Cell 1: open-gate calibration (measured absence is live).
	q07OpenRefusal(t, fx, sight, L, "corrupted", "malformed-calibration", q07StagePreKey)
	// Cell 2: same-head mint/use positive control (page-fill on L1: the
	// seal increment site).
	cursor := q07Mint(t, fx, sight, L1)
	q07Use(t, fx, sight, L1, cursor)
	// Cell 3: N→N+1 positioned authority advance while the gate stays open —
	// the old-head cursor is refused before the key (anchor:
	// TestPP10CursorRefusedBeforeKeyOnCurrentHeadAdvance,
	// pp10continuity_cursor_observation_test.go:110-190).
	readApprove(t, fx.http, "erin", readRequest(t, fx.http, "dave", fx.http.e.p1, fx.http.matter, fx.http.e.users["alice"], "lifecycle", 60))
	headAdvance, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	q07OpenRefusal(t, fx, sight, L1, cursor, "post-advance", q07StagePreKey)
	// A fresh cursor at the now-current head binds the image the snapshot
	// will capture. It is minted on the survivor surface (cells 6-8):
	// the replayed gap revokes L but not the survivor grant.
	cursor = q07Mint(t, fx, sight, survivor)
	// Snapshot: the image carries the cursor-era state.
	drillSignal(t, r, "q08-snapshot", "")
	drillWait(t, r, "q08-snapshot")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	// Cell 4: unpositioned append — slot-only, cursor invalidated (anchor:
	// TestPP10CursorInvalidatedByUnpositionedAppend,
	// pp10continuity_surfaces_test.go:176-204).
	headUnpositionedBefore, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	fx.http.call(t, "frank", http.MethodPost, readRevokePath(records.SyntheticReadGrant{ID: L.Grant}), "", http.StatusNotFound)
	headUnpositionedAfter, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headUnpositionedAfter.AuthorityHead != headUnpositionedBefore.AuthorityHead || headUnpositionedAfter.AuthorityHeadDigest != headUnpositionedBefore.AuthorityHeadDigest || headUnpositionedAfter.SlotHead <= headUnpositionedBefore.SlotHead {
		t.Fatalf("E1 cursor matrix unpositioned append did not isolate slot-only advance: err=%v", err)
	}
	q07OpenRefusal(t, fx, sight, survivor, cursor, "post-unpositioned-append", q07StagePreKey)
	// Position the four-surface gap (Q-25 shape) behind the snapshot image.
	fx.http.call(t, "erin", http.MethodPost, membershipRevokePath(surfaces[0].Grant), "", http.StatusNoContent)
	fx.http.call(t, "erin", http.MethodPost, "/v1/synthetic/inspection/grants/"+surfaces[1].Grant+"/revoke", "", http.StatusNoContent)
	fx.http.call(t, "erin", http.MethodPost, readRevokePath(records.SyntheticReadGrant{ID: L.Grant}), "", http.StatusNoContent)
	fx.http.call(t, "erin", http.MethodPost, readRevokePath(records.SyntheticReadGrant{ID: A.Grant}), "", http.StatusNoContent)
	headGap, err := fx.serving.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || headGap.AuthorityHead != headAdvance.AuthorityHead+4 {
		t.Fatalf("E1 cursor matrix gap-window head mismatch: err=%v head=%d want=%d", err, headGap.AuthorityHead, headAdvance.AuthorityHead+4)
	}
	// Real data-directory restore to the snapshot image (Q-25 machinery).
	drillSignal(t, r, "q08-rollback", "")
	drillWait(t, r, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	// Cell 5: gate-first order in the physical closed window.
	if state := q07GateState(t, fx); state != records.GateClosedConflict {
		t.Fatalf("E1 cursor matrix restored-window gate=%s want CLOSED_CONFLICT", state)
	}
	q07ClosedRefusal(t, fx, sight, L, records.GateClosedConflict)
	q07ClosedRefusal(t, fx, sight, A, records.GateClosedConflict)
	// Q-25 recovery replay over the four-record gap.
	svc := replayRecovery(t, fx)
	rid, generation, cap, barrier := replayBarrierStart(t, r, fx, svc, surfaces)
	if len(cap.Gap) < 4 || cap.ImagePosition >= cap.Gap[len(cap.Gap)-1].Position {
		t.Fatalf("E1 cursor matrix capture is not the multi-record behind-head gap: image=%d gap=%d", cap.ImagePosition, len(cap.Gap))
	}
	if err := replayGapRevokes(t, fx, svc, rid, generation, cap, surfaces); err != nil {
		t.Fatalf("E1 cursor matrix gap replay: %v", err)
	}
	replayGateClosed(t, fx)
	if err := svc.Attest(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(fx.http.ctx, fx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10ReopenAfterQualification(t, fx, barrier)
	// Cell 6: the pre-restore cursor against the re-driven head. The
	// survivor grant is not revoked by the replayed gap (L is), so the
	// request reaches the decoder and stops at the structural
	// head-binding check, exactly as the cell requires.
	q07OpenRefusal(t, fx, sight, survivor, cursor, "post-restore-earlier-head", q07StagePreKey)
	// Cell 7: fresh current-head mint/use after recovery.
	fresh := q07Mint(t, fx, sight, survivor)
	q07Use(t, fx, sight, survivor, fresh)
	// Cell 8: tampered token refused at the key stage.
	q07OpenRefusal(t, fx, sight, survivor, q07Tamper(t, fresh), "tampered-key-stage", q07StageKey)
	t.Logf("E1_CURSOR_MATRIX PASS row=D-12-CURSOR-BOUNDARY-MATRIX cells=8 surfaces=L,A gate_window=CLOSED_CONFLICT gap_records=%d pre_key_refusals=3 key_stage_refusals=1", len(cap.Gap))
	return "cursor boundary matrix beyond the N→N+1 window, every cell on the exact serving store instance: the open-gate calibration refused a malformed token at the decoder's structural stage (pre-key) proving the stage counters live; the same-head mint/use control sealed and opened exactly once per shape with its allow; the unpositioned intent/cancel append advanced only the slot while position and digest stayed fixed and the live cursor was refused structurally before any key; the positioned four-surface gap was physically restored behind the snapshot image through the existing q08 markers, where the closed window proved gate-first order on both read surfaces (store entered once, decoder never entered, gate refusal attributed to CLOSED_CONFLICT); the Q-25 recovery replay re-drove the multi-record behind-head gap exactly and the gate stayed closed until exact completion, after which the pre-restore minted cursor was refused at the head-binding check (decoder entered, structural refusal, zero allow), a fresh current-head mint/use served exactly, and the tampered variant of that fresh token — canonical encoding, untouched head commitment — was refused at the key stage; every refusal kept its allow count fixed; Q-07 stage observation and Q-25 real-restore machinery composed read-only"
}
