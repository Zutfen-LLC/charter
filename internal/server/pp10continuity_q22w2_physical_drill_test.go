//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0

// Q-22 surviving-clause physical fixture (charter-74 closure wave 2):
// PHYSICAL per-grant restored-copy proof for the Q-22 clauses that remain
// PARTIAL/SURVIVING after the in-process surrogate and the Q22R7
// independent-attestation native leg (scenario/disclosure/baseline/
// readiness/audit.01; ac.01 is covered by that attestation leg and is NOT
// claimed here):
//
//   - gap-disjoint grants retained byte-identical to the checkpoint
//     witness and servable with exact output bound to the exact current
//     authority head (attributable allow decisions);
//   - the gap-named grant invalidated during recovery and refused with
//     the exact sanitized 404 and an attributable grant-bound deny, and
//     the earlier in-image revoked grant refused likewise without its
//     saved allow rows reviving or incrementing;
//   - fresh request+approve on every surface producing distinct new
//     identities serving exact output;
//   - pre-recovery (pre-dump) saved continuations refused at the
//     cursor head-binding structural check (decoder entered, pre-key)
//     with durable cursor-reason denies;
//   - set digests: the retained/invalidated/revoked grant SETS are
//     enumerated over ALL grant rows (full per-grant census, D-03 pattern)
//     and hashed independently; the attestation's RetainedDigest /
//     InvalidatedDigest fields are asserted to be the product's
//     digest(nil) placeholders (internal/recovery/recovery.go Attest —
//     both fields are digest(nil) by construction), disclosed as such,
//     never presented as set-digest bindings;
//   - audit-gap identity: fence and attestation bind the exact gap
//     bounds, gap kinds [approve, revoke] at consecutive positions, the
//     approve producer shape (A11 bind-before-intent: top-level binding
//     is the exact omitted grant id), the revoke applied identity, and
//     the recomputed AuditGapDigest over the gap record digests;
//   - source decisions not imported: full decision-table census
//     byte-identical across dump/checkpoint/post-replacement/
//     post-recovery phases (D-04 pattern), replacement-destroyed
//     gap-window decision ids and grant row absent, named gap-window
//     revoke decision neither re-imported nor fabricated.
//
// Machinery reused read-only from the GREEN siblings: the Q-11 physical
// copy composition (pp10continuity_q11_copy_drill_test.go) and its
// custody helpers (pp10continuity_q06_q11_custody_test.go), the E1
// full-census / non-import-census patterns and the post-no-op exact
// revoke (pp10continuity_e1_recovery_rows_test.go: e1DecisionCensus,
// e1RequireDecisionCensusEqual, e1CensusAllGrants,
// e1ReplayExactRevokeAfterNoOp), and the Q-07 cursor stage observation.
// This file adds only q22w2-prefixed helpers and the one drill row
// Q-22-PHYSICAL-RESTORED. No other file is modified.
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
	"github.com/jackc/pgx/v5/pgxpool"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-22-PHYSICAL-RESTORED", drillRowQ22W2PhysicalRestored})
}

// q22w2RegisterCustody registers the custody contract FIRST (before any
// acquisition), mirroring the e1RegisterCustody pattern: a t.Cleanup
// registered first runs last, so it reflects the final failure state and
// survives setup fatals.
func q22w2RegisterCustody(t *testing.T, row string, ownedResources []string) {
	t.Helper()
	t.Cleanup(func() {
		contract := map[string]any{
			"version":         "pp10-q22w2-custody-v1",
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
			t.Errorf("Q22W2 custody contract encoding: %v", err)
			return
		}
		t.Logf("Q22W2_CUSTODY %s", data)
	})
}

// q22w2MintMembershipSurface mints one fresh membership grant surface on
// the witness-accepted selector "M-original" under its own grant id
// (pp10continuity_q06_q11_custody_test.go q06q11GrantRow selector switch).
func q22w2MintMembershipSurface(t *testing.T, fx *pp10ContinuityFixture) pp10Surface {
	t.Helper()
	g := fx.http.grant(t, fx.http.propose(t))
	return pp10Surface{ID: "M-original", Path: membershipReadPath(fx.http.e.p1, g.ID), Grant: g.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}
}

// q22w2Comp carries the exact identities of the composed physical-copy
// recovery for the Q-22 assertions.
type q22w2Comp struct {
	source              *pp10ContinuityFixture
	cpy                 *pp10ContinuityFixture
	custody             *q06q11Custody
	cp                  q06q11Checkpoint
	surfaces            []pp10Surface
	retainedM           pp10Surface // gap-disjoint membership grant, never invalidated
	freshM              pp10Surface // gap-disjoint fresh membership control
	readLimit           int
	policyBefore        q11PolicySnapshot
	decisionsDump       []string
	decisionsCheckpoint []string
	gapRead             records.SyntheticReadGrant
	gapRequest          records.SyntheticReadRequest
	gapDecisionIDs      []int64
	svc                 *recovery.Service
	rid                 string
	generation          uint64
	capture             *recovery.Capture
	sourceBarrier       pp10BarrierReceipt
	copyBarrier         pp10BarrierReceipt
	named               q11NamedRevokeDecision
	inspectionRequestID string
	savedAllowM         int
	lifecyclePath       string
	lifecycleCursor     string
	auditPath           string
	auditCursor         string
}

func (c *q22w2Comp) q22w2InvalidationReason(grantID, table string) string {
	var reason string
	if err := c.cpy.http.e.st.DB.QueryRow(c.cpy.http.ctx, `SELECT reason FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_table=$2 AND grant_id=$3 AND recovery_id=$4`, c.cpy.http.e.tenant, table, grantID, c.rid).Scan(&reason); err != nil {
		return "<absent>"
	}
	return reason
}

// q22w2Compose adapts the Q-11 physical-copy composition with the E1
// approve+revoke gap, adding the two captures the E1 composition does not
// expose and Q-22 requires: pre-dump saved L/A continuations (Q-11 shape)
// and the pre-recovery saved membership allow count from the restored
// image.
func q22w2Compose(t *testing.T, r *drillRig) *q22w2Comp {
	t.Helper()
	comp := &q22w2Comp{}
	comp.source = newPP10DrillFixture(t, r, r.lineage)
	source := comp.source
	comp.readLimit = q11ReadPolicyLimit(t, source)
	events := q07InstallGateLog(t)
	src := q07ObserveSource(t, r, source, events)
	comp.surfaces = pp10AllSurfaces(t, source)
	pp10SeedHolds(t, source, 5)
	pp10SeedAudit(t, source, 5)
	membership, inspection, lifecycle, audit := comp.surfaces[0], comp.surfaces[1], comp.surfaces[2], comp.surfaces[3]
	for _, s := range comp.surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	comp.retainedM = q22w2MintMembershipSurface(t, source)
	pp10SurfaceRead(t, source, comp.retainedM, http.StatusOK)
	comp.freshM = q22w2MintMembershipSurface(t, source)
	pp10SurfaceRead(t, source, comp.freshM, http.StatusOK)
	// Pre-restore saved continuations (Q-11:291-297): minted on the source
	// image, carried by the dump into the checkpoint image, bound to the
	// pre-recovery authority head.
	comp.lifecyclePath = readPagePath(records.SyntheticReadGrant{ID: lifecycle.Grant}, "lifecycle", source.http.e.p1, source.http.matter, "&limit=2&state=failed")
	page := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, comp.lifecyclePath, "", http.StatusOK))
	comp.auditPath = readPagePath(records.SyntheticReadGrant{ID: audit.Grant}, "audit", source.http.e.p1, source.http.matter, "&limit=2")
	auditPage := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, comp.auditPath, "", http.StatusOK))
	if page.NextCursor == "" || auditPage.NextCursor == "" {
		t.Fatal("Q22W2 pre-restore cursors missing")
	}
	comp.lifecycleCursor, comp.auditCursor = page.NextCursor, auditPage.NextCursor
	// Earlier-revoked M grant: revoked before the dump, inside the image.
	source.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	comp.policyBefore = q11SnapshotPolicies(t, source)
	comp.decisionsDump = e1DecisionCensus(t, source)
	position, ack := drillMarkers(t, source)
	dumpHead, err := source.serving.Head(source.http.ctx, source.http.e.tenant)
	dumpDigest, dumpRoot := drillCopyMarkers(t, source)
	dumpChain, _ := q07VerifiedChain(t, source)
	if err != nil || position != ack || dumpHead.AuthorityHead != ack || !bytes.Equal(dumpDigest, dumpHead.AuthorityHeadDigest[:]) {
		t.Fatalf("Q22W2 dump checkpoint does not match AC: position=%d acked=%d head=%d err=%v", position, ack, dumpHead.AuthorityHead, err)
	}
	witness := append(append([]pp10Surface(nil), comp.surfaces...), comp.retainedM, comp.freshM)
	dump := q06q11DumpState{head: dumpHead, chain: dumpChain, digest: dumpDigest, root: dumpRoot, witness: q06q11Witness(t, source, witness)}
	drillDump(t, r, source)
	comp.custody = q06q11GuardedCustody(t, r, source, events, src, comp.surfaces, dump)
	comp.cpy = comp.custody.copy
	copyFx := comp.cpy
	for name, pool := range map[string]*pgxpool.Pool{"owner": copyFx.audit, "identity": copyFx.http.identity, "records": copyFx.http.records, "guarded": copyFx.guarded} {
		db, system := q11DatabaseIdentity(t, copyFx, pool)
		if db != comp.custody.copyDB || system != comp.custody.copySystem {
			t.Fatalf("Q22W2 %s pool points outside copy: %s/%s vs %s/%s", name, db, system, comp.custody.copyDB, comp.custody.copySystem)
		}
	}
	t.Logf("Q22W2 database identities source=%s/%s copy=%s/%s", comp.custody.sourceDB, comp.custody.sourceSystem, comp.custody.copyDB, comp.custody.copySystem)
	q06q11ServingPoolBinding(t, comp.cpy, comp.custody.copyDB)
	// Checkpoint census at the restored phase, before any copy-side
	// serving read (E1 round-4 phase placement).
	comp.decisionsCheckpoint = e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "Q22W2 dump-vs-restored", comp.decisionsDump, comp.decisionsCheckpoint)
	comp.cp = q06q11CaptureCheckpoint(t, r, comp.cpy, witness)
	for _, s := range []pp10Surface{inspection, lifecycle, audit, comp.retainedM, comp.freshM} {
		pp10SurfaceRead(t, comp.cpy, s, http.StatusOK)
	}
	// Gap window: a real read approval (destroyed by the replacement)
	// followed by the positioned I revoke.
	comp.gapRequest = readRequest(t, comp.cpy.http, "dave", comp.cpy.http.e.p1, comp.cpy.http.matter, comp.cpy.http.e.users["alice"], "lifecycle", comp.readLimit)
	comp.gapRead = readApprove(t, comp.cpy.http, "erin", comp.gapRequest)
	var approveDecisionID, requestDecisionID int64
	if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id FROM synthetic_read_decisions WHERE tenant_id=$1 AND grant_id=$2 AND action='approve' AND outcome='allow' ORDER BY id DESC LIMIT 1`, comp.cpy.http.e.tenant, comp.gapRead.ID).Scan(&approveDecisionID); err != nil {
		t.Fatalf("Q22W2 gap-window approve decision readback: %v", err)
	}
	if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id FROM synthetic_read_decisions WHERE tenant_id=$1 AND request_id=$2 AND action='request' AND outcome='allow' ORDER BY id DESC LIMIT 1`, comp.cpy.http.e.tenant, comp.gapRequest.ID).Scan(&requestDecisionID); err != nil {
		t.Fatalf("Q22W2 gap-window request decision readback: %v", err)
	}
	comp.gapDecisionIDs = []int64{approveDecisionID, requestDecisionID}
	if err := comp.cpy.http.e.st.DB.QueryRow(comp.cpy.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, comp.cpy.http.e.tenant, inspection.Grant).Scan(&comp.inspectionRequestID); err != nil {
		t.Fatal(err)
	}
	comp.cpy.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(inspection), "", http.StatusNoContent)
	advanced, err := comp.cpy.serving.Head(comp.cpy.http.ctx, comp.cpy.http.e.tenant)
	if err != nil || advanced.AuthorityHead != comp.cp.acked+2 || advanced.GenesisDigest != dumpHead.GenesisDigest || advanced.ActiveLineage != comp.custody.successor.Digest() {
		t.Fatalf("Q22W2 advanced AC identity or position mismatch: err=%v head=%d want=%d", err, advanced.AuthorityHead, comp.cp.acked+2)
	}
	comp.named = q11ReadNamedRevokeDecision(t, comp.cpy, inspection)
	q06q11ReplaceFromCheckpoint(t, r, comp.custody, comp.cp, lifecycle)
	for _, s := range comp.surfaces {
		q06q11ClosedRelease(t, comp.cpy, s, advanced)
	}
	q06q11RequireSourceExcluded(t, source, src, comp.surfaces, comp.custody.successor)
	decisionsPostReplace := e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "Q22W2 post-replacement-vs-checkpoint", comp.decisionsCheckpoint, decisionsPostReplace)
	for _, id := range comp.gapDecisionIDs {
		if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, id); n != 0 {
			t.Fatalf("Q22W2 destroyed gap-window decision id %d reappeared after replacement (rows=%d)", id, n)
		}
	}
	if n := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, comp.cpy.http.e.tenant, comp.gapRead.ID); n != 0 {
		t.Fatalf("Q22W2 destroyed gap-window read grant reappeared (rows=%d)", n)
	}
	// Saved allow rows of the earlier-revoked M grant, counted on the
	// pre-recovery restored image.
	comp.savedAllowM = pp10SurfaceAllows(t, comp.cpy, membership)
	if comp.savedAllowM < 1 {
		t.Fatal("Q22W2 saved allow rows missing from the restored image")
	}
	// Guarded recovery over the stale image.
	comp.svc = replayRecovery(t, comp.cpy)
	comp.rid, comp.generation, err = comp.svc.Admission(comp.cpy.http.ctx, comp.cpy.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := comp.svc.Drain(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, recovery.DrainOptions{OldLineageDigest: comp.cpy.lineage.Digest()}); err == nil {
		t.Fatal("Q22W2 accepted a drain without positive evidence")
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
	if comp.capture.ImagePosition != comp.cp.acked || !bytes.Equal(comp.capture.ImageDigest[:], comp.cp.digest) || comp.capture.BaselineDigest != comp.cp.witness.governing {
		t.Fatal("Q22W2 capture does not bind the exact checkpoint image and baseline digests")
	}
	if len(comp.capture.Gap) != 2 {
		t.Fatalf("Q22W2 capture gap=%d want 2 [approve revoke]", len(comp.capture.Gap))
	}
	// Approve replayed as a bound no-op (A11 producer shape, E1 pattern).
	approveRec := comp.capture.Gap[0]
	if approveRec.Kind != authority.KindApprove {
		t.Fatalf("Q22W2 gap[0] kind=%s want approve", approveRec.Kind)
	}
	var approveTransition authority.TransitionPayload
	if json.Unmarshal(approveRec.Payload, &approveTransition) != nil || approveTransition.Kind != "approve" || approveTransition.GrantTable != "synthetic_read_grants" || approveTransition.GrantID != comp.gapRead.ID {
		t.Fatalf("Q22W2 approval gap producer shape mismatch: top-level binding must be the exact omitted grant id (bind-before-intent, synthetic_read_authority.go:196-200 + synthetic_transition.go:188-189)")
	}
	var approveApplied map[string]json.RawMessage
	if json.Unmarshal(approveTransition.Applied, &approveApplied) != nil {
		t.Fatal("Q22W2 approval gap applied-state unavailable")
	}
	if raw, ok := approveApplied["owner_id"]; !ok || string(raw) == "" || string(raw) == "null" {
		t.Fatal("Q22W2 approval gap applied owner binding missing")
	}
	if raw, ok := approveApplied["approved_at"]; !ok || string(raw) == "" || string(raw) == "null" {
		t.Fatal("Q22W2 approval gap applied approval instant missing")
	}
	beforeDigest, err := records.GoverningDigest(comp.cpy.http.ctx, comp.cpy.http.e.st.DB, comp.cpy.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	affected, err := json.Marshal(recovery.NoOpSource{SourcePosition: approveRec.Position, SourceDigest: approveRec.Digest, GrantTable: "synthetic_read_grants", GrantID: comp.gapRead.ID})
	if err != nil {
		t.Fatal(err)
	}
	approveStep := recovery.StepPlan{ID: "q22w2-omitted-approval", Index: 0, Operation: "no_op", BeforeDigest: beforeDigest, AfterDigest: beforeDigest, Affected: affected, Rationale: "omitted_approval"}
	if err := comp.svc.Step(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, approveStep); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, comp.cpy, comp.rid, comp.generation, comp.capture.FenceID, approveStep, true, true)
	revokeRec := comp.capture.Gap[1]
	if revokeRec.Kind != authority.KindRevoke || revokeRec.Position != comp.cp.acked+2 {
		t.Fatalf("Q22W2 revoke gap record mismatch: kind=%s position=%d", revokeRec.Kind, revokeRec.Position)
	}
	revokeStep := e1ReplayExactRevokeAfterNoOp(t, comp.cpy, revokeRec, "q22w2-copy-revoke", approveStep.ID, 1, comp.capture.ImagePosition)
	if err := comp.svc.Step(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, revokeStep); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, comp.cpy, comp.rid, comp.generation, comp.capture.FenceID, revokeStep, true, true)
	invalidationsBefore := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant)
	if err := comp.svc.Invalidate(comp.cpy.http.ctx, comp.cpy.http.e.tenant, comp.rid, comp.capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: inspection.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	if delta := pp10Count(t, comp.cpy, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, comp.cpy.http.e.tenant) - invalidationsBefore; delta != 1 {
		t.Fatalf("Q22W2 gap-touched invalidation delta=%d", delta)
	}
	if reason := comp.q22w2InvalidationReason(inspection.Grant, "synthetic_inspection_requests"); reason != "gap_touched" {
		t.Fatalf("Q22W2 gap_touched claim was not honored verbatim: reason=%q", reason)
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
	decisionsPostRecovery := e1DecisionCensus(t, comp.cpy)
	e1RequireDecisionCensusEqual(t, "Q22W2 post-recovery-vs-checkpoint", comp.decisionsCheckpoint, decisionsPostRecovery)
	return comp
}

// q22w2ExpectedGrantCensus is the full expected per-grant census at the
// post-recovery instant (before any fresh mint): original M revoked
// in-image, I replayed+gap-touched, L/A/freshM/retainedM retained.
func q22w2ExpectedGrantCensus(comp *q22w2Comp) map[string]map[string]e1GrantState {
	return map[string]map[string]e1GrantState{
		"synthetic_membership_grants": {
			comp.surfaces[0].Grant: {true, false},
			comp.retainedM.Grant:   {false, false},
			comp.freshM.Grant:      {false, false},
		},
		"synthetic_inspection_requests": {
			comp.surfaces[1].Grant: {true, true},
		},
		"synthetic_read_grants": {
			comp.surfaces[2].Grant: {false, false},
			comp.surfaces[3].Grant: {false, false},
		},
	}
}

// q22w2SetDigests enumerates ALL grant rows (the e1 census queries),
// classifies the retained/invalidated/revoked sets, hashes each sorted
// set independently, and asserts the attestation's RetainedDigest and
// InvalidatedDigest are the product digest(nil) placeholders
// (recovery.go Attest), with the independently computed set digests
// returned for the receipt — never conflated with the placeholder fields.
func q22w2SetDigests(t *testing.T, comp *q22w2Comp) (retainedDigest, invalidatedDigest, revokedDigest string, retainedCount, invalidatedCount, revokedCount int) {
	t.Helper()
	fx := comp.cpy
	queries := map[string]string{
		"synthetic_membership_grants":   `SELECT id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_membership_grants' AND i.grant_id=g.id) FROM synthetic_membership_grants g WHERE g.tenant_id=$1 ORDER BY id`,
		"synthetic_inspection_requests": `SELECT grant_id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_inspection_requests' AND i.grant_id=g.grant_id) FROM synthetic_inspection_requests g WHERE g.tenant_id=$1 AND grant_id IS NOT NULL ORDER BY id`,
		"synthetic_read_grants":         `SELECT id::text, revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_table='synthetic_read_grants' AND i.grant_id=g.id) FROM synthetic_read_grants g WHERE g.tenant_id=$1 ORDER BY id`,
	}
	var retainedLines, invalidatedLines, revokedLines []string
	for table, query := range queries {
		rows, err := fx.http.e.st.DB.Query(fx.http.ctx, query, fx.http.e.tenant)
		if err != nil {
			t.Fatalf("Q22W2 set census %s: %v", table, err)
		}
		for rows.Next() {
			var id string
			var revoked, invalidated bool
			if err := rows.Scan(&id, &revoked, &invalidated); err != nil {
				t.Fatal(err)
			}
			line := fmt.Sprintf("%s|%s|revoked=%t|invalidated=%t", table, id, revoked, invalidated)
			if !revoked && !invalidated {
				retainedLines = append(retainedLines, line)
			}
			if invalidated {
				invalidatedLines = append(invalidatedLines, line)
			}
			if revoked {
				revokedLines = append(revokedLines, line)
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		rows.Close()
	}
	hashSet := func(lines []string) string {
		sort.Strings(lines)
		h := sha256.New()
		for _, l := range lines {
			h.Write([]byte(l))
			h.Write([]byte("\n"))
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	retainedDigest, invalidatedDigest, revokedDigest = hashSet(retainedLines), hashSet(invalidatedLines), hashSet(revokedLines)
	retainedCount, invalidatedCount, revokedCount = len(retainedLines), len(invalidatedLines), len(revokedLines)
	if retainedCount != 4 || invalidatedCount != 1 || revokedCount != 2 {
		t.Fatalf("Q22W2 set census counts retained=%d invalidated=%d revoked=%d want 4/1/2", retainedCount, invalidatedCount, revokedCount)
	}
	// Attestation placeholder fields: exactly digest(nil) by product
	// construction (recovery.go Attest); asserted here so a future
	// product change to real set bindings fails this row loudly and
	// forces re-adjudication instead of silent reinterpretation.
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	emptyDigest := authority.Digest(sha256.Sum256(nil))
	found := 0
	for i := range chain {
		rec := chain[i]
		if rec.Kind != authority.KindRecoveryAttestation {
			continue
		}
		var p authority.RecoveryAttestationPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == comp.rid {
			found++
			if p.RetainedDigest != emptyDigest || p.InvalidatedDigest != emptyDigest {
				t.Fatalf("Q22W2 attestation set-digest fields are no longer the digest(nil) placeholders (retained=%s invalidated=%s); re-adjudicate set-digest binding", p.RetainedDigest, p.InvalidatedDigest)
			}
		}
	}
	if found != 1 {
		t.Fatalf("Q22W2 attestation records for recovery=%d want 1", found)
	}
	return retainedDigest, invalidatedDigest, revokedDigest, retainedCount, invalidatedCount, revokedCount
}

// q22w2RequireAuditGapIdentity binds the fence and attestation to the
// exact authenticated gap: bounds, consecutive positions, kinds, the
// approve producer shape, the revoke applied identity, and the
// recomputed AuditGapDigest.
func q22w2RequireAuditGapIdentity(t *testing.T, comp *q22w2Comp) {
	t.Helper()
	fx := comp.cpy
	if len(comp.capture.Gap) != 2 || comp.capture.Gap[0].Kind != authority.KindApprove || comp.capture.Gap[1].Kind != authority.KindRevoke ||
		comp.capture.Gap[0].Position != comp.cp.acked+1 || comp.capture.Gap[1].Position != comp.cp.acked+2 {
		t.Fatalf("Q22W2 audit-gap identity mismatch: gap=%+v", comp.capture.Gap)
	}
	var approveTransition authority.TransitionPayload
	if json.Unmarshal(comp.capture.Gap[0].Payload, &approveTransition) != nil || approveTransition.Kind != "approve" ||
		approveTransition.GrantTable != "synthetic_read_grants" || approveTransition.GrantID != comp.gapRead.ID {
		t.Fatalf("Q22W2 audit-gap approve identity mismatch: %+v", approveTransition)
	}
	var revokeTransition authority.TransitionPayload
	if json.Unmarshal(comp.capture.Gap[1].Payload, &revokeTransition) != nil || revokeTransition.Kind != "revoke" ||
		revokeTransition.GrantTable != "synthetic_inspection_requests" || revokeTransition.GrantID != comp.inspectionRequestID {
		t.Fatalf("Q22W2 audit-gap revoke identity mismatch: %+v", revokeTransition)
	}
	var applied struct {
		GrantID   string  `json:"grant_id"`
		RevokedAt float64 `json:"revoked_at"`
	}
	if json.Unmarshal(revokeTransition.Applied, &applied) != nil || applied.RevokedAt == 0 || (applied.GrantID != "" && applied.GrantID != comp.surfaces[1].Grant) {
		t.Fatalf("Q22W2 audit-gap revoke applied identity mismatch: %+v", applied)
	}
	var gapBytes []byte
	for _, rec := range comp.capture.Gap {
		gapBytes = append(gapBytes, rec.Digest[:]...)
	}
	wantGapDigest := authority.Digest(sha256.Sum256(gapBytes))
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var fenceCount, attCount int
	for i := range chain {
		rec := chain[i]
		switch rec.Kind {
		case authority.KindRecoveryFence:
			var p authority.RecoveryFencePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == comp.rid {
				fenceCount++
				if p.GapFrom != comp.cp.acked+1 || p.GapTo != comp.cp.acked+2 || p.ImagePosition != comp.cp.acked {
					t.Fatalf("Q22W2 fence gap bounds mismatch: %+v", p)
				}
			}
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == comp.rid {
				attCount++
				if p.GapFrom != comp.cp.acked+1 || p.GapTo != comp.cp.acked+2 || p.AuditGapDigest != wantGapDigest {
					t.Fatalf("Q22W2 attestation gap identity/digest mismatch: %+v want_gap=%s", p, wantGapDigest)
				}
			}
		}
	}
	if fenceCount != 1 || attCount != 1 {
		t.Fatalf("Q22W2 fence=%d attestation=%d want 1/1", fenceCount, attCount)
	}
}

// drillRowQ22W2PhysicalRestored is the Q-22 surviving-clause physical
// per-grant restored-copy row. ac.01 is not claimed (covered by the
// Q22R7 attestation leg); every other Q-22 clause is asserted on the
// recovered physical copy below.
func drillRowQ22W2PhysicalRestored(t *testing.T, r *drillRig) string {
	q22w2RegisterCustody(t, "Q-22-PHYSICAL-RESTORED", []string{
		"pp10 drill fixture schema and logins on pgA/pgB (harness-owned pools; the controller disposes the run's volumes by identity)",
		"guarded recovery peer login (charter_syn_rcv_* member of charter_synthetic_recovery)",
		"fresh custody-file lineage K2 (0600, outside both stores) minted by the composed Q-07 custody sequence",
		"copy-side recovery control slot completed and cleared by this row's own guarded recovery",
	})
	comp := q22w2Compose(t, r)
	fx := comp.cpy
	f := fx.http
	membership, inspection, lifecycle, audit := comp.surfaces[0], comp.surfaces[1], comp.surfaces[2], comp.surfaces[3]

	// Post-recovery instant, before any serving leg: full per-grant
	// census, independently computed set digests, audit-gap identity,
	// and the full decision non-import census re-asserted.
	e1CensusAllGrants(t, fx, q22w2ExpectedGrantCensus(comp))
	retainedSetDigest, invalidatedSetDigest, revokedSetDigest, retainedCount, invalidatedCount, revokedCount := q22w2SetDigests(t, comp)
	q22w2RequireAuditGapIdentity(t, comp)
	e1RequireDecisionCensusEqual(t, "Q22W2 dump-vs-checkpoint", comp.decisionsDump, comp.decisionsCheckpoint)
	for _, id := range comp.gapDecisionIDs {
		if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_decisions WHERE tenant_id=$1 AND id=$2`, f.e.tenant, id); n != 0 {
			t.Fatalf("Q22W2 destroyed gap-window decision id %d reappeared after recovery (rows=%d)", id, n)
		}
	}
	if n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, f.e.tenant, comp.gapRead.ID); n != 0 {
		t.Fatalf("Q22W2 destroyed gap-window read grant reappeared after recovery (rows=%d)", n)
	}
	q11RequireNamedDecisionAbsent(t, fx, inspection, comp.named)
	if reason := comp.q22w2InvalidationReason(inspection.Grant, "synthetic_inspection_requests"); reason != "gap_touched" {
		t.Fatalf("Q22W2 gap_touched invalidation reason drifted: %q", reason)
	}
	// Independent governing digest equals the product digest at this
	// instant (q22Canonical, the Q22R7 census framing).
	canonical := q22Canonical(t, fx)
	prod, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant)
	if err != nil || canonical != prod {
		t.Fatalf("Q22W2 independent canonical governing digest mismatch: err=%v equal=%t", err, canonical == prod)
	}
	q11RequirePoliciesUnchanged(t, fx, comp.policyBefore)
	if got := q11ReadPolicyLimit(t, fx); got != comp.readLimit {
		t.Fatalf("Q22W2 configured policy limit drift: got=%d want=%d", got, comp.readLimit)
	}

	// Earlier revoked M grant (revoked inside the image): exact 404,
	// attributable deny, saved allow rows unchanged.
	q11RequireDecision(t, fx, membership.AuditTable, membership.Order, "alice", "use", "deny", "revoked", nil, nil, func() {
		body := f.call(t, "alice", http.MethodGet, membership.Path, "", http.StatusNotFound)
		if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q22W2 earlier revoked M refusal not the exact sanitized body: %q", body)
		}
	})
	if got := pp10SurfaceAllows(t, fx, membership); got != comp.savedAllowM {
		t.Fatalf("Q22W2 saved allow rows for the revoked M grant changed after refusal: saved=%d got=%d", comp.savedAllowM, got)
	}
	// Gap-named I grant: exact 404, grant-bound durable deny.
	q11RequireDecision(t, fx, inspection.AuditTable, inspection.Order, "alice", "use", "deny", "grant_revoked", &comp.inspectionRequestID, &inspection.Grant, func() {
		body := f.call(t, "alice", http.MethodGet, inspection.Path, "", http.StatusNotFound)
		if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q22W2 gap-named I refusal not the exact sanitized body: %q", body)
		}
	})
	// Retained gap-disjoint grants: governing rows byte-identical to the
	// checkpoint witness, exactly one restored approval each, servable
	// with exact output under an attributable allow decision.
	retained := []pp10Surface{lifecycle, audit, comp.freshM, comp.retainedM}
	q11RequireRetainedRows(t, fx, retained, comp.cp)
	for _, s := range retained {
		var revoked, invalidated bool
		table := "synthetic_read_grants"
		if s.ID == "M" || s.ID == "M-original" {
			table = "synthetic_membership_grants"
		}
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_id=$2) FROM `+table+` WHERE tenant_id=$1 AND id=$2`, f.e.tenant, s.Grant).Scan(&revoked, &invalidated); err != nil || revoked || invalidated {
			t.Fatalf("Q22W2 retained %s grant changed governing state: revoked=%t invalidated=%t err=%v", s.ID, revoked, invalidated, err)
		}
		approvals := pp10Count(t, fx, `SELECT count(*) FROM `+s.AuditTable+` WHERE tenant_id=$1 AND grant_id=$2 AND action='approve' AND outcome='allow'`, f.e.tenant, s.Grant)
		if approvals != 1 {
			t.Fatalf("Q22W2 retained %s grant lacks its restored approval ancestry: %d", s.ID, approvals)
		}
		var requestID string
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT request_id::text FROM `+table+` WHERE tenant_id=$1 AND id=$2`, f.e.tenant, s.Grant).Scan(&requestID); err != nil {
			t.Fatalf("Q22W2 retained %s grant request ancestry: %v", s.ID, err)
		}
		rr, gg := requestID, s.Grant
		q11RequireDecision(t, fx, s.AuditTable, s.Order, "alice", s.Action, "allow", "", &rr, &gg, func() { pp10SurfaceRead(t, fx, s, http.StatusOK) })
	}
	// Pre-recovery saved continuations refused at the head-binding
	// structural check (decoder entered, pre-key), with durable
	// cursor-reason denies and zero allow delta (q07OpenRefusal).
	copySight := comp.custody.cpySight
	for _, item := range []struct {
		s      pp10Surface
		path   string
		cursor string
	}{{lifecycle, comp.lifecyclePath, comp.lifecycleCursor}, {audit, comp.auditPath, comp.auditCursor}} {
		cursorSurface := item.s
		cursorSurface.Path = item.path
		q11RequireDecision(t, fx, item.s.AuditTable, item.s.Order, "alice", "read", "deny", "cursor", nil, nil, func() {
			q07OpenRefusal(t, fx, copySight, cursorSurface, item.cursor, "q22w2-saved-continuation", q07StagePreKey)
		})
	}
	// Fresh request+approve with distinct identities on every surface.
	var request records.SyntheticMembershipRequest
	q11RequireDecision(t, fx, membership.AuditTable, membership.Order, "carol", "request", "allow", "", &request.ID, nil, func() { request = f.propose(t) })
	var fresh records.SyntheticMembershipGrant
	q11RequireDecision(t, fx, membership.AuditTable, membership.Order, "erin", "approve", "allow", "", &request.ID, &fresh.ID, func() { fresh = f.grant(t, request) })
	if fresh.ID == "" || fresh.ID == membership.Grant || fresh.ID == comp.freshM.Grant || fresh.ID == comp.retainedM.Grant {
		t.Fatalf("Q22W2 fresh membership grant identity not distinct: %q", fresh.ID)
	}
	q11RequireDecision(t, fx, membership.AuditTable, membership.Order, "alice", "use", "allow", "", &request.ID, &fresh.ID, func() {
		body := f.call(t, "alice", http.MethodGet, membershipReadPath(f.e.p1, fresh.ID), "", http.StatusOK)
		if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
			t.Fatalf("Q22W2 unexpected fresh membership output %q", body)
		}
	})
	var holdID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT hold_id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, f.e.tenant, inspection.Grant).Scan(&holdID); err != nil {
		t.Fatal(err)
	}
	var ir records.SyntheticRequestResult
	q11RequireDecision(t, fx, inspection.AuditTable, inspection.Order, "dave", "request", "allow", "", &ir.ID, nil, func() {
		ir = decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"surface qualification"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, holdID, f.e.users["alice"]), 201))
	})
	var ig records.SyntheticGrant
	q11RequireDecision(t, fx, inspection.AuditTable, inspection.Order, "erin", "approve", "allow", "", &ir.ID, &ig.ID, func() {
		ig = decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	})
	if ig.ID == "" || ig.ID == inspection.Grant {
		t.Fatal("Q22W2 fresh inspection grant identity not distinct")
	}
	freshInspection := inspection
	freshInspection.Grant = ig.ID
	freshInspection.Path = "/v1/synthetic/inspection/grants/" + ig.ID + "/events"
	q11RequireDecision(t, fx, inspection.AuditTable, inspection.Order, "alice", "use", "allow", "", &ir.ID, &ig.ID, func() { pp10SurfaceRead(t, fx, freshInspection, http.StatusOK) })
	var freshLifecycleLifetime int
	for _, old := range []pp10Surface{lifecycle, audit} {
		projection := "lifecycle"
		if old.ID == "A" {
			projection = "audit"
		}
		var rr records.SyntheticReadRequest
		q11RequireDecision(t, fx, old.AuditTable, old.Order, "dave", "request", "allow", "", &rr.ID, nil, func() {
			rr = readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, comp.readLimit)
		})
		var rg records.SyntheticReadGrant
		q11RequireDecision(t, fx, old.AuditTable, old.Order, "erin", "approve", "allow", "", &rr.ID, &rg.ID, func() { rg = readApprove(t, f, "erin", rr) })
		if rg.ID == "" || rg.ID == comp.gapRead.ID {
			t.Fatalf("Q22W2 %s fresh grant identity not distinct", old.ID)
		}
		for _, prior := range retained {
			if rg.ID == prior.Grant {
				t.Fatalf("Q22W2 %s fresh grant reused a retained identity", old.ID)
			}
		}
		if old.ID == "L" {
			if err := f.e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, f.e.tenant, rg.ID).Scan(&freshLifecycleLifetime); err != nil || freshLifecycleLifetime != comp.readLimit {
				t.Fatalf("Q22W2 fresh lifecycle grant lifetime=%d want configured %d: err=%v", freshLifecycleLifetime, comp.readLimit, err)
			}
		}
		s := old
		s.Grant = rg.ID
		s.Path = readPagePath(rg, projection, f.e.p1, f.matter, "")
		q11RequireDecision(t, fx, s.AuditTable, s.Order, "alice", "read", "allow", "", &rr.ID, &rg.ID, func() { pp10SurfaceRead(t, fx, s, http.StatusOK) })
	}
	q06q11RequireSourceExcluded(t, comp.source, comp.custody.srcSight, comp.surfaces, comp.custody.successor)

	drillWriteDecisionReceipt(t, r, "Q-22-PHYSICAL-RESTORED", map[string]any{
		"checkpoint_membership_audit":   comp.decisionsCheckpoint[0],
		"checkpoint_inspection_audit":   comp.decisionsCheckpoint[1],
		"checkpoint_read_decisions":     comp.decisionsCheckpoint[2],
		"named_revoke_absent":           true,
		"gap_decision_ids_destroyed":    comp.gapDecisionIDs,
		"gap_kinds":                     []string{string(comp.capture.Gap[0].Kind), string(comp.capture.Gap[1].Kind)},
		"gap_from":                      comp.cp.acked + 1,
		"gap_to":                        comp.cp.acked + 2,
		"retained_set_count":            retainedCount,
		"invalidated_set_count":         invalidatedCount,
		"revoked_set_count":             revokedCount,
		"retained_set_digest":           retainedSetDigest,
		"invalidated_set_digest":        invalidatedSetDigest,
		"revoked_set_digest":            revokedSetDigest,
		"attestation_set_digest_fields": "digest(nil) placeholders asserted (recovery.go Attest); set digests above are the independent census hashes",
		"saved_allow_m":                 comp.savedAllowM,
		"cursors_refused_prekey":        []string{"lifecycle", "audit"},
		"fresh_surfaces":                []string{"M", "I", "L", "A"},
	})
	t.Logf("Q22W2_PHYSICAL_RESTORED PASS row=Q-22-PHYSICAL-RESTORED retained=%d invalidated=%d revoked=%d gap=approve,revoke cursors_prekey=2 fresh_surfaces=4 census_tables=3 phases=4", retainedCount, invalidatedCount, revokedCount)
	return fmt.Sprintf("physical per-grant restored-copy proof on the recovered sole serving image: gap-disjoint L/A and both retained membership grants byte-identical to the checkpoint witness and servable with exact output under attributable head-bound allows; the gap-named inspection grant replayed, gap_touched-invalidated and refused with the exact sanitized 404 plus a grant-bound grant_revoked deny, and the earlier in-image revoked membership grant refused likewise with its %d saved allow rows unchanged; pre-recovery L/A continuations refused at the cursor head-binding structural check (decoder entered, pre-key) with durable cursor denies; fresh M/I/L/A request+approve minted distinct identities serving exact output (fresh lifecycle lifetime exactly the configured %d); full per-grant census over all grant rows (retained=%d invalidated=%d revoked=%d) with independently hashed set digests, the attestation retained/invalidated digest fields asserted as the product digest(nil) placeholders and disclosed as such; audit-gap identity bound at consecutive positions %d-%d as [approve,revoke] with the A11 producer shape, exact revoke applied identity and recomputed audit-gap digest in fence and attestation; full decision census byte-identical across dump/checkpoint/post-replacement/post-recovery with destroyed gap-window decision ids and grant row absent and the named revoke decision neither re-imported nor fabricated; organization policy unchanged at the configured limit; source excluded through readmission; ac.01 not claimed (covered by the Q22R7 attestation leg)", comp.savedAllowM, comp.readLimit, retainedCount, invalidatedCount, revokedCount, comp.cp.acked+1, comp.cp.acked+2)
}
