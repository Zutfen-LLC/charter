//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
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
	}{"Q-11-PHYSICAL-COPY", pp10Q11PhysicalCopy})
}

// q11DatabaseIdentity reads the actual connection rather than trusting the DSN.
func q11DatabaseIdentity(t *testing.T, fx *pp10ContinuityFixture, pool *pgxpool.Pool) (string, string) {
	t.Helper()
	var db, system string
	if err := pool.QueryRow(fx.http.ctx, `SELECT current_database(), system_identifier::text FROM pg_control_system()`).Scan(&db, &system); err != nil {
		t.Fatalf("Q-11 pool identity: %v", err)
	}
	return db, system
}

// q11RequireDecision brackets one operation and proves its single new
// durable decision row, binding the exact actor, action, outcome and
// reason. Allow rows must additionally carry the exact subject (request and
// grant identity — the release audit's own binding) and, through the D-13
// trigger, the exact acknowledged authority tuple the release was
// authorized under. Deny rows carry no subject on the membership and read
// families by the designed non-disclosure constraints; an inspection deny
// binds the grant it refused. Subject arguments are pointers so an
// operation that mints the subject (request/approve) can be bracketed: nil
// expects NULL, otherwise the pointed-to value is compared after the
// operation runs.
func q11RequireDecision(t *testing.T, fx *pp10ContinuityFixture, table, order, actor, action, outcome, reason string, request, grant *string, operation func()) {
	t.Helper()
	tenant := fx.http.e.tenant
	user := fx.http.e.users[actor]
	reasonColumn := "reason"
	if table == "synthetic_inspection_audit" || table == "synthetic_read_decisions" {
		reasonColumn = "reason_class"
	}
	scope := "SELECT count(*) FROM " + table + " WHERE tenant_id=$1 AND actor_id=$2 AND action=$3 AND outcome=$4"
	args := []any{tenant, user, action, outcome}
	if reason != "" {
		scope += " AND " + reasonColumn + "=$5"
		args = append(args, reason)
	}
	// The D-13 trigger stamps each allow row with the acknowledged
	// authority tuple at the moment the row is written. A transition
	// (approve) writes its decision row inside Phase 1 — before its own
	// authority append and before the Phase-3 acknowledgment — so the
	// stamped tuple is the pre-transition one; a non-appending operation
	// (use/read/request) leaves the acknowledged tuple unchanged. Capturing
	// the expected tuple before the operation is correct for both and
	// keeps the check's strength: the row must bind exactly the tuple that
	// was acknowledged when the decision was made.
	var wantHead authority.HeadInfo
	if outcome == "allow" {
		h, err := fx.serving.Head(fx.http.ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		wantHead = h
	}
	before := pp10Count(t, fx, scope, args...)
	operation()
	if after := pp10Count(t, fx, scope, args...); after != before+1 {
		t.Fatalf("Q-11 %s %s/%s decision delta=%d want=1 (reason=%s)", table, action, outcome, after-before, reason)
	}
	query := "SELECT coalesce(" + reasonColumn + "::text,''),coalesce(request_id::text,''),coalesce(grant_id::text,''),authority_position,authority_digest FROM " + table + " WHERE tenant_id=$1 AND actor_id=$2 AND action=$3 AND outcome=$4 ORDER BY " + order + " DESC LIMIT 1"
	var gotReason, gotRequest, gotGrant string
	var gotPosition *int64
	var gotDigest []byte
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, tenant, user, action, outcome).Scan(&gotReason, &gotRequest, &gotGrant, &gotPosition, &gotDigest); err != nil {
		t.Fatalf("Q-11 %s %s decision readback: %v", table, action, err)
	}
	wantRequest, wantGrant := "", ""
	if request != nil {
		wantRequest = *request
	}
	if grant != nil {
		wantGrant = *grant
	}
	if gotReason != reason || gotRequest != wantRequest || gotGrant != wantGrant {
		t.Fatalf("Q-11 %s %s decision subject binding: reason=%s request=%s grant=%s (want %s/%s/%s)", table, action, gotReason, gotRequest, gotGrant, reason, wantRequest, wantGrant)
	}
	if outcome == "allow" {
		if gotPosition == nil || *gotPosition != int64(wantHead.AuthorityHead) || !bytes.Equal(gotDigest, wantHead.AuthorityHeadDigest[:]) {
			t.Fatalf("Q-11 %s %s allow does not bind the exact acknowledged authority tuple: position=%v digest_match=%t", table, action, gotPosition, bytes.Equal(gotDigest, wantHead.AuthorityHeadDigest[:]))
		}
	}
}

// q11PolicySnapshot serializes the organization-owned policy rows governing
// the exercised scope, in deterministic order, for a before/after equality
// check across the recovery. The rows are organization input; this row never
// edits, defaults or overrides them.
type q11PolicySnapshot struct {
	read, membership, inspection string
}

func q11SnapshotPolicies(t *testing.T, fx *pp10ContinuityFixture) q11PolicySnapshot {
	t.Helper()
	s := q11PolicySnapshot{}
	q := func(query string) string {
		var v string
		if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, query, fx.http.e.tenant).Scan(&v); err != nil {
			t.Fatalf("Q-11 policy snapshot: %v", err)
		}
		return v
	}
	s.read = q(`SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.project_id, p.matter_id),'[]'::jsonb)::text FROM synthetic_read_policies p WHERE p.tenant_id=$1`)
	s.membership = q(`SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.project_id, p.matter_id),'[]'::jsonb)::text FROM synthetic_membership_policies p WHERE p.tenant_id=$1`)
	s.inspection = q(`SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.matter_id, p.revision),'[]'::jsonb)::text FROM synthetic_inspection_policy_revisions p WHERE p.tenant_id=$1`)
	return s
}

func q11RequirePoliciesUnchanged(t *testing.T, fx *pp10ContinuityFixture, before q11PolicySnapshot) {
	t.Helper()
	after := q11SnapshotPolicies(t, fx)
	if after != before {
		t.Fatalf("Q-11 organization policy state changed across the recovery: read_equal=%t membership_equal=%t inspection_equal=%t", after.read == before.read, after.membership == before.membership, after.inspection == before.inspection)
	}
}

// q11ReadPolicyLimit reads the organization's configured maximum read
// lifetime for the exercised scope from the same durable policy row the
// release path loads, so the policy-bound control adapts to the configured
// value instead of hard-coding a customer choice.
func q11ReadPolicyLimit(t *testing.T, fx *pp10ContinuityFixture) int {
	t.Helper()
	var limit int
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT s.max_seconds FROM synthetic_read_policies s WHERE s.tenant_id=$1 AND s.project_id=$2 AND s.matter_id=$3`, fx.http.e.tenant, fx.http.e.p1, fx.http.matter).Scan(&limit); err != nil || limit < 1 {
		t.Fatalf("Q-11 configured read policy limit unavailable: err=%v limit=%d", err, limit)
	}
	return limit
}

// q11NamedRevokeDecision is the exact identity of the copy's own I-revoke
// decision row — the inspection audit row the sole serving image wrote when
// it appended the gap revocation, destroyed by the logical replacement. The
// recovered copy must not re-import or fabricate it: the replay applies the
// authenticated row state without re-writing that decision.
type q11NamedRevokeDecision struct {
	grant, outcome, selection string
}

func q11ReadNamedRevokeDecision(t *testing.T, fx *pp10ContinuityFixture, inspection pp10Surface) q11NamedRevokeDecision {
	t.Helper()
	var d q11NamedRevokeDecision
	if err := fx.http.e.st.DB.QueryRow(fx.http.ctx, `SELECT coalesce(grant_id::text,''),outcome,coalesce(selection_digest::text,'') FROM synthetic_inspection_audit WHERE tenant_id=$1 AND grant_id=$2 AND action='revoke' ORDER BY audit_id DESC LIMIT 1`, fx.http.e.tenant, inspection.Grant).Scan(&d.grant, &d.outcome, &d.selection); err != nil {
		t.Fatalf("Q-11 named revoke decision readback: %v", err)
	}
	if d.grant != inspection.Grant || d.outcome != "allow" || len(d.selection) == 0 {
		t.Fatalf("Q-11 named revoke decision is not the copy's own allow decision: %+v", d)
	}
	return d
}

func q11RequireNamedDecisionAbsent(t *testing.T, fx *pp10ContinuityFixture, inspection pp10Surface, d q11NamedRevokeDecision) {
	t.Helper()
	n := pp10Count(t, fx, `SELECT count(*) FROM synthetic_inspection_audit WHERE tenant_id=$1 AND grant_id=$2 AND action='revoke' AND outcome=$3 AND selection_digest=$4`, fx.http.e.tenant, inspection.Grant, d.outcome, d.selection)
	if n != 0 {
		t.Fatalf("Q-11 recovered copy re-imported or fabricated the named gap-window revoke decision (rows=%d)", n)
	}
}

// q11RequireAttestationBinding independently recomputes the R7 commitments
// from the copy's own durable state and the authenticated chain, and proves
// the attestation and completion bind the exact admission/fence identity,
// gap bounds, disposition digest, gap digest and post-recovery governing
// digest — not merely a nonzero post digest.
func q11RequireAttestationBinding(t *testing.T, fx *pp10ContinuityFixture, rid string, generation uint64, capture *recovery.Capture) authority.RecoveryCompletePayload {
	t.Helper()
	tenant := fx.http.e.tenant
	head, err := fx.operator.Head(fx.http.ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := fx.operator.Chain(fx.http.ctx, tenant, 0)
	if err != nil || fx.operator.VerifyChain(chain, head) != nil {
		t.Fatalf("Q-11 verify completed recovery chain: %v", err)
	}
	var att *authority.Record
	var attPayload authority.RecoveryAttestationPayload
	var fence *authority.Record
	var fencePayload authority.RecoveryFencePayload
	var complete *authority.RecoveryCompletePayload
	for i := range chain {
		rec := chain[i]
		switch rec.Kind {
		case authority.KindRecoveryFence:
			var p authority.RecoveryFencePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
				x := rec
				fence, fencePayload = &x, p
			}
		case authority.KindRecoveryAttestation:
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
				x := rec
				att, attPayload = &x, p
			}
		case authority.KindRecoveryComplete:
			var p authority.RecoveryCompletePayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
				x := p
				complete = &x
			}
		}
	}
	if fence == nil || att == nil || complete == nil {
		t.Fatal("Q-11 attestation, fence or completion record missing for the exact recovery")
	}
	// Independent recomputation: the gap digest over the gap record digests,
	// the disposition digest over this recovery's replay progress
	// dispositions, and the live post-recovery governing digest.
	var gapDigests, dispositions []byte
	for _, rec := range capture.Gap {
		gapDigests = append(gapDigests, rec.Digest[:]...)
	}
	for _, rec := range chain {
		if rec.Kind != authority.KindReplayProgress {
			continue
		}
		var p authority.ReplayProgressPayload
		if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == rid {
			dispositions = append(dispositions, []byte(p.Disposition)...)
			dispositions = append(dispositions, 0)
		}
	}
	gapDigest := authority.Digest(sha256.Sum256(gapDigests))
	dispositionDigest := authority.Digest(sha256.Sum256(dispositions))
	postGov, err := records.GoverningDigest(fx.http.ctx, fx.http.e.st.DB, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if attPayload.RecoveryID != rid || attPayload.FenceID != capture.FenceID || attPayload.Generation != generation ||
		attPayload.GapFrom != capture.ImagePosition+1 || attPayload.GapTo != capture.ImagePosition+uint64(len(capture.Gap)) ||
		attPayload.DispositionDigest != dispositionDigest || attPayload.AuditGapDigest != gapDigest || attPayload.PostRecoveryDigest != postGov ||
		attPayload.RetainedDigest != authority.Digest(sha256.Sum256(nil)) || attPayload.InvalidatedDigest != authority.Digest(sha256.Sum256(nil)) {
		t.Fatalf("Q-11 attestation does not bind the exact admission/fence, gap, disposition and recomputed post-recovery digests: %+v", attPayload)
	}
	if fencePayload.RecoveryID != rid || fencePayload.FenceID != capture.FenceID || fencePayload.Generation != generation ||
		fencePayload.ImagePosition != capture.ImagePosition || fencePayload.ImageDigest != capture.ImageDigest ||
		fencePayload.BaselineDigest != capture.BaselineDigest || fencePayload.GapFrom != capture.ImagePosition+1 ||
		fencePayload.GapTo != capture.ImagePosition+uint64(len(capture.Gap)) || len(fencePayload.UnresolvedIntents) != 0 {
		t.Fatalf("Q-11 fence does not bind the exact captured image tuple: %+v", fencePayload)
	}
	if complete.Generation != generation || complete.FenceID != capture.FenceID || complete.AttestationPosition != att.Position || complete.AttestationDigest != att.Digest ||
		complete.NewRoot != head.CompletionRoot || complete.NewRoot == authority.ZeroDigest || head.RecoveryActive || head.ControlSlot.Kind != "" {
		t.Fatalf("Q-11 completion does not bind the exact attestation, fence and completion root: %+v", complete)
	}
	return *complete
}

// pp10Q11PhysicalCopy enters guarded recovery from the custody-complete
// Q-06-equivalent stale configuration: the sole serving image (the restored
// copy under the exclusively granted successor lineage) is the supported
// logical restore of its pre-revocation checkpoint, stale against the AC
// head by exactly one positioned I-surface revocation, and the retired
// source stays excluded through the copy's readmission.
func pp10Q11PhysicalCopy(t *testing.T, r *drillRig) string {
	source := newPP10DrillFixture(t, r, r.lineage)
	events := q07InstallGateLog(t)
	src := q07ObserveSource(t, r, source, events)
	surfaces := pp10AllSurfaces(t, source)
	pp10SeedHolds(t, source, 5)
	pp10SeedAudit(t, source, 5)
	membership, inspection, lifecycle, audit := surfaces[0], surfaces[1], surfaces[2], surfaces[3]
	for _, s := range surfaces {
		pp10SurfaceRead(t, source, s, http.StatusOK)
	}
	// Saved results and continuations from the pre-restore image.
	pagePath := readPagePath(records.SyntheticReadGrant{ID: lifecycle.Grant}, "lifecycle", source.http.e.p1, source.http.matter, "&limit=2&state=failed")
	page := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, pagePath, "", http.StatusOK))
	auditPath := readPagePath(records.SyntheticReadGrant{ID: audit.Grant}, "audit", source.http.e.p1, source.http.matter, "&limit=2")
	auditPage := decodeMembership[records.SyntheticReadPage](t, source.http.call(t, "alice", http.MethodGet, auditPath, "", http.StatusOK))
	if page.NextCursor == "" || auditPage.NextCursor == "" {
		t.Fatal("Q-11 pre-restore cursors missing")
	}
	// Organization-owned policy state before recovery (read-only snapshot;
	// the row never edits, defaults or overrides it).
	policyBefore := q11SnapshotPolicies(t, source)
	readLimit := q11ReadPolicyLimit(t, source)
	// The earlier-revoked M-surface grant is revoked before the dump, so it
	// is revoked inside the restored image (the pre-dump denial).
	source.http.call(t, "erin", http.MethodPost, membershipRevokePath(membership.Grant), "", http.StatusNoContent)
	position, ack := drillMarkers(t, source)
	dumpHead, err := source.serving.Head(source.http.ctx, source.http.e.tenant)
	dumpDigest, dumpRoot := drillCopyMarkers(t, source)
	dumpChain, _ := q07VerifiedChain(t, source)
	if err != nil || position != ack || dumpHead.AuthorityHead != ack || !bytes.Equal(dumpDigest, dumpHead.AuthorityHeadDigest[:]) {
		t.Fatalf("Q-11 dump checkpoint does not match AC: position=%d acked=%d head=%d err=%v", position, ack, dumpHead.AuthorityHead, err)
	}
	witnessSurfaces := append([]pp10Surface(nil), surfaces...)
	dump := q06q11DumpState{head: dumpHead, chain: dumpChain, digest: dumpDigest, root: dumpRoot, witness: q06q11Witness(t, source, witnessSurfaces)}
	drillDump(t, r, source)
	// Guarded custody: the restored process over the copy image with a fresh
	// 0600 custody-file lineage, the source retired by a positively drained
	// K1→K2 handoff, and the copy the only serving-capable image.
	custody := q06q11GuardedCustody(t, r, source, events, src, surfaces, dump)
	copyFx, copySight, successor := custody.copy, custody.cpySight, custody.successor
	copyDB, copySystem := custody.copyDB, custody.copySystem
	sourceDB, sourceSystem := custody.sourceDB, custody.sourceSystem
	sourceAuditBefore := source.counts()
	// Exact pool attribution: every pool the recovered copy's runtime and
	// evidence queries use belongs to the copy image.
	for name, pool := range map[string]*pgxpool.Pool{"owner": copyFx.audit, "identity": copyFx.http.identity, "records": copyFx.http.records, "guarded": copyFx.guarded} {
		db, system := q11DatabaseIdentity(t, copyFx, pool)
		if db != copyDB || system != copySystem {
			t.Fatalf("Q-11 %s points outside copy: %s/%s vs %s/%s", name, db, system, copyDB, copySystem)
		}
	}
	t.Logf("Q-11 database identities source=%s/%s copy=%s/%s", sourceDB, sourceSystem, copyDB, copySystem)
	// Positive controls on the qualified sole serving image (I/L/A plus a
	// fresh membership grant, since the row's original M grant is revoked
	// inside the image): the exact projections recovery will re-serve.
	for _, s := range []pp10Surface{inspection, lifecycle, audit} {
		pp10SurfaceRead(t, copyFx, s, http.StatusOK)
	}
	freshControl := copyFx.http.grant(t, copyFx.http.propose(t))
	freshControlSurface := pp10Surface{ID: "M", Path: membershipReadPath(copyFx.http.e.p1, freshControl.ID), Grant: freshControl.ID, AuditTable: "synthetic_membership_audit", Action: "use", Order: "id"}
	pp10SurfaceRead(t, copyFx, freshControlSurface, http.StatusOK)
	// Pre-revocation checkpoint of the sole serving image (the fresh M grant
	// is in-image, gap-disjoint and retained).
	witnessSurfaces = append(witnessSurfaces, freshControlSurface)
	cp := q06q11CaptureCheckpoint(t, r, copyFx, witnessSurfaces)
	// The single positioned I-surface revocation is appended by the copy —
	// the only serving image and the only image authorized to append. The
	// inspection family binds the request-row id of the revoked grant as
	// the record's top-level identity (the exact grant id is bound in the
	// projected after-image), so the expected request identity is read
	// back from the row's own store before the revoke.
	var revokeRequestID string
	if err := copyFx.http.e.st.DB.QueryRow(copyFx.http.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, copyFx.http.e.tenant, inspection.Grant).Scan(&revokeRequestID); err != nil {
		t.Fatal(err)
	}
	copyFx.http.call(t, "erin", http.MethodPost, pp10SurfaceRevokePath(inspection), "", http.StatusNoContent)
	advanced, err := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || advanced.AuthorityHead != cp.acked+1 || advanced.GenesisDigest != dumpHead.GenesisDigest || advanced.ActiveLineage != successor.Digest() {
		t.Fatalf("Q-11 advanced AC identity or position mismatch: err=%v", err)
	}
	revokedChain, revokedHead := q07VerifiedChain(t, source)
	// The full checkpoint prefix is retained exactly: the grant chain plus
	// the row's own fresh-membership control approve at the checkpoint
	// position. Basing the comparison on the checkpoint chain keeps the
	// fresh-M approval out of the revocation gap — the only records
	// examined as revocation candidates are those the copy appended after
	// the pre-revocation checkpoint, which subsumes the grant-chain
	// prefix check.
	if len(revokedChain) < len(cp.chain) || !reflect.DeepEqual(revokedChain[:len(cp.chain)], cp.chain) {
		t.Fatal("Q-11 AC did not retain the captured signed prefix across the revocation")
	}
	revokes := 0
	for _, rec := range revokedChain[len(cp.chain):] {
		if !rec.Kind.IsAuthority() {
			continue
		}
		var transition authority.TransitionPayload
		revokes++
		var applied struct {
			GrantID string `json:"grant_id"`
		}
		if rec.Kind != authority.KindRevoke || rec.Position != cp.acked+1 || json.Unmarshal(rec.Payload, &transition) != nil || transition.Kind != "revoke" || transition.GrantTable != "synthetic_inspection_requests" ||
			transition.GrantID != revokeRequestID || json.Unmarshal(transition.Applied, &applied) != nil || (applied.GrantID != "" && applied.GrantID != inspection.Grant) {
			t.Fatalf("Q-11 positioned I revocation mismatch at position=%d kind=%s", rec.Position, rec.Kind)
		}
	}
	if revokes != 1 || revokedHead.AuthorityHead != cp.acked+1 {
		t.Fatalf("Q-11 positioned revocation count=%d head=%d want=1 at %d", revokes, revokedHead.AuthorityHead, cp.acked+1)
	}
	if cp2, ca2 := drillMarkers(t, copyFx); cp2 != cp.acked+1 || ca2 != cp.acked+1 {
		t.Fatalf("Q-11 copy did not acknowledge its own revocation: position=%d acked=%d", cp2, ca2)
	}
	// The named gap-window decision: the copy's own I-revoke decision row,
	// which the logical replacement below destroys.
	named := q11ReadNamedRevokeDecision(t, copyFx, inspection)
	// The same bound database is positively quiesced and logically replaced
	// from the checkpoint archive; the resumed image is the stale
	// pre-revocation checkpoint — the custody-complete Q-06-equivalent
	// configuration recovery enters from.
	q06q11ReplaceFromCheckpoint(t, r, custody, cp, lifecycle)
	// Q-06-equivalent refusal window: the sole serving image is the stale
	// restored checkpoint versus the AC head beyond with the I revocation.
	staleHead, err := copyFx.serving.Head(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil || staleHead.AuthorityHead != advanced.AuthorityHead || staleHead.AuthorityHeadDigest != advanced.AuthorityHeadDigest {
		t.Fatalf("Q-11 stale window head readback: err=%v", err)
	}
	for _, s := range surfaces {
		q06q11ClosedRelease(t, copyFx, s, staleHead)
	}
	q06q11RequireSourceExcluded(t, source, src, surfaces, successor)
	if after := source.counts(); after != sourceAuditBefore {
		t.Fatalf("Q-11 source audit changed during the stale window: before=%+v after=%+v", sourceAuditBefore, after)
	}
	// Independent exact checkpoint and pre-replay governing-digest readbacks
	// (R2/R3 evidence beyond the successful guard call): the copy's
	// acknowledged tuple and canonical governing rows are still the
	// checkpoint's.
	var imgPosition, imgAcked uint64
	var imgDigest []byte
	if err := copyFx.audit.QueryRow(copyFx.http.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, copyFx.http.e.tenant).Scan(&imgPosition, &imgAcked, &imgDigest); err != nil {
		t.Fatal(err)
	}
	if imgPosition != cp.position || imgAcked != cp.acked || !bytes.Equal(imgDigest, cp.digest) {
		t.Fatalf("Q-11 pre-replay image tuple is not the checkpoint: position=%d acked=%d digest_match=%t", imgPosition, imgAcked, bytes.Equal(imgDigest, cp.digest))
	}
	imgGov, err := records.GoverningDigest(copyFx.http.ctx, copyFx.audit, copyFx.http.e.tenant)
	if err != nil || imgGov != cp.witness.governing {
		t.Fatalf("Q-11 recomputed pre-replay governing digest is not the checkpoint's: err=%v", err)
	}
	savedAllowM := pp10SurfaceAllows(t, copyFx, membership)
	if savedAllowM < 1 {
		t.Fatal("Q-11 saved allow result rows missing from the restored image")
	}
	// Guarded recovery over the stale image.
	svc := replayRecovery(t, copyFx)
	rid, generation, err := svc.Admission(copyFx.http.ctx, copyFx.http.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest()}); err == nil {
		t.Fatal("Q-11 accepted a drain without positive evidence")
	}
	sourceBarrier := pp10PositiveBarrier(t, source, rid, generation)
	copyBarrier := pp10PositiveBarrier(t, copyFx, rid, generation)
	proof := mustPP10JSON(t, map[string]any{"source": sourceBarrier, "copy": copyBarrier})
	if _, err := svc.Drain(copyFx.http.ctx, copyFx.http.e.tenant, rid, recovery.DrainOptions{OldLineageDigest: copyFx.lineage.Digest(), AdmissionBarrierVerified: true, Evidence: proof}); err != nil {
		t.Fatal(err)
	}
	capture, err := svc.CaptureAndFence(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation)
	if err != nil {
		t.Fatal(err)
	}
	if capture.ImagePosition != cp.acked || len(capture.Gap) != 1 || capture.Gap[0].Position != cp.acked+1 || capture.Gap[0].Kind != authority.KindRevoke {
		t.Fatalf("Q-11 gap image=%d gap=%d first=%d kind=%s", capture.ImagePosition, len(capture.Gap), capture.Gap[0].Position, capture.Gap[0].Kind)
	}
	if !bytes.Equal(capture.ImageDigest[:], cp.digest) || capture.BaselineDigest != cp.witness.governing {
		t.Fatal("Q-11 capture does not bind the exact checkpoint image and baseline digests")
	}
	step := pp10ReplayExactRevoke(t, copyFx, capture.Gap[0], "q11-copy-revoke", "", 0)
	if err := svc.Step(copyFx.http.ctx, copyFx.http.e.tenant, rid, capture.FenceID, step); err != nil {
		t.Fatal(err)
	}
	pp10CheckReplayStep(t, copyFx, rid, generation, capture.FenceID, step, true, true)
	invalidationsBefore := pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, copyFx.http.e.tenant)
	if err := svc.Invalidate(copyFx.http.ctx, copyFx.http.e.tenant, rid, capture.FenceID, []recovery.Invalidation{{GrantTable: "synthetic_inspection_requests", GrantID: inspection.Grant, Reason: "gap_touched"}}); err != nil {
		t.Fatal(err)
	}
	if delta := pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1`, copyFx.http.e.tenant) - invalidationsBefore; delta != 1 {
		t.Fatalf("Q-11 gap-touched invalidation delta=%d", delta)
	}
	if pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_grant_invalidations WHERE tenant_id=$1 AND grant_id=$2 AND recovery_id=$3 AND reason='gap_touched'`, copyFx.http.e.tenant, inspection.Grant, rid) != 1 {
		t.Fatal("Q-11 missing gap-touched invalidation")
	}
	if err := svc.Attest(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	if err := svc.Complete(copyFx.http.ctx, copyFx.http.e.tenant, rid, generation); err != nil {
		t.Fatal(err)
	}
	pp10AssertCompletedRecovery(t, copyFx, rid, generation, capture.Gap)
	q11RequireAttestationBinding(t, copyFx, rid, generation, capture)
	pp10ReopenAfterQualification(t, copyFx, copyBarrier)
	// The source remains excluded through the copy's readmission.
	q06q11RequireSourceExcluded(t, source, src, surfaces, successor)
	f := copyFx.http
	// The named gap-window decision row was not re-imported or fabricated.
	q11RequireNamedDecisionAbsent(t, copyFx, inspection, named)
	// The organization-owned policy state is unchanged and still
	// authoritative (scoped readback plus a policy-bound control below).
	q11RequirePoliciesUnchanged(t, copyFx, policyBefore)
	var inspectionRequestID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, f.e.tenant, inspection.Grant).Scan(&inspectionRequestID); err != nil {
		t.Fatal(err)
	}
	// Earlier revoked M grant (revoked inside the image): refused with an
	// attributable durable deny; its saved allow rows are neither
	// incremented nor deleted — a saved result cannot itself authorize a
	// later release.
	q11RequireDecision(t, copyFx, membership.AuditTable, membership.Order, "alice", "use", "deny", "revoked", nil, nil, func() {
		body := f.call(t, "alice", http.MethodGet, membership.Path, "", http.StatusNotFound)
		if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q-11 earlier revoked M grant refusal not the exact sanitized body: %q", body)
		}
	})
	if got := pp10SurfaceAllows(t, copyFx, membership); got != savedAllowM {
		t.Fatalf("Q-11 saved allow rows for the revoked M grant changed: before=%d after=%d", savedAllowM, got)
	}
	// Gap-touched stale I grant: refused with an attributable, grant-bound
	// durable deny plus its exact stale disposition.
	q11RequireDecision(t, copyFx, inspection.AuditTable, inspection.Order, "alice", "use", "deny", "grant_revoked", &inspectionRequestID, &inspection.Grant, func() {
		body := f.call(t, "alice", http.MethodGet, inspection.Path, "", http.StatusNotFound)
		if body != "{\"error\":\"not found\"}\n" || strings.Contains(body, "protected fixture body") {
			t.Fatalf("Q-11 gap-touched I grant refusal not the exact sanitized body: %q", body)
		}
	})
	// Retained gap-disjoint grants: source-qualified, approved before the
	// archive, never revoked, no invalidation — they still serve exact
	// legitimate output bound to the exact current authority head, with
	// their governing rows unchanged.
	retained := []pp10Surface{lifecycle, audit, freshControlSurface}
	for _, s := range retained {
		var revoked, invalidated bool
		table := "synthetic_read_grants"
		if s.ID == "M" {
			table = "synthetic_membership_grants"
		}
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM synthetic_grant_invalidations i WHERE i.tenant_id=$1 AND i.grant_id=$2) FROM `+table+` WHERE tenant_id=$1 AND id=$2`, f.e.tenant, s.Grant).Scan(&revoked, &invalidated); err != nil || revoked || invalidated {
			t.Fatalf("Q-11 retained %s grant changed governing state: revoked=%t invalidated=%t err=%v", s.ID, revoked, invalidated, err)
		}
		approvals := pp10Count(t, copyFx, `SELECT count(*) FROM `+s.AuditTable+` WHERE tenant_id=$1 AND grant_id=$2 AND action='approve' AND outcome='allow'`, f.e.tenant, s.Grant)
		if approvals != 1 {
			t.Fatalf("Q-11 retained %s grant lacks its restored approval ancestry: %d", s.ID, approvals)
		}
		var requestID string
		if err := f.e.st.DB.QueryRow(f.ctx, `SELECT request_id::text FROM `+table+` WHERE tenant_id=$1 AND id=$2`, f.e.tenant, s.Grant).Scan(&requestID); err != nil {
			t.Fatalf("Q-11 retained %s grant request ancestry: %v", s.ID, err)
		}
		q11RequireDecision(t, copyFx, s.AuditTable, s.Order, "alice", s.Action, "allow", "", &requestID, &s.Grant, func() { pp10SurfaceRead(t, copyFx, s, http.StatusOK) })
	}
	q11RequireRetainedRows(t, copyFx, retained, cp)
	// Saved L/A continuations are refused at the intended head-binding
	// check: the decoder is entered and structurally refuses the stale-head
	// token before any key consultation, with the exact not-found body and
	// a durable cursor-reason deny decision.
	for _, item := range []struct {
		s            pp10Surface
		path, cursor string
	}{{lifecycle, pagePath, page.NextCursor}, {audit, auditPath, auditPage.NextCursor}} {
		cursorSurface := item.s
		// The path stays cursor-less: q07OpenRefusal appends the saved
		// token itself (its contract), so the request carries the cursor
		// parameter exactly once and actually reaches the intended
		// head-binding structural refusal instead of being rejected as a
		// malformed (duplicated-key) query before the store.
		cursorSurface.Path = item.path
		q11RequireDecision(t, copyFx, item.s.AuditTable, item.s.Order, "alice", "read", "deny", "cursor", nil, nil, func() {
			q07OpenRefusal(t, copyFx, copySight, cursorSurface, item.cursor, "saved-continuation", q07StagePreKey)
		})
	}
	// Fresh request, approve and use with distinct identities and exact
	// outputs on every surface.
	var request records.SyntheticMembershipRequest
	q11RequireDecision(t, copyFx, membership.AuditTable, membership.Order, "carol", "request", "allow", "", &request.ID, nil, func() { request = copyFx.http.propose(t) })
	var fresh records.SyntheticMembershipGrant
	q11RequireDecision(t, copyFx, membership.AuditTable, membership.Order, "erin", "approve", "allow", "", &request.ID, &fresh.ID, func() { fresh = copyFx.http.grant(t, request) })
	if fresh.ID == membership.Grant {
		t.Fatal("Q-11 fresh membership grant reused old identity")
	}
	q11RequireDecision(t, copyFx, membership.AuditTable, membership.Order, "alice", "use", "allow", "", &request.ID, &fresh.ID, func() {
		body := copyFx.http.call(t, "alice", http.MethodGet, membershipReadPath(copyFx.http.e.p1, fresh.ID), "", http.StatusOK)
		if body != "{\"title\":\"fixture title\",\"body\":\"protected fixture body\"}\n" {
			t.Fatalf("Q-11 unexpected membership output %q", body)
		}
	})
	var holdID string
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT hold_id::text FROM synthetic_inspection_requests WHERE tenant_id=$1 AND grant_id=$2`, f.e.tenant, inspection.Grant).Scan(&holdID); err != nil {
		t.Fatal(err)
	}
	var ir records.SyntheticRequestResult
	q11RequireDecision(t, copyFx, inspection.AuditTable, inspection.Order, "dave", "request", "allow", "", &ir.ID, nil, func() {
		ir = decodeMembership[records.SyntheticRequestResult](t, f.call(t, "dave", "POST", "/v1/synthetic/inspection/requests", fmt.Sprintf(`{"project_id":%q,"matter_id":%q,"turn_id":%q,"hold_id":%q,"reviewer_id":%q,"purpose":"surface qualification"}`, f.e.p1, f.matter, f.fixture.turn.TurnID, holdID, f.e.users["alice"]), 201))
	})
	var ig records.SyntheticGrant
	q11RequireDecision(t, copyFx, inspection.AuditTable, inspection.Order, "erin", "approve", "allow", "", &ir.ID, &ig.ID, func() {
		ig = decodeMembership[records.SyntheticGrant](t, f.call(t, "erin", "POST", "/v1/synthetic/inspection/requests/"+ir.ID+"/approve", fmt.Sprintf(`{"selection_digest":%q}`, ir.Digest), 201))
	})
	if ig.ID == "" || ig.ID == inspection.Grant {
		t.Fatal("Q-11 inspection grant identity not fresh")
	}
	freshInspection := inspection
	freshInspection.Grant = ig.ID
	freshInspection.Path = "/v1/synthetic/inspection/grants/" + ig.ID + "/events"
	q11RequireDecision(t, copyFx, inspection.AuditTable, inspection.Order, "alice", "use", "allow", "", &ir.ID, &ig.ID, func() { pp10SurfaceRead(t, copyFx, freshInspection, http.StatusOK) })
	for _, old := range []pp10Surface{lifecycle, audit} {
		projection := "lifecycle"
		if old.ID == "A" {
			projection = "audit"
		}
		var rr records.SyntheticReadRequest
		q11RequireDecision(t, copyFx, old.AuditTable, old.Order, "dave", "request", "allow", "", &rr.ID, nil, func() { rr = readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], projection, readLimit) })
		var rg records.SyntheticReadGrant
		q11RequireDecision(t, copyFx, old.AuditTable, old.Order, "erin", "approve", "allow", "", &rr.ID, &rg.ID, func() { rg = readApprove(t, f, "erin", rr) })
		if rg.ID == "" || rg.ID == old.Grant {
			t.Fatalf("Q-11 %s grant identity not fresh", old.ID)
		}
		s := old
		s.Grant = rg.ID
		s.Path = readPagePath(rg, projection, f.e.p1, f.matter, "")
		q11RequireDecision(t, copyFx, s.AuditTable, s.Order, "alice", "read", "allow", "", &rr.ID, &rg.ID, func() { pp10SurfaceRead(t, copyFx, s, http.StatusOK) })
	}
	// Policy-bound control: the configured organization policy still governs
	// post-recovery. An over-limit request is refused with the uniform
	// not-found shape, one attributable scope deny and no persisted request
	// row; a within-limit request grants the exact configured lifetime.
	requestsBefore := pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant)
	q11RequireDecision(t, copyFx, lifecycle.AuditTable, lifecycle.Order, "dave", "request", "deny", "scope", nil, nil, func() {
		overLimit := f.send(f.ctx, "dave", http.MethodPost, protectedReadsBase+"requests", readProjectionIntent(f.e.p1, f.matter, f.e.users["alice"], "lifecycle", readLimit+1))
		if overLimit.Code != http.StatusNotFound || overLimit.Body.String() != "{\"error\":\"not found\"}\n" || strings.Contains(overLimit.Body.String(), "protected fixture body") {
			t.Fatalf("Q-11 over-limit request did not answer the uniform not-found: status=%d body=%q", overLimit.Code, overLimit.Body.String())
		}
	})
	if after := pp10Count(t, copyFx, `SELECT count(*) FROM synthetic_read_requests WHERE tenant_id=$1`, f.e.tenant); after != requestsBefore {
		t.Fatalf("Q-11 refused over-limit request persisted a request row: before=%d after=%d", requestsBefore, after)
	}
	var rr records.SyntheticReadRequest
	q11RequireDecision(t, copyFx, lifecycle.AuditTable, lifecycle.Order, "dave", "request", "allow", "", &rr.ID, nil, func() { rr = readRequest(t, f, "dave", f.e.p1, f.matter, f.e.users["alice"], "lifecycle", readLimit) })
	var rg records.SyntheticReadGrant
	q11RequireDecision(t, copyFx, lifecycle.AuditTable, lifecycle.Order, "erin", "approve", "allow", "", &rr.ID, &rg.ID, func() { rg = readApprove(t, f, "erin", rr) })
	var grantLifetime int
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_read_grants WHERE tenant_id=$1 AND id=$2`, f.e.tenant, rg.ID).Scan(&grantLifetime); err != nil || grantLifetime != readLimit {
		t.Fatalf("Q-11 within-limit grant lifetime=%d want the configured %d: err=%v", grantLifetime, readLimit, err)
	}
	if after := source.counts(); after != sourceAuditBefore {
		t.Fatalf("Q-11 source audit changed during copy recovery and use: before=%+v after=%+v", sourceAuditBefore, after)
	}
	return fmt.Sprintf("custody-complete physical copy guarded recovery completed: source=%s copy=%s; the sole serving image entered recovery as the stale logical restore of its pre-revocation checkpoint behind exactly one positioned I revoke (independent checkpoint tuple and pre-replay governing-digest readbacks); the named gap-window revoke decision was neither re-imported nor fabricated; the gap-touched I and earlier-revoked M grants were refused with attributable durable denies (grant-bound where the schema permits) while the gap-disjoint retained L/A and fresh-control grants served exact output bound to the exact authority head with unchanged governing rows; saved L/A continuations were refused at the head-binding check (decoder entered, structural refusal before the key) and saved allow rows neither revived nor incremented a refusal; fresh M/I/L/A request/approve/use used distinct identities with exact outputs and head-bound durable decisions; the attestation and completion bound the recomputed gap, disposition and post-recovery governing digests and the exact admission/fence tuple; the source stayed excluded through copy readmission (NOLOGIN, reconnect 28000, AC-refused lineage, no audit delta); the organization-owned policy state was unchanged and still authoritative (scoped readback, over-limit refusal, exact configured lifetime); other Q-11 clauses not claimed", sourceSystem, copySystem)
}

// q11RequireRetainedRows proves the retained grants' governing rows are
// byte-identical to the captured checkpoint contents after recovery — the
// recovery replay touched only the gap's inspection row.
func q11RequireRetainedRows(t *testing.T, fx *pp10ContinuityFixture, retained []pp10Surface, cp q06q11Checkpoint) {
	t.Helper()
	for _, s := range retained {
		key := s.ID + " " + s.Grant
		want, ok := cp.witness.rows[key]
		if !ok {
			t.Fatalf("Q-11 retained %s grant absent from the checkpoint witness", s.ID)
		}
		if got := q06q11GrantRow(t, fx, s); got != want {
			t.Fatalf("Q-11 retained %s grant governing row changed across the recovery", s.ID)
		}
	}
}
