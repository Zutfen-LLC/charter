//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/handoff"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/recovery"
)

// Charter #74 r4 Track A batch E2 native fixtures (D-5.01 cells 3-4, I-3.01
// cell 3, I-5.01 cell 3). Every equality and refusal below is derived from
// pinned source, cited inline; nothing is invented.

// e2C5GoverningTarget derives the C5 comparison target exactly as
// AuthorityGate.evaluate does (internal/records/synthetic_gate.go:352-359):
// the governing digest bound in the authority record at the acknowledged
// position, or the attestation head's post-recovery digest when the chain
// ends in a recovery attestation.
func e2C5GoverningTarget(t *testing.T, head authority.HeadInfo, chain []authority.Record) authority.Digest {
	t.Helper()
	if head.AttestationHead {
		return head.PostRecoveryDigest
	}
	for i := range chain {
		if chain[i].Position == head.AuthorityHead {
			return chain[i].GoverningDigest
		}
	}
	t.Fatalf("no authority record at the acknowledged position %d", head.AuthorityHead)
	return authority.Digest{}
}

// e2RequireMarkersUnchanged is the D-05 "position/acked markers stayed
// byte-identical" readback (pp10continuity_decisions_drill_test.go:20-23
// semantics) applied to the synthetic_authority_position tuple.
func e2RequireMarkersUnchanged(t *testing.T, fx *pp10ContinuityFixture, position, acked uint64, ackedDigest, completionRoot []byte, where string) {
	t.Helper()
	gotPosition, gotAcked, gotDigest, gotRoot := pp10ImageMarkers(t, fx)
	if gotPosition != position || gotAcked != acked || !bytes.Equal(gotDigest, ackedDigest) || !bytes.Equal(gotRoot, completionRoot) {
		t.Fatalf("%s: position/acked=%d/%d want %d/%d ackedDigest preserved=%t completionRoot preserved=%t",
			where, gotPosition, gotAcked, position, acked, bytes.Equal(gotDigest, ackedDigest), bytes.Equal(gotRoot, completionRoot))
	}
}

// e2SurfaceAllowBindsCurrent is the D-13 allow-binding readback of
// TestPP10EveryAllowBindsCurrentAuthority (pp10continuity_surfaces_test.go:165):
// the newest durable allow row of the surface must carry the exact authority
// position and digest current at the release.
func e2SurfaceAllowBindsCurrent(t *testing.T, fx *pp10ContinuityFixture, s pp10Surface, head authority.HeadInfo) {
	t.Helper()
	var bound bool
	err := fx.http.e.st.DB.QueryRow(fx.http.ctx,
		"SELECT coalesce((to_jsonb(a)->>'authority_position')::bigint=$5 AND to_jsonb(a)->>'authority_digest'=$6,false) FROM "+s.AuditTable+
			" a WHERE tenant_id=$1 AND actor_id=$2 AND grant_id=$3 AND action=$4 AND outcome='allow' ORDER BY "+s.Order+" DESC LIMIT 1",
		fx.http.e.tenant, fx.http.e.users["alice"], s.Grant, s.Action, head.AuthorityHead, "\\x"+head.AuthorityHeadDigest.String()).Scan(&bound)
	if err != nil {
		t.Fatal(err)
	}
	if !bound {
		t.Fatalf("post-startup %s allow lacks the exact current position/digest binding", s.ID)
	}
}

// e2AttestationReceipt returns the position and digest of the signed recovery
// attestation record for recoveryID (the marker-acknowledgment target of
// TestRecoveryHappyPathCompletesAndClears, internal/recovery/recovery_protocol_test.go:196).
func e2AttestationReceipt(t *testing.T, fx *pp10ContinuityFixture, recoveryID string) (uint64, authority.Digest) {
	t.Helper()
	chain, err := fx.operator.Chain(fx.http.ctx, fx.http.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range chain {
		rec := chain[i]
		if rec.Kind == authority.KindRecoveryAttestation {
			var p authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &p) == nil && p.RecoveryID == recoveryID {
				return rec.Position, rec.Digest
			}
		}
	}
	t.Fatalf("recovery attestation missing for %s", recoveryID)
	return 0, authority.Digest{}
}

// e2ForeignGenesisReadback is the svc0Genesis mirror (internal/authority/authority_test.go:265):
// the provisioned genesis file on disk must equal the Provision return value.
func e2ForeignGenesisReadback(t *testing.T, dir string, provisioned authority.Genesis) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	var disk authority.Genesis
	if err := json.Unmarshal(body, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.GenesisDigest != provisioned.GenesisDigest || disk.DeploymentID != provisioned.DeploymentID || disk.VerifyingKey != provisioned.VerifyingKey {
		t.Fatal("persisted genesis.json differs from the provisioned genesis")
	}
}

// TestPP10E2StartupGoverningDigestVerification closes D-5.01 cell 3 (startup
// verification of the canonical governing digest) plus the startup half of
// I-3.01 cell 3 (C1-C8 gate evaluation across Startup, sampled over M/I/L/A).
//
// Startup (internal/records/synthetic_gate.go:621-638) verifies exactly that
// the AC answers with the client's pinned genesis (client.go:141-151); the
// started gate's releases then verify, per C5 (synthetic_gate.go:347-366),
// that records.GoverningDigest of the live rows equals the governing digest
// bound in the authority record at the acknowledged position. This test
// asserts that equality directly and samples the post-startup allow/refusal
// matrix through the existing surface helpers.
func TestPP10E2StartupGoverningDigestVerification(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http

	// Call Startup exactly as the a11 restart test does
	// (pp10continuity_a11_approval_restart_test.go:38-41): a fresh gate over
	// the serving client.
	gate := records.NewAuthorityGate(fx.serving)
	if err := gate.Startup(f.ctx); err != nil {
		t.Fatalf("authority gate startup: %v", err)
	}

	// What Startup verified: the AC is reachable with the pinned genesis
	// (client.go:149-151, synthetic_gate.go:632).
	if fx.serving.Genesis() != fx.genesis.GenesisDigest {
		t.Fatal("serving client does not pin the provisioned genesis")
	}
	head, err := fx.serving.Head(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if head.GenesisDigest != fx.genesis.GenesisDigest {
		t.Fatalf("AC head genesis %s differs from the provisioned genesis %s", head.GenesisDigest, fx.genesis.GenesisDigest)
	}
	chain, err := fx.serving.Chain(f.ctx, f.e.tenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.serving.VerifyChain(chain, head); err != nil {
		t.Fatal(err)
	}
	// Fresh boot: the C5 target is the record-bound branch, not an
	// attestation head (synthetic_gate.go:352-359).
	if head.AttestationHead {
		t.Fatal("fresh fixture boot ends in an attestation head; record-bound C5 branch not exercised")
	}

	// D-5.01 cell 3 core equality: the canonical governing digest readback
	// equals the digest the started gate serves/uses (its C5 target).
	want := e2C5GoverningTarget(t, head, chain)
	got, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("startup governing digest mismatch: readback=%s C5 target=%s", got, want)
	}

	// Full C1-C8 evaluation after startup: open, with exact
	// position/acked/head-digest agreement (pp10continuity_surfaces_test.go:47-75).
	pp10RequireGateState(t, fx, records.GateOpenCurrent)

	// I-3.01 startup half: the post-startup allow matrix across M/I/L/A,
	// each release re-evaluating C1-C8 and binding the current head.
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		t.Run("allow-"+s.ID, func(t *testing.T) {
			allowHead, err := fx.serving.Head(f.ctx, f.e.tenant)
			if err != nil {
				t.Fatal(err)
			}
			pp10SurfaceRead(t, fx, s, http.StatusOK)
			e2SurfaceAllowBindsCurrent(t, fx, s, allowHead)
		})
	}

	// Post-startup refusal matrix across M/I/L/A: with the AC unreachable
	// the gate classifies CLOSED_UNVERIFIED (synthetic_gate.go:384-386) and
	// every release fails closed with the sanitized body, zero allows and
	// exactly one refusal-ledger row per surface (Q-34 delta semantics,
	// pp10continuity_recovery_replay_rows_test.go:1514).
	if err := fx.acServer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fx.listener.Close(); err != nil {
		t.Logf("close listener: %v", err)
	}
	pp10RequireGateState(t, fx, records.GateClosedUnverified)
	unknownBefore := pp10RefusalUnknowns(t, fx)
	replayClosedSurfaces(t, fx, surfaces)
	if delta := pp10RefusalUnknowns(t, fx) - unknownBefore; delta != len(surfaces) {
		t.Fatalf("closed-surface refusal audit delta=%d want=%d", delta, len(surfaces))
	}
}

// TestPP10E2RecoveryPathGoverningDigestVerification closes D-5.01 cell 4
// (recovery-path digest verification) plus the recovery half of I-3.01 cell 3.
//
// A real recovery path (the existing recovery machinery: Admission, Drain,
// CaptureAndFence, resolve_intent Step, Attest, Complete through
// recovery.NewService(fx.operator, fx.guarded)) must leave the canonical
// governing digest byte-identical (the a11 anchor readback,
// internal/recovery/a11_identityless_approval_test.go:31-33), keep the
// position/acked markers byte-identical through every phase the machinery
// does not acknowledge (D-05 semantics), advance them exactly onto the
// attestation record when it does acknowledge
// (recovery_protocol_test.go:193-198), and reopen the M/I/L/A releases only
// after exact completion.
func TestPP10E2RecoveryPathGoverningDigestVerification(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http
	surfaces := pp10AllSurfaces(t, fx)
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
	before, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	position, acked, ackedDigest, completionRoot := pp10ImageMarkers(t, fx)

	// Same-position unresolved intent (absent grant target stays unresolved):
	// an intent moves chain slots, never the authority position
	// (pp10continuity_recovery_replay_rows_test.go:698-700).
	intentID := "e2-recovery-same-position-intent"
	pp10AppendIntentOnly(t, fx, intentID, authority.TransitionPayload{Kind: "revoke", GrantTable: "synthetic_read_grants", GrantID: "33333333-3333-4333-8333-333333333333", ActorID: f.e.users["erin"]})
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after unresolved intent")

	svc := replayRecovery(t, fx)
	rid, generation, err := svc.Admission(f.ctx, f.e.tenant)
	if err != nil {
		t.Fatalf("recovery admission: %v", err)
	}
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after admission")
	replayClosedSurfaces(t, fx, surfaces)
	pp10RequireGateState(t, fx, records.GateRecoveryPending)

	if _, err := svc.Drain(f.ctx, f.e.tenant, rid, recovery.DrainOptions{
		OldLineageDigest: fx.lineage.Digest(), EngineTerminated: true, TerminationVerified: true,
		Evidence: replayJSON(t, map[string]string{"fixture_assumption": "protocol-only; physical D-15 proof is outside this in-process row"}),
	}); err != nil {
		t.Fatalf("fixture drain: %v", err)
	}
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after drain")

	cap, err := svc.CaptureAndFence(f.ctx, f.e.tenant, rid, generation)
	if err != nil {
		t.Fatalf("recovery capture/fence: %v", err)
	}
	if cap.ImagePosition != acked || len(cap.UnresolvedIntents) != 1 || cap.UnresolvedIntents[0] != intentID {
		t.Fatalf("capture did not preserve the same-position unresolved-intent image: position=%d intents=%v", cap.ImagePosition, cap.UnresolvedIntents)
	}
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after capture/fence")
	if now, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant); err != nil || now != before {
		t.Fatalf("fenced image governing digest drifted: now=%s before=%s err=%v", now, before, err)
	}

	step := recovery.StepPlan{ID: "e2-same-position-not-carried", Index: 0, Operation: "resolve_intent",
		BeforeDigest: before, AfterDigest: before,
		Affected:    replayJSON(t, map[string]any{"intent_id": intentID, "source_intent_digest": replayIntentDigest(t, fx, intentID)}),
		Rationale:   "same-position intent explicitly not carried forward",
		IntentID:    intentID,
		Disposition: "not_carried_forward"}
	if err := svc.Step(f.ctx, f.e.tenant, rid, cap.FenceID, step); err != nil {
		t.Fatalf("prepared intent disposition: %v", err)
	}
	replayIdentity(t, fx, svc, rid, generation, cap.FenceID, step, true, true)
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after step")
	if now, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant); err != nil || now != before {
		t.Fatalf("step changed the governing digest: now=%s before=%s err=%v", now, before, err)
	}
	replayClosedSurfaces(t, fx, surfaces)

	// Attestation: the signed attestation record lands positioned on the AC
	// chain, but the machinery does not acknowledge it yet — the markers stay
	// byte-identical until exact completion (the acknowledgment readback in
	// TestRecoveryHappyPathCompletesAndClears is taken only after Complete,
	// recovery_protocol_test.go:178-198).
	if err := svc.Attest(f.ctx, f.e.tenant, rid, generation); err != nil {
		t.Fatalf("attestation: %v", err)
	}
	attPosition, attDigest := e2AttestationReceipt(t, fx, rid)
	e2RequireMarkersUnchanged(t, fx, position, acked, ackedDigest, completionRoot, "after attestation")
	// The attested image is still not released: the fence owns the slot until
	// exact completion (synthetic_gate.go:264-268 C8).
	replayClosedSurfaces(t, fx, surfaces)

	if err := svc.Complete(f.ctx, f.e.tenant, rid, generation); err != nil {
		t.Fatalf("completion: %v", err)
	}
	// Completion acknowledges the attestation exactly: the markers advance
	// onto the attestation position and digest
	// (recovery_protocol_test.go:193-198 readback).
	gotPosition, gotAcked, gotDigest, _ := pp10ImageMarkers(t, fx)
	if gotPosition != attPosition || gotAcked != attPosition || !bytes.Equal(gotDigest, attDigest[:]) {
		t.Fatalf("markers do not acknowledge the attestation: position/acked=%d/%d att=%d digest preserved=%t",
			gotPosition, gotAcked, attPosition, bytes.Equal(gotDigest, attDigest[:]))
	}
	pp10AssertCompletedRecoveryAtGate(t, fx, rid, generation, nil, records.GateOpenCurrent)

	// D-5.01 cell 4 core equality: the governing digest is byte-identical
	// across the whole recovery path.
	after, err := records.GoverningDigest(f.ctx, f.e.st.DB, f.e.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("recovery path changed the canonical governing digest: after=%s before=%s", after, before)
	}

	// I-3.01 recovery half: C1-C8 pass again after completion across M/I/L/A.
	for _, s := range surfaces {
		pp10SurfaceRead(t, fx, s, http.StatusOK)
	}
}

// TestPP10E2GenesisBranches closes I-5.01 cell 3: first-boot genesis binding
// with readback equality, and the genesis-mismatch refusal branches with a
// positive control. Anchors: svc0Genesis / TestRestartPersistenceAndTamperRefusal
// / TestNeverGrantedLineageRejected (internal/authority/authority_test.go:265/:164/:237)
// and authority.Provision (internal/recovery/recovery_census_strict_test.go:155).
//
// The refusing seam is the single server-constructor composition check:
// records.NewGatedSyntheticInspectionStore runs gate.Startup
// (internal/records/synthetic_selection.go:63-73), which refuses
// ErrSyntheticUnavailable unless the AC answers with the client's pinned
// genesis (synthetic_gate.go:621-638). It is not per-path M/I/L/A; this test
// covers that single seam fully and derives the client-level refusal from
// client.go:149-151.
func TestPP10E2GenesisBranches(t *testing.T) {
	fx := newPP10ContinuityFixture(t)
	f := fx.http

	// First-boot genesis binding readback on the harness fixture (its first
	// boot succeeded through the guarded handoff): the provisioned genesis is
	// pinned by both peers, served in every head snapshot, and bound on the
	// instance row by the guarded writer's first acknowledgment
	// (internal/handoff/handoff.go:444-446).
	if fx.serving.Genesis() != fx.genesis.GenesisDigest || fx.operator.Genesis() != fx.genesis.GenesisDigest {
		t.Fatal("fixture peers do not pin the provisioned genesis digest")
	}
	rows, err := f.e.st.DB.Query(f.ctx, `SELECT deployment_id FROM instance WHERE deployment_id IS NOT NULL`)
	if err != nil {
		t.Fatal(err)
	}
	bound := 0
	for rows.Next() {
		var deployment string
		if err := rows.Scan(&deployment); err != nil {
			t.Fatal(err)
		}
		if deployment != fx.genesis.DeploymentID {
			t.Fatalf("instance bound to deployment %q, want %q", deployment, fx.genesis.DeploymentID)
		}
		bound++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if bound == 0 {
		t.Fatal("first-boot deployment binding missing from instance")
	}
	pp10RequireGateState(t, fx, records.GateOpenCurrent)

	// A second, genuinely provisioned genesis (authority.Provision anchor)
	// with its own AC deployment, persisted genesis readback (svc0Genesis
	// mirror) and a first boot through the guarded handoff.
	dir := t.TempDir()
	op, err := authority.GenerateOperatorKey()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := authority.Provision(dir, "e2-genesis-branches", op.Public)
	if err != nil {
		t.Fatal(err)
	}
	e2ForeignGenesisReadback(t, dir, foreign)
	if foreign.GenesisDigest == fx.genesis.GenesisDigest {
		t.Fatal("foreign genesis is not actually foreign")
	}
	srv, err := authority.NewServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ac.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	vk, err := authority.ParseKey(foreign.VerifyingKey)
	if err != nil {
		t.Fatal(err)
	}
	operator := authority.NewClient("http://ac/", foreign.DeploymentID, foreign.GenesisDigest, vk, authority.UnixTransport(sock)).WithOperator(op)
	lineage, err := authority.GenerateLineageKey()
	if err != nil {
		t.Fatal(err)
	}
	foreignTenant, err := f.e.st.CreateTenant(f.ctx, "https://fixture.invalid", "e2-genesis-branches", "E2 foreign genesis fixture")
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := handoff.NewService(operator, fx.guarded)
	if err != nil {
		t.Fatal(err)
	}
	if err := bootstrap.Bootstrap(f.ctx, foreignTenant, lineage.Digest()); err != nil {
		t.Fatalf("foreign first boot: %v", err)
	}
	// First-boot binding readback equality on the foreign tenant: the markers
	// acknowledge exactly the position-1 lineage grant and its durable
	// control acknowledgment row exists (the ackGrant readback,
	// handoff.go:466-481).
	head2, err := operator.Head(f.ctx, foreignTenant)
	if err != nil {
		t.Fatal(err)
	}
	if head2.GenesisDigest != foreign.GenesisDigest || head2.AuthorityHead != 1 {
		t.Fatalf("foreign first-boot head genesis=%s authorityHead=%d", head2.GenesisDigest, head2.AuthorityHead)
	}
	chain2, err := operator.Chain(f.ctx, foreignTenant, 0)
	if err != nil {
		t.Fatal(err)
	}
	var grantDigest authority.Digest
	for i := range chain2 {
		if chain2[i].Position == 1 && chain2[i].Kind == authority.KindLineageGrant {
			grantDigest = chain2[i].Digest
		}
	}
	if grantDigest == (authority.Digest{}) {
		t.Fatal("foreign first boot has no lineage grant at position 1")
	}
	var posF, ackedF uint64
	var digestF []byte
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT position,acked_position,acked_digest FROM synthetic_authority_position WHERE tenant_id=$1`, foreignTenant).Scan(&posF, &ackedF, &digestF); err != nil {
		t.Fatal(err)
	}
	if posF != 1 || ackedF != 1 || !bytes.Equal(digestF, grantDigest[:]) {
		t.Fatalf("foreign first-boot markers position/acked=%d/%d digest preserved=%t", posF, ackedF, bytes.Equal(digestF, grantDigest[:]))
	}
	var grantAcks int
	if err := f.e.st.DB.QueryRow(f.ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='lineage_grant' AND position=1`, foreignTenant).Scan(&grantAcks); err != nil {
		t.Fatal(err)
	}
	if grantAcks != 1 {
		t.Fatalf("foreign first-boot lineage-grant acknowledgment rows=%d want=1", grantAcks)
	}

	// Genesis-mismatch refusal, client level (client.go:149-151): a client
	// pinning the foreign genesis but holding the real verifying key and the
	// active lineage gets a verified answer and must refuse it itself.
	wrong := authority.NewClient("http://ac/", fx.genesis.DeploymentID, foreign.GenesisDigest, fx.vk, authority.UnixTransport(fx.listener.Addr().String())).WithLineage(fx.lineage)
	info, err := wrong.Head(f.ctx, f.e.tenant)
	var api *authority.APIError
	if !errors.As(err, &api) || api.Code != "forbidden" || api.Detail != "genesis mismatch" {
		t.Fatalf("mismatched-genesis head did not refuse with forbidden/genesis mismatch: %v", err)
	}
	if info.GenesisDigest != fx.genesis.GenesisDigest {
		t.Fatalf("refusal answer carries genesis %s, want the served genesis %s", info.GenesisDigest, fx.genesis.GenesisDigest)
	}
	// Constructor level (synthetic_selection.go:68 + synthetic_gate.go:621-638):
	// the composition constructor refuses outright.
	wrongGate := records.NewAuthorityGate(wrong)
	if err := wrongGate.Startup(f.ctx); !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatalf("mismatched-genesis Startup error=%v want ErrSyntheticUnavailable", err)
	}
	if _, err := records.NewGatedSyntheticInspectionStore(f.ctx, f.service, f.fixture.readback, wrongGate); !errors.Is(err, records.ErrSyntheticUnavailable) {
		t.Fatalf("mismatched-genesis composition error=%v want ErrSyntheticUnavailable", err)
	}
	// Serving classification: the mismatched genesis never opens; the gate
	// classifies the refused head as CLOSED_LINEAGE (synthetic_gate.go:271-276).
	if got := wrongGate.GateStateFor(f.ctx, f.e.st.DB, f.e.tenant); got != records.GateClosedLineage {
		t.Fatalf("mismatched-genesis gate state=%s want CLOSED_LINEAGE", got)
	}

	// Positive control: the SAME construction with the correct genesis
	// succeeds, proving the refusals above are non-vacuous.
	right := authority.NewClient("http://ac/", fx.genesis.DeploymentID, fx.genesis.GenesisDigest, fx.vk, authority.UnixTransport(fx.listener.Addr().String())).WithLineage(fx.lineage)
	rightGate := records.NewAuthorityGate(right)
	if err := rightGate.Startup(f.ctx); err != nil {
		t.Fatalf("positive-control Startup: %v", err)
	}
	if _, err := records.NewGatedSyntheticInspectionStore(f.ctx, f.service, f.fixture.readback, rightGate); err != nil {
		t.Fatalf("positive-control composition: %v", err)
	}

	// AC-constructor branches (TestRestartPersistenceAndTamperRefusal mirror):
	// restart from disk restores the identical genesis and head; a tampered
	// persisted chain refuses the constructor.
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	srvRestart, err := authority.NewServer(dir)
	if err != nil {
		t.Fatalf("restart after clean close: %v", err)
	}
	sockRestart := filepath.Join(dir, "ac-restart.sock")
	lnRestart, err := net.Listen("unix", sockRestart)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srvRestart.Serve(lnRestart) }()
	restarted := authority.NewClient("http://ac/", foreign.DeploymentID, foreign.GenesisDigest, vk, authority.UnixTransport(sockRestart)).WithOperator(op)
	headRestart, err := restarted.Head(f.ctx, foreignTenant)
	if err != nil {
		t.Fatal(err)
	}
	if headRestart.GenesisDigest != foreign.GenesisDigest || headRestart.AuthorityHead != head2.AuthorityHead {
		t.Fatalf("restart did not restore identical genesis/head: genesis=%s head=%d want genesis=%s head=%d",
			headRestart.GenesisDigest, headRestart.AuthorityHead, foreign.GenesisDigest, head2.AuthorityHead)
	}
	if err := srvRestart.Close(); err != nil {
		t.Fatal(err)
	}
	if err := lnRestart.Close(); err != nil {
		t.Fatal(err)
	}
	// Tamper the persisted lineage grant: recompute the record digest so only
	// the signature is invalid (the anchor's tamper shape,
	// authority_test.go:188-218).
	tenantPath := filepath.Join(dir, "tenants", foreignTenant+".jsonl")
	body, err := os.ReadFile(tenantPath)
	if err != nil {
		t.Fatal(err)
	}
	var tampered []byte
	for start := 0; start < len(body); {
		end := start
		for end < len(body) && body[end] != '\n' {
			end++
		}
		line := body[start:end]
		start = end + 1
		if len(line) == 0 {
			continue
		}
		var r authority.Record
		if json.Unmarshal(line, &r) == nil && r.Kind == authority.KindLineageGrant {
			var p authority.LineageGrantPayload
			if err := json.Unmarshal(r.Payload, &p); err != nil {
				t.Fatal(err)
			}
			p.TargetImage = "tampered-image"
			r.Payload, err = json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			r.Digest = r.DigestOf()
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			tampered = append(tampered, b...)
			tampered = append(tampered, '\n')
			continue
		}
		tampered = append(tampered, line...)
		tampered = append(tampered, '\n')
	}
	if err := os.WriteFile(tenantPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.NewServer(dir); err == nil {
		t.Fatal("tampered store booted")
	}
}
