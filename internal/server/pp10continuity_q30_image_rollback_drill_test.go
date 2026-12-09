//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
)

func init() {
	pp10DrillExtensions = append(pp10DrillExtensions, struct {
		id string
		fn func(*testing.T, *drillRig) string
	}{"Q-30-IMAGE-ROLLBACK-RECOVERY", drillQ30ImageRollback})
}

// This row observes an older pgA image, not isolated receipt deletion. AC is
// never restored. C2 causes the serving refusal; C8 is a separate diagnostic.
func drillQ30ImageRollback(t *testing.T, rig *drillRig) string {
	fx := newPP10DrillFixture(t, rig, rig.lineage)
	ctx, tenant := fx.http.ctx, fx.http.e.tenant
	surfaces := pp10AllSurfaces(t, fx)
	for _, surface := range surfaces {
		q06SurfaceRead(t, fx, surface)
	}
	svc := replayRecovery(t, fx)
	// An ungranted, freshly generated lineage has its own nonce domain and
	// authenticated client, distinct from both fx.operator and fx.serving.
	// AC Head deliberately returns forbidden/never_granted with the pinned
	// head snapshot; Chain accepts the independently signed read proof. This
	// is readback only, not a grant or a serving credential. Reuse this one
	// client for its key so nonce counters never compete. rig.transport is the
	// pinned mTLS transport; neither key nor counter is the operator's.
	observerKey, err := authority.GenerateLineageKey()
	if err != nil || observerKey.Digest() == fx.lineage.Digest() {
		t.Fatalf("independent AC observer key: %v", err)
	}
	acObserver := authority.NewClient(rig.acURL, rig.genesis.DeploymentID, rig.genesis.GenesisDigest, rig.vk, rig.transport).WithLineage(observerKey)
	readChain := func() (authority.HeadInfo, []authority.Record) {
		head, err := acObserver.Head(ctx, tenant)
		var api *authority.APIError
		if !errors.As(err, &api) || api.Code != "forbidden" || api.Detail != "lineage never_granted" || api.Head == nil || !reflect.DeepEqual(*api.Head, head) || head.LineageStatus != "never_granted" || head.GenesisDigest != rig.genesis.GenesisDigest {
			t.Fatalf("independent AC head snapshot/authentication: %v", err)
		}
		chain, err := acObserver.Chain(ctx, tenant, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := acObserver.VerifyChain(chain, head); err != nil {
			t.Fatal(err)
		}
		if len(chain) == 0 || uint64(len(chain)) != head.SlotHead || chain[0].PrevDigest != head.GenesisDigest {
			t.Fatal("incomplete signed chain")
		}
		var digest authority.Digest
		for i, r := range chain {
			if r.Slot != uint64(i+1) || r.TenantID != tenant {
				t.Fatal("noncontiguous tenant chain")
			}
			if r.Kind.IsAuthority() {
				digest = r.Digest
			}
		}
		if digest != head.AuthorityHeadDigest {
			t.Fatal("positioned head digest mismatch")
		}
		return head, chain
	}
	readPG := func(att authority.Record, rid string, gen uint64, fence string, prior authority.Digest) authority.RecoveryCompletePayload {
		var cp authority.RecoveryCompletePayload
		var raw, recorded, receipt, root, detail []byte
		var pos uint64
		var auditID int64
		var action, outcome string
		err := fx.audit.QueryRow(ctx, `SELECT c.position,c.record_digest,c.receipt_digest,c.completion_root,c.audit_id,c.completion_payload,a.action,a.outcome,a.detail_digest FROM synthetic_control_acknowledgments c JOIN synthetic_recovery_audit a ON a.tenant_id=c.tenant_id AND a.id=c.audit_id WHERE c.tenant_id=$1 AND c.kind='recovery_attestation' AND c.position=$2`, tenant, att.Position).Scan(&pos, &recorded, &receipt, &root, &auditID, &raw, &action, &outcome, &detail)
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(raw, &cp) != nil || cp.RecoveryID != rid || cp.Generation != gen || cp.FenceID != fence || cp.ImageGeneration == "" || cp.CompletionID == "" || cp.AttestationPosition != att.Position || cp.AttestationDigest != att.Digest || cp.AuditID != fmt.Sprint(auditID) || cp.PriorRoot != prior || pos != att.Position || action != "completion" || outcome != "allow" {
			t.Fatal("S6 tuple identity mismatch")
		}
		tuple := authority.CompletionTuple{RecoveryID: rid, FenceID: fence, ImageGeneration: cp.ImageGeneration, AttestationPosition: att.Position, AttestationDigest: att.Digest, CompletionID: cp.CompletionID, ReceiptDigest: cp.ReceiptDigest, AuditID: cp.AuditID}
		p, a, d, r := pp10ImageMarkers(t, fx)
		if !bytes.Equal(recorded, att.Digest[:]) || !bytes.Equal(receipt, cp.ReceiptDigest[:]) || !bytes.Equal(root, cp.NewRoot[:]) || !bytes.Equal(detail, receipt) || authority.CompletionReceiptDigest(tuple) != cp.ReceiptDigest || authority.FoldRoot(prior, tuple) != cp.NewRoot || p != att.Position || a != att.Position || !bytes.Equal(d, recorded) || !bytes.Equal(r, root) {
			t.Fatal("S6 receipt/audit/markers mismatch")
		}
		return cp
	}
	locate := func(chain []authority.Record, rid string) authority.Record {
		var found authority.Record
		n := 0
		for _, r := range chain {
			if r.Kind == authority.KindRecoveryAttestation {
				var p authority.RecoveryAttestationPayload
				if json.Unmarshal(r.Payload, &p) == nil && p.RecoveryID == rid {
					found = r
					n++
				}
			}
		}
		if n != 1 {
			t.Fatal("expected exact unique attestation")
		}
		return found
	}
	complete := func(rid string, gen uint64, fence string) (authority.HeadInfo, []authority.Record, authority.Record, authority.RecoveryCompletePayload) {
		if err := svc.Attest(ctx, tenant, rid, gen); err != nil {
			t.Fatalf("attest: %v", err)
		}
		before, prefix := readChain()
		att := locate(prefix, rid)
		if !before.RecoveryActive || before.ControlSlot.ID != rid || before.ControlSlot.Generation != gen || before.ControlSlot.Stage != "attested" {
			t.Fatal("attestation owner mismatch")
		}
		if err := svc.Complete(ctx, tenant, rid, gen); err != nil {
			t.Fatalf("complete: %v", err)
		}
		cp := readPG(att, rid, gen, fence, before.CompletionRoot)
		after, chain := readChain()
		if after.RecoveryActive || after.ControlSlot.Kind != "" || after.SlotHead != before.SlotHead+1 || len(chain) != len(prefix)+1 || after.CompletionCount != before.CompletionCount+1 || after.CompletionRoot != cp.NewRoot {
			t.Fatal("completion head mismatch")
		}
		for i := range prefix {
			if chain[i].Digest != prefix[i].Digest {
				t.Fatal("signed prefix changed")
			}
		}
		last := chain[len(chain)-1]
		var payload authority.RecoveryCompletePayload
		if last.Slot != before.SlotHead+1 || last.PrevDigest != prefix[len(prefix)-1].Digest || last.Kind != authority.KindRecoveryComplete || json.Unmarshal(last.Payload, &payload) != nil || payload != cp {
			t.Fatal("terminal does not match durable tuple")
		}
		return after, chain, att, cp
	}
	// Capture B0 with a new owner-authenticated observer and retain row bytes
	// outside the database across both physical restarts.
	observe := func() *pgx.Conn {
		t.Helper()
		cfg := fx.audit.Config().ConnConfig.Copy()
		cfg.RuntimeParams["search_path"] = fx.http.records.Config().ConnConfig.RuntimeParams["search_path"]
		cfg.RuntimeParams["application_name"] = "q30-image-independent-observer"
		c, e := pgx.ConnectConfig(ctx, cfg)
		if e != nil {
			t.Fatalf("fresh observer: %v", e)
		}
		return c
	}
	snapshot := func(c *pgx.Conn) (string, string, string, string, string, string, bool, uint64, uint64, []byte, []byte, authority.Digest) {
		t.Helper()
		var db, sys, schema, audits, receipts, triggers string
		var login bool
		var p, a uint64
		var d, root []byte
		err := c.QueryRow(ctx, `SELECT current_database(),system_identifier::text,current_schema() FROM pg_control_system()`).Scan(&db, &sys, &schema)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.QueryRow(ctx, `SELECT rolcanlogin FROM pg_roles WHERE rolname=$1`, fx.http.records.Config().ConnConfig.User).Scan(&login); err != nil {
			t.Fatal(err)
		}
		if err = c.QueryRow(ctx, `SELECT position,acked_position,acked_digest,completion_root FROM synthetic_authority_position WHERE tenant_id=$1`, tenant).Scan(&p, &a, &d, &root); err != nil {
			t.Fatal(err)
		}
		if err = c.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.id),'[]'::jsonb)::text FROM synthetic_recovery_audit x WHERE tenant_id=$1`, tenant).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		if err = c.QueryRow(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kind,x.position),'[]'::jsonb)::text FROM synthetic_control_acknowledgments x WHERE tenant_id=$1`, tenant).Scan(&receipts); err != nil {
			t.Fatal(err)
		}
		if err = c.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_array(c.relname,t.tgname,t.tgenabled,pg_get_triggerdef(t.oid),c.relacl::text) ORDER BY c.relname,t.tgname),'[]'::jsonb)::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND NOT t.tgisinternal AND c.relname IN ('synthetic_control_acknowledgments','synthetic_recovery_audit')`).Scan(&triggers); err != nil {
			t.Fatal(err)
		}
		var enabled int
		if err = c.QueryRow(ctx, `SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND t.tgenabled IN ('O','A') AND ((c.relname='synthetic_control_acknowledgments' AND t.tgname='control_ack_immutable') OR (c.relname='synthetic_recovery_audit' AND t.tgname='recovery_audit_immutable'))`).Scan(&enabled); err != nil || enabled != 2 {
			t.Fatalf("required immutability triggers not enabled: count=%d err=%v", enabled, err)
		}
		gov, err := records.GoverningDigest(ctx, c, tenant)
		if err != nil {
			t.Fatal(err)
		}
		return db, sys, schema, audits, receipts, triggers, login, p, a, d, root, gov
	}
	b0 := observe()
	db0, sys0, schema0, audits0, receipts0, triggers0, login0, p0, a0, d0, root0, gov0 := snapshot(b0)
	// Controller-produced ownership/preflight receipts: the row has no Docker
	// socket. Container/network and post-cleanup inventories remain controller
	// responsibilities, not claims inferred from these volume receipts.
	ownership, err := os.ReadFile(filepath.Join(filepath.Dir(rig.results), "volume-ownership.txt"))
	if err != nil {
		t.Fatalf("missing volume ownership inventory: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(ownership)), "\n")
	if len(lines) != 2 {
		t.Fatal("volume ownership inventory must contain exactly two volumes")
	}
	va, vb := strings.Fields(lines[0]), strings.Fields(lines[1])
	if len(va) != 3 || len(vb) != 3 || va[0] != "volume" || vb[0] != "volume" || !strings.HasPrefix(va[2], "pp10-run=") || va[2] != vb[2] {
		t.Fatal("volume ownership labels are inconsistent")
	}
	runID := strings.TrimPrefix(va[2], "pp10-run=")
	if runID == "" || va[1] != "pp10-"+runID+"-pga" || vb[1] != "pp10-"+runID+"-pgb" {
		t.Fatal("volume inventory identities do not match ownership labels")
	}
	preflight, err := os.ReadFile(filepath.Join(filepath.Dir(rig.results), "database-preflight.json"))
	if err != nil {
		t.Fatal(err)
	}
	var databases map[string]struct {
		Database string `json:"database"`
		System   string `json:"system_identifier"`
	}
	if json.Unmarshal(preflight, &databases) != nil || databases["pgA"].Database != db0 || databases["pgA"].System != sys0 || databases["pgB"].System == "" || databases["pgB"].System == sys0 {
		t.Fatal("database preflight identity mismatch")
	}
	t.Logf("Q30_IMAGE_OWNERSHIP run=%s volume_a=%s volume_b=%s pgA_system=%s pgB_system=%s", runID, va[1], vb[1], sys0, databases["pgB"].System)
	if err := b0.Close(ctx); err != nil {
		t.Fatal(err)
	}
	witness0 := q06q11Witness(t, fx, surfaces)
	baseHead, baseChain := readChain()
	if !login0 || triggers0 == "[]" || p0 != a0 || p0 != baseHead.AuthorityHead || len(baseHead.UnresolvedIntents) != 0 || baseHead.RecoveryActive || baseHead.ControlSlot.Kind != "" || baseHead.ActiveLineage != fx.lineage.Digest() {
		t.Fatal("B0 identity/currentness or immutability precondition failed")
	}
	t.Logf("Q30_IMAGE_CHECK_01 B0 db=%s system=%s schema=%s position=%d chain=%d", db0, sys0, schema0, p0, len(baseChain))
	drillSignal(t, rig, "q08-snapshot", "")
	drillWait(t, rig, "q08-snapshot")
	// Stop/start invalidates every pooled backend.
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	t.Log("Q30_IMAGE_CHECK_04 snapshot acknowledged")
	rid, gen, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	var firstBarrier pp10BarrierReceipt
	cap := pp10CompleteEmptyRecovery(t, fx, svc, rid, gen, &firstBarrier)
	if len(cap.Gap) != 0 || len(cap.UnresolvedIntents) != 0 {
		t.Fatal("first recovery not empty")
	}
	t.Log("Q30_IMAGE_CHECK_02 positive first drain and empty capture")
	oldHead, oldChain, oldAtt, oldCP := complete(rid, gen, cap.FenceID)
	if oldAtt.Position <= a0 {
		t.Fatal("attestation did not advance positioned head")
	}
	var oldAP authority.RecoveryAttestationPayload
	if json.Unmarshal(oldAtt.Payload, &oldAP) != nil || oldAP.PostRecoveryDigest != gov0 {
		t.Fatal("first attestation post-state differs from B0")
	}
	t.Logf("Q30_IMAGE_CHECK_03 producer=%s attestation=%s terminal=%s head=%s tuple=%s", os.Getenv("PP10_PRODUCER_SHA"), mustPP10JSON(t, oldAtt), mustPP10JSON(t, oldChain[len(oldChain)-1]), mustPP10JSON(t, oldHead), mustPP10JSON(t, oldCP))
	drillSignal(t, rig, "q08-rollback", "")
	drillWait(t, rig, "q08-rollback")
	fx.http.records.Reset()
	fx.http.identity.Reset()
	fx.guarded.Reset()
	fx.audit.Reset()
	obs := observe()
	defer obs.Close(context.Background())
	db1, sys1, schema1, audits1, receipts1, triggers1, login1, p1, a1, d1, root1, gov1 := snapshot(obs)
	if db1 != db0 || sys1 != sys0 || schema1 != schema0 || audits1 != audits0 || receipts1 != receipts0 || triggers1 != triggers0 || !login1 || p1 != p0 || a1 != a0 || !bytes.Equal(d1, d0) || !bytes.Equal(root1, root0) || gov1 != gov0 {
		t.Fatal("restored B0 identity, rows, markers, role, catalog or digest mismatch")
	}
	q06q11RequireWitness(t, fx, witness0, "Q-30 restored B0")
	var receiptCount, auditCount int
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2`, tenant, oldCP.AuditID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if receiptCount != 0 || auditCount != 0 {
		t.Fatalf("wrong image: old receipt=%d old completion audit=%d", receiptCount, auditCount)
	}
	t.Logf("Q30_IMAGE_CHECK_04 rollback acknowledged; fresh observer system=%s", sys1)
	t.Logf("Q30_IMAGE_CHECK_05 old receipt=%d old audit=%d; B0 rows retained", receiptCount, auditCount)
	restoredHead, restoredChain := readChain()
	if !reflect.DeepEqual(restoredHead, oldHead) || !reflect.DeepEqual(restoredChain, oldChain) || restoredHead.RecoveryActive || restoredHead.ControlSlot.Kind != "" || len(restoredHead.UnresolvedIntents) != 0 || restoredHead.ActiveLineage != fx.lineage.Digest() {
		t.Fatal("AC independent readback changed or owner/lineage mismatch")
	}
	t.Log("Q30_IMAGE_CHECK_06 unchanged signed AC terminal and chain")
	// Prove the real first predicate C2 before issuing any serving refusal.
	if p1 != a1 || restoredHead.AuthorityHead <= a1 {
		t.Fatal("C2 preconditions not met")
	}
	cfg := fx.http.records.Config().ConnConfig.Copy()
	serving, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("fresh serving login: %v", err)
	}
	var one int
	if err = serving.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatal("serving authentication not usable")
	}
	defer serving.Close(context.Background())
	var reason string
	records.SetGateStateDebug(func(st records.GateState, ten, detail string) {
		if ten == tenant && st == records.GateClosedConflict {
			reason = detail
		}
	})
	t.Cleanup(func() { records.SetGateStateDebug(func(records.GateState, string, string) {}) })
	if st := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); st != records.GateClosedConflict || reason != "C2-head-vs-acked" {
		t.Fatalf("first gate=%s reason=%s, expected C2", st, reason)
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	t.Log("Q30_IMAGE_CHECK_07 C2 closed on usable serving sessions")
	// Independent absence check before C8: the authenticated chain carries
	// bridge provenance in recovery attestations, not in a separate SQL
	// bridge table. Historical replay also writes a local step receipt in
	// synthetic_recovery_steps, keyed by historical attestation position.
	// Reject even a partially matching or orphaned AC bridge/prepare.
	oldTerminal := oldChain[len(oldChain)-1]
	oldBridgeStepID := fmt.Sprintf("historical-bridge-%020d", oldAtt.Position)
	bridgeEntries, bridgePrepares := 0, 0
	for _, rec := range restoredChain {
		switch rec.Kind {
		case authority.KindRecoveryAttestation:
			var att authority.RecoveryAttestationPayload
			if json.Unmarshal(rec.Payload, &att) != nil {
				t.Fatal("malformed attestation in verified bridge scan")
			}
			if len(att.CompletionProvenance) == 0 {
				continue
			}
			var b authority.HistoricalCompletionBridge
			if json.Unmarshal(att.CompletionProvenance, &b) != nil || b.Version != "pp10-historical-completion-bridge-v1" {
				t.Fatal("malformed bridge provenance in verified chain")
			}
			for _, entry := range b.Completions {
				if entry.RecoveryID == rid || entry.AttestationPosition == oldAtt.Position || entry.AttestationDigest == oldAtt.Digest || entry.CompletionSlot == oldTerminal.Slot || entry.CompletionDigest == oldTerminal.Digest {
					bridgeEntries++
				}
			}
		case authority.KindReplayPrepare:
			var p authority.ReplayPreparePayload
			if json.Unmarshal(rec.Payload, &p) != nil {
				t.Fatal("malformed replay prepare in verified bridge scan")
			}
			if p.Operation != "historical_bridge" {
				continue
			}
			// Fail closed: a historical_bridge prepare whose step identity is
			// derived from the old attestation position binds the old
			// completion even when Affected is absent, null or malformed.
			if p.StepID == oldBridgeStepID {
				bridgePrepares++
				continue
			}
			var source struct {
				Position uint64                                    `json:"attestation_position"`
				Digest   authority.Digest                          `json:"attestation_digest"`
				Bridge   authority.HistoricalCompletionBridgeEntry `json:"bridge"`
			}
			if json.Unmarshal(p.Affected, &source) != nil {
				// Ambiguous Affected shape on a historical_bridge prepare is
				// superseding evidence, not absence.
				bridgePrepares++
				continue
			}
			// Fully populated, nonzero and mutually consistent top-level and
			// nested identities are required; any zero or partial identity is
			// ambiguous evidence for the old bridge and counts (fail closed).
			if source.Position == 0 || source.Digest == authority.ZeroDigest ||
				source.Bridge.AttestationPosition == 0 || source.Bridge.AttestationDigest == authority.ZeroDigest ||
				source.Bridge.CompletionSlot == 0 || source.Bridge.CompletionDigest == authority.ZeroDigest ||
				source.Bridge.RecoveryID == "" || source.Bridge.FenceID == "" ||
				source.Position != source.Bridge.AttestationPosition ||
				source.Digest != source.Bridge.AttestationDigest {
				bridgePrepares++
				continue
			}
			// Explicit bindings to the old completion via ANY identity surface
			// (top-level or nested attestation, recovery/fence identity, or the
			// old terminal slot/digest) count as superseding evidence.
			if source.Position == oldAtt.Position || source.Digest == oldAtt.Digest ||
				source.Bridge.AttestationPosition == oldAtt.Position || source.Bridge.AttestationDigest == oldAtt.Digest ||
				source.Bridge.RecoveryID == rid || source.Bridge.CompletionSlot == oldTerminal.Slot ||
				source.Bridge.CompletionDigest == oldTerminal.Digest {
				bridgePrepares++
			}
		}
	}
	var localBridgeSteps int
	if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_steps WHERE tenant_id=$1 AND step_id=$2`, tenant, oldBridgeStepID).Scan(&localBridgeSteps); err != nil {
		t.Fatal(err)
	}
	if bridgeEntries != 0 || bridgePrepares != 0 || localBridgeSteps != 0 {
		t.Fatalf("old completion has superseding bridge evidence: chain_entries=%d prepares=%d local_steps=%d", bridgeEntries, bridgePrepares, localBridgeSteps)
	}
	t.Logf("Q30_IMAGE_BRIDGE_ABSENCE old_position=%d old_digest=%s terminal_slot=%d chain_entries=%d prepares=%d synthetic_recovery_steps=%d", oldAtt.Position, oldAtt.Digest, oldTerminal.Slot, bridgeEntries, bridgePrepares, localBridgeSteps)
	tx, err := fx.guarded.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var locked bool
	if err = tx.QueryRow(ctx, `SELECT true FROM tenants WHERE id=$1 FOR NO KEY UPDATE`, tenant).Scan(&locked); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	err = records.VerifyCommittedCompletionHistory(ctx, tx, tenant, restoredChain, restoredHead)
	if err == nil || err.Error() != "historical completion lacks local receipt and authenticated superseding bridge" {
		_ = tx.Rollback(ctx)
		t.Fatalf("C8 diagnostic mismatch: %v", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("Q30_IMAGE_CHECK_08 exact C8 diagnostic (not serving cause)")
	rid2, gen2, err := svc.Admission(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	admitted, _ := readChain()
	if rid2 == "" || rid2 == rid || gen2 <= gen || !admitted.RecoveryActive || admitted.ControlSlot.ID != rid2 || admitted.ControlSlot.Generation != gen2 || admitted.ControlSlot.Stage != "admitted" {
		t.Fatal("new recovery ownership mismatch")
	}
	if st := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); st != records.GateRecoveryPending {
		t.Fatalf("pending gate=%s", st)
	}
	if err = serving.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatal("serving witness lost before drain")
	}
	for _, surface := range surfaces {
		drillRequireClosedRelease(t, fx, surface)
	}
	if err = serving.Close(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("Q30_IMAGE_CHECK_09 new owner pending; live serving refusals")
	var barrier pp10BarrierReceipt
	cap2 := pp10CompleteEmptyRecovery(t, fx, svc, rid2, gen2, &barrier)
	if len(cap2.Gap) != 1 || cap2.Gap[0].Digest != oldAtt.Digest || cap2.Gap[0].Position != oldAtt.Position || cap2.Gap[0].Kind != authority.KindRecoveryAttestation || len(cap2.UnresolvedIntents) != 0 || cap2.BaselineDigest != oldAP.PostRecoveryDigest {
		t.Fatal("captured gap or historical projected image differs")
	}
	decisionRows := func() []string {
		t.Helper()
		var out []string
		for _, table := range []string{"synthetic_membership_audit", "synthetic_inspection_audit", "synthetic_read_decisions"} {
			var rows string
			if err := obs.QueryRow(ctx, "SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY to_jsonb(x)::text),'[]'::jsonb)::text FROM "+table+" x WHERE tenant_id=$1", tenant).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			out = append(out, rows)
		}
		return out
	}
	beforeDecisionRows := decisionRows()
	if err = svc.ReplayHistorical(ctx, tenant, rid2, cap2.FenceID, oldAtt.Position); err != nil {
		t.Fatalf("historical replay: %v", err)
	}
	if !reflect.DeepEqual(beforeDecisionRows, decisionRows()) {
		t.Fatal("historical replay imported or changed decision audits")
	}
	t.Log("Q30_IMAGE_CHECK_10 positive second drain and exact historical replay")
	completionAudits := func() int {
		return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND action='completion'`, tenant)
	}
	recoveryAcks := func() int {
		return pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation'`, tenant)
	}
	beforeAudits, beforeAcks := completionAudits(), recoveryAcks()
	head2, chain2, att2, cp2 := complete(rid2, gen2, cap2.FenceID)
	afterAudits, afterAcks := completionAudits(), recoveryAcks()
	if afterAudits != beforeAudits+1 || afterAcks != beforeAcks+1 {
		t.Fatalf("second S6 counts: audits %d->%d, acknowledgments %d->%d; want one each", beforeAudits, afterAudits, beforeAcks, afterAcks)
	}
	for i := range oldChain {
		if chain2[i].Digest != oldChain[i].Digest {
			t.Fatal("new recovery altered historical prefix")
		}
	}
	var ap authority.RecoveryAttestationPayload
	var bridge authority.HistoricalCompletionBridge
	if json.Unmarshal(att2.Payload, &ap) != nil || json.Unmarshal(ap.CompletionProvenance, &bridge) != nil || bridge.Version != "pp10-historical-completion-bridge-v1" || bridge.CurrentProjectedDigest != ap.PostRecoveryDigest || len(bridge.Completions) != 1 {
		t.Fatal("missing exact historical bridge")
	}
	entry := bridge.Completions[0]
	histories, err := authority.HistoricalReplayDigestsFor(oldChain, map[string]bool{rid: true})
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(oldAtt.Payload, &oldAP) != nil || entry.RecoveryID != rid || entry.FenceID != cap.FenceID || entry.AttestationPosition != oldAtt.Position || entry.AttestationDigest != oldAtt.Digest || entry.CompletionSlot != oldTerminal.Slot || entry.CompletionDigest != oldTerminal.Digest || entry.CompletionReceipt != oldCP.ReceiptDigest || entry.CompletionRoot != oldCP.NewRoot || entry.ReplayHistoryDigest != histories[oldAtt.Position] || entry.PostRecoveryDigest != oldAP.PostRecoveryDigest || entry.PostRecoveryDigest != bridge.CurrentProjectedDigest || cp2.PriorRoot != oldCP.NewRoot {
		t.Fatal("historical bridge ancestry mismatch")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position); n != 0 {
		t.Fatal("old receipt was recreated")
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1 AND id::text=$2 AND action='completion' AND outcome='allow' AND detail_digest=$3`, tenant, oldCP.AuditID, oldCP.ReceiptDigest[:]); n != 0 {
		t.Fatal("old completion audit binding reappeared")
	}
	// Exact retry must be a readback, not another completion or mutation of
	// the already committed terminal, receipt, markers, or matched audit.
	readPayload := func() string {
		var raw string
		if err := fx.audit.QueryRow(ctx, `SELECT completion_payload::text FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, att2.Position).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		return raw
	}
	payloadBefore := readPayload()
	posBefore, ackBefore, digestBefore, rootBefore := pp10ImageMarkers(t, fx)
	// Count every tenant recovery audit, including non-completion actions and
	// each outcome class; count all control acknowledgments independently.
	retryInventory := func() (int, int, string) {
		t.Helper()
		var audits, receipts int
		var classes string
		if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_recovery_audit WHERE tenant_id=$1`, tenant).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		if err := obs.QueryRow(ctx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1`, tenant).Scan(&receipts); err != nil {
			t.Fatal(err)
		}
		if err := obs.QueryRow(ctx, `SELECT coalesce(jsonb_agg(jsonb_build_array(action,outcome,n) ORDER BY action,outcome),'[]'::jsonb)::text FROM (SELECT action,outcome,count(*) AS n FROM synthetic_recovery_audit WHERE tenant_id=$1 GROUP BY action,outcome) classes`, tenant).Scan(&classes); err != nil {
			t.Fatal(err)
		}
		return audits, receipts, classes
	}
	allAuditsBefore, allReceiptsBefore, classesBefore := retryInventory()
	if err := svc.Complete(ctx, tenant, rid2, gen2); err != nil {
		t.Fatalf("exact second completion retry: %v", err)
	}
	retryHead, retryChain := readChain()
	if retryHead.RecoveryActive || retryHead.ControlSlot.Kind != "" || retryHead.SlotHead != head2.SlotHead || retryHead.AuthorityHead != head2.AuthorityHead || retryHead.AuthorityHeadDigest != head2.AuthorityHeadDigest || retryHead.CompletionCount != head2.CompletionCount || retryHead.CompletionRoot != head2.CompletionRoot || len(retryChain) != len(chain2) {
		t.Fatal("exact retry changed the completion head or chain length")
	}
	for i := range chain2 {
		if retryChain[i].Digest != chain2[i].Digest {
			t.Fatal("exact retry changed the signed chain or terminal")
		}
	}
	if readPG(att2, rid2, gen2, cap2.FenceID, cp2.PriorRoot) != cp2 || readPayload() != payloadBefore {
		t.Fatal("exact retry changed the committed second S6 receipt/audit tuple")
	}
	posAfter, ackAfter, digestAfter, rootAfter := pp10ImageMarkers(t, fx)
	if posAfter != posBefore || ackAfter != ackBefore || !bytes.Equal(digestAfter, digestBefore) || !bytes.Equal(rootAfter, rootBefore) {
		t.Fatal("exact retry changed durable markers")
	}
	allAuditsAfter, allReceiptsAfter, classesAfter := retryInventory()
	if allAuditsAfter != allAuditsBefore || allReceiptsAfter != allReceiptsBefore || classesAfter != classesBefore {
		t.Fatalf("exact retry changed tenant audit/receipt inventory: audits %d->%d receipts %d->%d classes_before=%s classes_after=%s", allAuditsBefore, allAuditsAfter, allReceiptsBefore, allReceiptsAfter, classesBefore, classesAfter)
	}
	t.Logf("Q30_IMAGE_RETRY_INVENTORY audits=%d receipts=%d audit_classes=%s", allAuditsAfter, allReceiptsAfter, classesAfter)
	if finalAudits, finalAcks := completionAudits(), recoveryAcks(); finalAudits != afterAudits || finalAcks != afterAcks {
		t.Fatalf("exact retry changed counts: audits %d->%d, acknowledgments %d->%d", afterAudits, finalAudits, afterAcks, finalAcks)
	}
	if n := pp10RowCount(t, fx, `SELECT count(*) FROM synthetic_control_acknowledgments WHERE tenant_id=$1 AND kind='recovery_attestation' AND position=$2`, tenant, oldAtt.Position); n != 0 {
		t.Fatal("exact retry recreated the missing old receipt")
	}
	if state := records.NewAuthorityGate(fx.serving).GateStateFor(ctx, fx.guarded, tenant); state != records.GateOpenCurrent {
		t.Fatalf("guarded pre-readmission gate=%s", state)
	}
	if finalHead, _ := readChain(); finalHead.RecoveryActive || finalHead.ControlSlot.Kind != "" {
		t.Fatal("owner retained before readmission")
	}
	t.Log("Q30_IMAGE_CHECK_11 bridge, S6 and exact retry")
	pp10ReopenAfterQualification(t, fx, barrier)
	for _, s := range surfaces {
		q06SurfaceRead(t, fx, s)
	}
	t.Log("Q30_IMAGE_CHECK_12 guarded OPEN_CURRENT before readmission, exact positive projections")
	return "physical older image: C2 refusal; independent C8 diagnostic; authenticated bridge and guarded readmission"
}
