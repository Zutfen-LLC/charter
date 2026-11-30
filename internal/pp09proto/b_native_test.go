//go:build pp09proto

// Group B — native evidence authority. Maps to ADR §2 (stage and verify)
// and the authorities table; inherited gates EQ-01/EQ-03/CA-02. Claims
// about SeaweedFS come only from the real pinned backend through the
// production transport; the relay injects transport-level faults only.

package pp09proto

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

func TestPP09B1StagingAndExactVersionReadback(t *testing.T) {
	l := newLab(t)
	res := l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", "a1")
	// Actual native version identity.
	if res.VersionID == "" || adm.VersionID != res.VersionID {
		t.Fatalf("version identity not bound: %q vs %q", adm.VersionID, res.VersionID)
	}
	v, err := l.native.rt.Read(ctx, adm.Key, adm.VersionID)
	if err != nil {
		t.Fatalf("exact read: %v", err)
	}
	// Bytes and digest: the marker payload digest equals the request
	// payload digest.
	if v.ID != adm.VersionID {
		t.Fatalf("readback identity mismatch")
	}
	if _, err := l.native.signer.verifyMarker(v.Data, l.deployment, "t1", "turn-001", "a1", adm.OpID, 1, predecessorDigest(res.Reservation), adm.PayloadDigest); err != nil {
		t.Fatalf("signed coordinates: %v", err)
	}
	// Required preservation state.
	if v.Mode != "COMPLIANCE" || !v.Until.After(time.Now().Add(23*time.Hour)) {
		t.Fatalf("retention state: mode=%s until=%v", v.Mode, v.Until)
	}
	// Predecessor relationship: first admission has the empty-head
	// predecessor digest.
	if !strings.Contains(string(v.Data), `"predecessor"`) {
		t.Fatal("marker missing predecessor binding")
	}
}

func TestPP09B2IndependentNativeVeto(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	// Arm a read failure for the TARGET admission's exact version: the
	// otherwise eligible operation must be refused before logical commit.
	// Stage manually so the fault only affects the readback.
	ctx, cancel := l.ctx()
	r := req("t1", "turn-001", "a2", "req-a2", 2)
	res, err := l.service.reserve(ctx, r)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	staged, err := l.service.stage(ctx, res, r)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	l.native.relay.FailRead(staged.key, staged.versionID, -1)
	if err := l.service.verifyStaged(ctx, res, staged); err == nil {
		t.Fatal("readback must fail under the injected exact-read failure")
	} else if !strings.Contains(err.Error(), "readback") && !strings.Contains(err.Error(), "exact-version") {
		t.Fatalf("unexpected readback failure shape: %v", err)
	}
	cancel()
	ctx2 := mustCtx(t)
	// The full protocol path vetoes: stage the target first, arm its exact
	// read failure, then resume the protocol by request identity.
	r3 := req("t1", "turn-001", "a3", "req-a3", 3)
	res3, err := l.service.reserve(ctx2, r3)
	if err != nil {
		t.Fatalf("reserve a3: %v", err)
	}
	staged3, err := l.service.stage(ctx2, res3, r3)
	if err != nil {
		t.Fatalf("stage a3: %v", err)
	}
	l.native.relay.FailRead(staged3.key, staged3.versionID, -1)
	if _, err := l.service.Admit(ctx2, r3); err == nil {
		t.Fatal("admission must be vetoed")
	} else if !strings.Contains(err.Error(), "native evidence veto") && !strings.Contains(err.Error(), "unreadable on resume") {
		// Both shapes are the independent native veto: the readback
		// verification failure inside the protocol, or the unreadable
		// staged version discovered while resuming by stable identity.
		// Either way the refusal happens before logical commit.
		t.Fatalf("veto classification missing: %v", err)
	}
	if adm, _ := l.ledger.Admission(ctx2, "t1", "turn-001", "a3"); adm != nil {
		t.Fatal("vetoed operation created membership")
	}
	if commits, _ := l.journal.Commits(); len(commits) != 1 {
		t.Fatalf("journal commits %d, want 1", len(commits))
	}
	if n, _ := l.receiver.EffectCount(); n != 1 {
		t.Fatalf("effect count %d, want 1", n)
	}
}

func TestPP09B3ConservativeAmbiguousWrite(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// Drop the PUT response after the real server commits it.
	key := Key(l.deployment, "t1", "turn-001", "a1")
	l.native.relay.DropPutAck(key, 1)
	res, err := l.service.reserve(ctx, req("t1", "turn-001", "a1", "req-a1", 1))
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	staged, err := l.service.stage(ctx, res, req("t1", "turn-001", "a1", "req-a1", 1))
	if err != nil {
		t.Fatalf("lost-ACK resolution failed: %v", err)
	}
	if staged.versionID == "" {
		t.Fatal("lost-ACK resolution produced no version identity")
	}
	// Exactly one version exists at the exact coordinate and it is ours.
	refs, err := l.native.rt.Versions(ctx, key)
	if err != nil || len(refs) != 1 || refs[0].VersionID != staged.versionID {
		t.Fatalf("post-resolution observation: %v %+v", err, refs)
	}
	// The protocol completes from the reconciled write.
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	if refs, _ := l.native.rt.Versions(ctx, key); len(refs) != 1 {
		t.Fatalf("duplicate physical version after lost-ACK completion: %d", len(refs))
	}
}

func TestPP09B3bAmbiguousForeignVersionRefuses(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	key := Key(l.deployment, "t1", "turn-001", "a1")
	// A foreign unconditional write lands at the exact coordinate before
	// the protocol's conditional create: the conditional create then
	// conflicts, which is a refusal, not a silent overwrite.
	if _, err := l.native.PutUnconditional(ctx, key, []byte("foreign-early")); err != nil {
		t.Fatalf("foreign write: %v", err)
	}
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a1", "req-a1", 1)); err == nil {
		t.Fatal("conditional create must refuse over a foreign version")
	} else if !strings.Contains(err.Error(), "staging refused") {
		t.Fatalf("unexpected refusal shape: %v", err)
	}
	if adm, _ := l.ledger.Admission(ctx, "t1", "turn-001", "a1"); adm != nil {
		t.Fatal("foreign write created membership")
	}
}

func TestPP09B4OrphansAccountedAndCharged(t *testing.T) {
	l := newLab(t)
	l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	// Interrupt after staging: the physical write is charged as an
	// accounted orphan until exact removal.
	l.service.ArmCrash("after_stage")
	ctx, cancel := l.ctx()
	if _, err := l.service.Admit(ctx, req("t1", "turn-001", "a2", "req-a2", 2)); !IsCrash(err) {
		t.Fatalf("interrupt: %v", err)
	}
	cancel()
	ctx = mustCtx(t)
	res, err := l.service.reserve(ctx, req("t1", "turn-001", "a2", "req-a2", 2))
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if res.Status != resStaged || res.StagedVersion == "" {
		t.Fatalf("staged reservation not durable: %+v", res)
	}
	// Refuse the operation (simulate an abandoned write): the physical
	// version becomes an orphan.
	if err := l.ledger.UpdateReservationStatus(ctx, res.OpID, resRefused); err != nil {
		t.Fatalf("refuse: %v", err)
	}
	reports, complete, err := l.reconciler.ReconcileTurn(ctx, "t1", "turn-001")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	orphans := 0
	for _, rep := range reports {
		if rep.State == StateOrphan {
			orphans++
			if rep.VersionID != res.StagedVersion {
				t.Fatalf("orphan identity mismatch: %+v", rep)
			}
		}
		if rep.State == StateVersionAbsent || rep.State == StateUnknown {
			t.Fatalf("orphan misclassified as %s: %+v", rep.State, rep)
		}
	}
	if orphans != 1 {
		t.Fatalf("orphan count %d, want 1 (reports %+v)", orphans, reports)
	}
	if complete {
		t.Fatal("orphan reported complete")
	}
}

func TestPP09B5ExactIdentityRestorationLimit(t *testing.T) {
	l := newLab(t)
	ctx := mustCtx(t)
	// A short-retention fixture member that becomes genuinely absent after
	// expiry and authorized deletion.
	fixture, fixtureBody := l.fixtureAdmit(t, "t2", "turn-003", "f1", "req-fixture-f1", 7)
	l.ledger.AddPlan(ctx, "t2", fixture.Key, fixture.VersionID, "operator-1")
	if err := l.reconciler.DisposeShared(ctx, "t2", fixture.Key, fixture.VersionID); err == nil {
		t.Fatal("deletion must be refused while retention is active")
	}
	// Wait for the short synthetic retention to expire.
	time.Sleep(7 * time.Second)
	if err := l.reconciler.DisposeShared(ctx, "t2", fixture.Key, fixture.VersionID); err != nil {
		t.Fatalf("authorized disposal after expiry: %v", err)
	}
	// The version is now genuinely absent: verified absence classification.
	if _, err := l.native.rt.Read(ctx, fixture.Key, fixture.VersionID); !errors.Is(err, s3transport.ErrObjectAbsent) {
		t.Fatalf("expected verified absence, got %v", err)
	}
	// The expected-set classifies the disposed member as a plan-backed gap.
	reports, _, err := l.reconciler.ReconcileTurn(ctx, "t2", "turn-003")
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	found := false
	for _, rep := range reports {
		if rep.Slot == "f1" {
			found = true
			if rep.State != StatePlanBacked {
				t.Fatalf("post-disposal classification: %s, want plan-backed", rep.State)
			}
		}
	}
	if !found {
		t.Fatalf("disposed member missing from reconciliation: %+v", reports)
	}
	// Re-uploading equal bytes produces a NEW version identity: not a
	// restoration. The refusal is the demonstrated property (the attempt
	// leaves the new version as further unaccounted debris, which the
	// expected-set then reports rather than accepting as a restore).
	if err := l.reconciler.RestoreExactIdentity(ctx, fixture.Key, fixture.VersionID, fixtureBody); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("restoration must refuse: %v", err)
	}
}

func TestPP09B6NativePreservationControl(t *testing.T) {
	l := newLab(t)
	res := l.admitOK(t, req("t1", "turn-001", "a1", "req-a1", 1))
	ctx := mustCtx(t)
	// Deletion of an actively retained (1-day COMPLIANCE) version is
	// refused by the native backend through the production transport.
	err := l.native.rc.DeleteVersion(ctx, res.Admission.Key, res.Admission.VersionID)
	if err == nil || !errors.Is(err, s3transport.ErrObjectProtected) {
		t.Fatalf("protected deletion must be refused: %v", err)
	}
	// Original bytes and retention readback unchanged.
	v, err := l.native.rt.Read(ctx, res.Admission.Key, res.Admission.VersionID)
	if err != nil || v.Mode != "COMPLIANCE" || len(v.Data) == 0 {
		t.Fatalf("protected version unreadable after refused deletion: %v %+v", err, v)
	}
}
