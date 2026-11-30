package records_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence"
	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
	"github.com/Zutfen-LLC/charter/internal/records"
)

// Maintainer review round 2 on PR #49 (issue #46). These regressions drive
// the REAL retained backend (real Admit/Append, real inventory and
// enumeration walks) through the REAL records lifecycle (hold establishment,
// disposal) against real PostgreSQL, with the same deterministic
// listing/ref-read divergence fixtures as the round-1 tests:
//
//   - Finding 1 (CRITICAL): a durably plan-backed vanished admission
//     combined with an independently unverifiable surviving slot. The
//     reviewed head accepted the namespace enumeration's refs as VERIFIED
//     (or coverage as complete) once the vanished admissions resolved
//     against their plans, erasing the slot's independent unknown
//     references - resolving one class of uncertainty resolved the other.
//   - Finding 2 (HIGH): exact-version reconciliation truncation - a
//     partially authorized multi-version admission loss reconciled through
//     the one planned version; delete-marker tombstones misclassified as
//     vanished admission data (wedging legitimate plan-backed mixed
//     listings); a vanished version coexisting with a valid candidate
//     silently omitted.

// addListingRef injects an extra listing ref for an admission key: a live
// (non-delete-marker) ref whose exact-version read reports verified absence
// (the marker-loss state), or a delete-marker tombstone.
func (h *retainedHybrid) addListingRef(key, version string, deleteMarker bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.extra = append(h.extra, s3transport.Ref{Key: key, VersionID: version, DeleteMarker: deleteMarker})
}

// appendObjectSlot appends one mid-chain event of an unknown MINOR type whose
// payload references the given already-staged objects: the appended slot's
// commit is then the ONLY place this turn references those exact versions.
func (f *rrfx) appendObjectSlot(turn string, objects [][]byte) {
	f.t.Helper()
	ctx := f.ctx()
	evs, err := f.be.Load(ctx, f.tenant, turn)
	if err != nil {
		f.t.Fatalf("load of %s before append: %v", turn, err)
	}
	prev := evs[len(evs)-1]
	var refs []any
	for _, o := range objects {
		refs = append(refs, map[string]any{"sha256": evidence.SHA256(o), "bytes": len(o)})
	}
	recorded := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	recorded = recorded.Add(time.Duration(len(evs)) * time.Second)
	ev := evidence.Event{
		"schema_version": "1.0.0",
		"tenant_id":      f.tenant, "project_id": f.p1, "matter_id": f.m1, "turn_id": turn,
		"seq": int64(len(evs)), "type": "model_probe",
		"actor":       map[string]any{"kind": "service", "id": "synthetic"},
		"payload":     map[string]any{"objects": refs},
		"prev_hash":   prev["event_hash"],
		"recorded_at": recorded.Format("2006-01-02T15:04:05.000Z"),
	}
	if err := evidence.Seal(ev); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.be.Append(ctx, ev); err != nil {
		f.t.Fatalf("append to %s: %v", turn, err)
	}
}

// appendTerminalSlot appends the terminal event so the turn is
// disposal-eligible and sweepable.
func (f *rrfx) appendTerminalSlot(turn string) {
	f.t.Helper()
	ctx := f.ctx()
	evs, err := f.be.Load(ctx, f.tenant, turn)
	if err != nil {
		f.t.Fatalf("load of %s before terminal append: %v", turn, err)
	}
	prev := evs[len(evs)-1]
	recorded := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	recorded = recorded.Add(time.Duration(len(evs)) * time.Second)
	ev := evidence.Event{
		"schema_version": "1.0.0",
		"tenant_id":      f.tenant, "project_id": f.p1, "matter_id": f.m1, "turn_id": turn,
		"seq": int64(len(evs)), "type": evidence.TypeTurnInterrupted,
		"actor":       map[string]any{"kind": "service", "id": "synthetic"},
		"payload":     map[string]any{"reason": "synthetic terminal", "disclosure": evidence.DisclosureNone},
		"prev_hash":   prev["event_hash"],
		"recorded_at": recorded.Format("2006-01-02T15:04:05.000Z"),
	}
	if err := evidence.Seal(ev); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.be.Append(ctx, ev); err != nil {
		f.t.Fatalf("terminal append to %s: %v", turn, err)
	}
}

// corruptEventSlot breaks the signature of one event-slot version while
// keeping it listed and READABLE: the independently unverifiable surviving
// slot of finding 1 (its object references become unknown).
func (f *rrfx) corruptEventSlot(turn string, seq uint64) {
	f.t.Helper()
	key := "charter/v1/dep/" + f.tenant + "/events/" + turn + "/" + strconv.FormatUint(seq, 10)
	f.mem.mu.Lock()
	defer f.mem.mu.Unlock()
	versions := f.mem.objects[key]
	if len(versions) == 0 {
		f.t.Fatalf("no versions listed under %s", key)
	}
	for id, v := range versions {
		if len(v.Data) == 0 {
			f.t.Fatalf("slot %s version %s has no bytes to corrupt", key, id)
		}
		v.Data[len(v.Data)-1] ^= 0xff
		f.mem.objects[key][id] = v
	}
}

// stageObjectDirect stores a content-addressed object outside any admission
// so a later appended slot can be its ONLY referencing commit.
func (f *rrfx) stageObjectDirect(data []byte) string {
	f.t.Helper()
	key := f.objectKey(evidence.SHA256(data))
	version, err := f.mem.Create(f.ctx(), key, data, time.Now().UTC().Add(time.Hour))
	if err != nil {
		f.t.Fatal(err)
	}
	return version
}

// deleteObjectDirect removes a content-addressed object's exact version
// through the storage primitive (an unauthorized physical loss in these
// fixtures).
func (f *rrfx) deleteObjectDirect(data []byte) {
	f.t.Helper()
	key := f.objectKey(evidence.SHA256(data))
	version := f.mem.objectVersion(key)
	if version == "" {
		f.t.Fatal("object version missing before the injected deletion")
	}
	if err := f.mem.DeleteVersion(f.ctx(), key, version); err != nil {
		f.t.Fatalf("injected object deletion: %v", err)
	}
}

// ---------------- Finding 1: independent incompleteness is never resolved by
// ---------------- vanished-admission reconciliation

// A plan-backed vanished admission (interrupted disposal, plan committed
// before any deletion) combined with an independently unverifiable surviving
// slot: coverage must REFUSE. The reviewed head resolved the vanished
// admission against its plan and then accepted the enumeration's refs as the
// live coverage side, erasing the corrupt slot's unknown references - the
// hold went EFFECTIVE over a record whose evidence object referenced only by
// that slot was already gone, and nothing reported it (false coverage).
func TestUnverifiableSlotNotResolvedByPlanBackedVanishedAdmission(t *testing.T) {
	f := newRealRfx(t)
	o1 := []byte("coverage-turn-input")
	o2 := []byte("coverage-slot-only-object")
	turn := f.admitTurn("coverme", f.u["alice"], [][]byte{o1}, false)
	f.stageObjectDirect(o2)
	f.appendObjectSlot(turn, [][]byte{o2})
	f.appendTerminalSlot(turn)
	f.sweepAs("carol")
	officer := f.principal("erin")
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, turn, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge: %s %v", outcome, err)
	}
	// The durable plan is committed from an enumeration that does not govern
	// the appended slot's object reference: the plan authorizes the admission
	// marker's exact version (so its loss is plan-backed) but the slot's
	// object references are governed by nothing durable.
	o2Key := f.objectKey(evidence.SHA256(o2))
	outcome := ""
	if err := f.rs.FinishPurgePlanTx(f.ctx(), ptrPrincipal(f.principal("erin")), f.tenant, turn, func(ctx context.Context) ([]evidence.VersionRef, error) {
		refs, err := f.be.TurnDisposalRefs(ctx, f.tenant, turn)
		if err != nil {
			return nil, err
		}
		var out []evidence.VersionRef
		for _, r := range refs {
			if r.Key == o2Key {
				continue
			}
			out = append(out, r)
		}
		return out, nil
	}, &outcome); err != nil {
		f.t.Fatal(err)
	}
	// Plan-backed marker loss (the plan names the admission's exact version).
	f.vanishTurnAdmission("coverme")
	// The surviving slot becomes independently unverifiable, and the object
	// it alone referenced is physically gone.
	f.corruptEventSlot(turn, 1)
	f.deleteObjectDirect(o2)
	_, err := f.placeHold("carol", "independent incompleteness coverage", f.u["alice"])
	if err == nil {
		f.t.Fatal("hold went EFFECTIVE while the namespace enumeration is independently incomplete: resolving the plan-backed vanished admission erased the unverifiable slot's unknown references (its object is gone and unreported)")
	}
}

// The shared-reference deletion safeguard under the same combination: the
// sibling's only reference to the shared exact version lives in a slot that
// is now independently unverifiable, and a plan-backed vanished admission of
// a third turn makes the reviewed head's fallback "resolve" the unknowns and
// return a VERIFIED reference set without the shared version - authorizing
// its irreversible deletion.
func TestUnverifiableSlotNotResolvedByPlanBackedVanishedAdmissionFence(t *testing.T) {
	f := newRealRfx(t)
	shared := []byte("fence-shared-input")
	owner := f.admitTurn("owner", f.u["alice"], [][]byte{shared}, true)
	sibling := f.admitTurn("sibling", f.u["alice"], [][]byte{[]byte("sibling-input")}, false)
	f.appendObjectSlot(sibling, [][]byte{shared}) // the ONLY place the sibling references the shared version
	f.appendTerminalSlot(sibling)
	vanisher := f.admitTurn("vanisher", f.u["alice"], [][]byte{[]byte("vanisher-input")}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	// The vanisher's disposal plan is committed (phase 1) and the delete
	// phase is interrupted before any deletion: its later marker loss is
	// durably plan-backed.
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, vanisher, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge (vanisher): %s %v", outcome, err)
	}
	f.mem.failDelete = errSyntheticDeleteInterruption{}
	if _, _, err := f.svc.FinishPurge(f.ctx(), &officer, vanisher); err == nil {
		f.t.Fatal("the interrupted finish must report the injected failure")
	}
	f.mem.failDelete = nil
	// Plan-backed marker loss of the vanisher's admission.
	f.vanishTurnAdmission("vanisher")
	// The sibling's slot 1 becomes independently unverifiable while its
	// shared reference is unknown to every enumeration.
	f.corruptEventSlot(sibling, 1)
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, owner, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge (owner): %s %v", outcome, err)
	}
	_, _, err := f.svc.FinishPurge(f.ctx(), &officer, owner)
	if err == nil {
		f.t.Fatal("disposal COMPLETED although a sibling's reference set is independently incomplete: the plan-backed vanished admission resolved the unknown-admission class and the unverifiable slot's shared reference was erased from the fence")
	}
	key := f.objectKey(evidence.SHA256(shared))
	version := f.mem.objectVersion(key)
	if version == "" {
		f.t.Fatal("shared object version missing before the disposal attempt")
	}
	if !f.mem.present(key, version) {
		f.t.Fatal("the shared exact version referenced only by the independently unverifiable slot was irreversibly deleted")
	}
}

// errSyntheticDeleteInterruption is the injected delete-phase failure (a
// distinct type so the fixture does not import errors just for this).
type errSyntheticDeleteInterruption struct{}

func (errSyntheticDeleteInterruption) Error() string { return "synthetic delete-phase interruption" }

// ---------------- Finding 2: exact-version reconciliation truncation

// Multiple vanished exact versions under ONE admission key, durable
// authorization covering only one: the tenant's admission population is NOT
// complete, and every completeness-dependent effect must refuse. The
// reviewed head reported only the first listed version as the gap, so the
// reconciliation authorized the loss through the one planned version and an
// unrelated disposal completed over the falsely complete population.
func TestMultipleVanishedVersionsPartialAuthorizationRefusesDisposal(t *testing.T) {
	f := newRealRfx(t)
	target := f.admitTurn("target", f.u["alice"], [][]byte{[]byte("target-input")}, true)
	multi := f.admitTurn("multi", f.u["alice"], [][]byte{[]byte("multi-input")}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	// The multi-version turn's plan authorizes its admission's real exact
	// version only (interrupted disposal, no deletions).
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, multi, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge (multi): %s %v", outcome, err)
	}
	f.mem.failDelete = errSyntheticDeleteInterruption{}
	if _, _, err := f.svc.FinishPurge(f.ctx(), &officer, multi); err == nil {
		f.t.Fatal("the interrupted finish must report the injected failure")
	}
	f.mem.failDelete = nil
	multiKey, _ := f.admissionRefOf("multi")
	// Two vanished versions under the one admission key: the planned real
	// version and a second listed version no plan row names. The ghost sorts
	// after the real version so the reviewed head's first-ref gap reported
	// the planned one.
	f.vanishTurnAdmission("multi")
	f.mem.addListingRef(multiKey, "v90000001", false)
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, target, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge (target): %s %v", outcome, err)
	}
	if _, _, err := f.svc.FinishPurge(f.ctx(), &officer, target); err == nil {
		f.t.Fatal("disposal COMPLETED over an admission population with a partially authorized multi-version marker loss: the unauthorized second version's loss was silently truncated away")
	}
}

// Positive control: a multi-vanished admission key whose every vanished
// version is durably planned reconciles and keeps full hold coverage (the
// partial-disposition recovery of interrupted disposals keeps working).
func TestMultipleVanishedVersionsFullAuthorizationKeepsCoverage(t *testing.T) {
	f := newRealRfx(t)
	shared := []byte("multi-full-shared")
	turn := f.admitTurn("multifull", f.u["alice"], [][]byte{shared}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, turn, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge: %s %v", outcome, err)
	}
	multiKey, _ := f.admissionRefOf("multifull")
	ghost := "v90000001"
	// The plan is committed from an enumeration that ALSO names the second
	// listed version of the admission key: both vanished versions are
	// durably authorized.
	outcome := ""
	if err := f.rs.FinishPurgePlanTx(f.ctx(), ptrPrincipal(f.principal("erin")), f.tenant, turn, func(ctx context.Context) ([]evidence.VersionRef, error) {
		refs, err := f.be.TurnDisposalRefs(ctx, f.tenant, turn)
		if err != nil {
			return nil, err
		}
		return append(refs, evidence.VersionRef{Key: multiKey, Version: ghost}), nil
	}, &outcome); err != nil {
		f.t.Fatal(err)
	}
	f.vanishTurnAdmission("multifull")
	f.mem.addListingRef(multiKey, ghost, false)
	h, err := f.placeHold("carol", "multi-fully-planned coverage", f.u["alice"])
	if err != nil {
		f.t.Fatalf("a fully plan-backed multi-version marker loss must not block coverage: %v", err)
	}
	if h.State != records.HoldEffective {
		f.t.Fatalf("hold state %s, want effective", h.State)
	}
	key := f.objectKey(evidence.SHA256(shared))
	version := f.mem.objectVersion(key)
	if version == "" {
		f.t.Fatal("shared object version missing before coverage")
	}
	if f.mem.holdState(key, version) != "ON" {
		f.t.Fatal("the fully plan-backed turn's surviving shared version must be protected")
	}
}

// A delete-marker tombstone alongside the vanished live version of a
// durably plan-backed marker loss: the tombstone is deletion state, not
// vanished admission data, so coverage must stay reconcilable through the
// live version's plan row. The reviewed head inserted the tombstone into
// UnknownAdmissions (a version no plan can ever name) and wedged the
// legitimate plan-backed coverage.
func TestMixedDeleteMarkerAndVanishedLiveListingKeepsPlanBackedCoverage(t *testing.T) {
	f := newRealRfx(t)
	shared := []byte("mixed-shared-input")
	turn := f.admitTurn("mixed", f.u["alice"], [][]byte{shared}, true)
	f.sweepAs("carol")
	officer := f.principal("erin")
	if outcome, err := f.rs.BeginPurge(f.ctx(), officer, turn, nil); err != nil || outcome != "purging" {
		f.t.Fatalf("begin purge: %s %v", outcome, err)
	}
	f.mem.failDelete = errSyntheticDeleteInterruption{}
	if _, _, err := f.svc.FinishPurge(f.ctx(), &officer, turn); err == nil {
		f.t.Fatal("the interrupted finish must report the injected failure")
	}
	f.mem.failDelete = nil
	mixedKey, _ := f.admissionRefOf("mixed")
	f.vanishTurnAdmission("mixed")
	f.mem.addListingRef(mixedKey, "dmx1", true)
	h, err := f.placeHold("carol", "mixed listing coverage", f.u["alice"])
	if err != nil {
		f.t.Fatalf("a fully plan-backed marker loss with a delete-marker tombstone must stay reconcilable: %v", err)
	}
	if h.State != records.HoldEffective {
		f.t.Fatalf("hold state %s, want effective", h.State)
	}
	key := f.objectKey(evidence.SHA256(shared))
	version := f.mem.objectVersion(key)
	if version == "" {
		f.t.Fatal("shared object version missing before coverage")
	}
	if f.mem.holdState(key, version) != "ON" {
		f.t.Fatal("the plan-backed turn's surviving shared version must be protected")
	}
}

// A readable valid admission candidate coexisting with another vanished
// listed version: the vanished version's loss is unaccounted (no plan row
// names it), so the population is not complete and coverage must refuse.
// The reviewed head resolved the key through the valid candidate and never
// surfaced the second version's loss - the hold went effective over a
// silently incomplete population.
func TestValidCandidateWithVanishedVersionRefusesCoverage(t *testing.T) {
	f := newRealRfx(t)
	f.admitTurn("ghosted", f.u["alice"], [][]byte{[]byte("ghosted-input")}, true)
	f.sweepAs("carol")
	ghostedKey, _ := f.admissionRefOf("ghosted")
	// A second LIVE listing ref under the same admission key whose exact
	// version is verifiably gone; the real admission stays valid and
	// readable.
	f.mem.addListingRef(ghostedKey, "v90000001", false)
	if _, err := f.placeHold("carol", "valid candidate ghost", f.u["alice"]); err == nil {
		f.t.Fatal("hold went EFFECTIVE while an unaccounted vanished admission version coexists with the valid candidate: the candidate uniqueness contract silently omitted the unresolved loss")
	}
}

// admissionRefOf resolves a label's admission marker key and version.
func (f *rrfx) admissionRefOf(label string) (string, string) {
	f.t.Helper()
	return f.admissionRef(f.byLabel[label])
}
