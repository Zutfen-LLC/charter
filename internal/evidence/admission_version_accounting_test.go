package evidence

import (
	"context"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// Maintainer review round 2 on PR #49 (issue #46), finding 2: the
// exact-version reconciliation of a vanished admission marker must account
// for EVERY relevant non-delete-marker exact version of the admission key -
// reporting only the first one truncates the loss set, letting a partially
// authorized multi-version loss reconcile through the one planned version;
// and delete markers are deletion tombstones, never vanished admission data
// versions. The completeness representation (finding 1) is pinned alongside:
// Complete reports INDEPENDENT completeness only; the vanished-admission
// class is separately reported and must be resolved by the reconciling
// caller before the enumeration is trusted.

// vanishAllVersions removes the admission key's bytes while KEEPING live
// (non-delete-marker) listing refs for every named version: the multi-version
// marker-loss state, deterministically.
func vanishAllVersions(s *markerLossStore, key string, versions ...string) {
	delete(s.retainedMemory.objects, key)
	for _, v := range versions {
		s.extra = append(s.extra, s3transport.Ref{Key: key, VersionID: v})
	}
}

// Multiple vanished exact versions under ONE admission key must ALL be
// reported by the gap-separating inventory, one gap per exact version: each
// vanished version needs its own durable plan row naming that exact (key,
// version) - a row authorizing one version never authorizes another. The
// reviewed head reported only the FIRST non-delete-marker version, so a loss
// unauthorized for the remaining versions was silently erased.
func TestInventoryMultipleVanishedVersionsAllReportedAsGaps(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAllVersions(s, admission.Key, admission.Version, "ghostB")
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("the vanished-admission turn must not be live-enumerated: %v", ids)
	}
	want := map[string]bool{admission.Version: true, "ghostB": true}
	for _, g := range gaps {
		if g.AdmissionKey != admission.Key {
			continue
		}
		if !g.MarkerVanished || g.TurnID != "" || g.ProjectID != "" || g.TenantID != "tenant" || g.AdmissionVersion == "" {
			t.Fatalf("vanished admission gap malformed: %#v", g)
		}
		delete(want, g.AdmissionVersion)
	}
	if len(want) > 0 {
		t.Fatalf("vanished listed versions silently unaccounted (only the first non-delete-marker version was reported): %v", want)
	}
}

// The namespace fallback must report every vanished version of the key as an
// unknown admission ref (each needs its own plan row), and - the finding-1
// representation - the enumeration stays INDEPENDENTLY complete: resolving
// the vanished-admission class is a separate condition the reconciling
// caller enforces; the slot verification itself succeeded.
func TestNamespaceEnumerationMultipleVanishedVersionsAllUnknown(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAllVersions(s, admission.Key, admission.Version, "ghostB")
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	seen := map[VersionRef]bool{}
	for _, r := range enum.UnknownAdmissions {
		seen[r] = true
	}
	if !seen[VersionRef{Key: admission.Key, Version: admission.Version}] || !seen[VersionRef{Key: admission.Key, Version: "ghostB"}] {
		t.Fatalf("every vanished listed version must be an unknown admission ref: %#v", enum.UnknownAdmissions)
	}
	if !enum.Complete {
		t.Fatal("independently complete enumeration (every listed slot verified) reports Complete=false merely because unknown admissions exist: the vanished-admission class must be represented separately, never conflated with verification failure")
	}
}

// A delete-marker listing ref alongside a vanished live version is a deletion
// TOMBSTONE, not vanished admission data: it must never be inserted into
// UnknownAdmissions (a delete-marker version can never be plan-authorized, so
// misclassifying it wedges every legitimate plan-backed mixed listing), and
// the live vanished version keeps its exact-version reconciliation.
func TestNamespaceEnumerationExcludesDeleteMarkerRefs(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAllVersions(s, admission.Key, admission.Version)
	s.extra = append(s.extra, s3transport.Ref{Key: admission.Key, VersionID: "dmx", DeleteMarker: true})
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	for _, r := range enum.UnknownAdmissions {
		if r.Version == "dmx" {
			t.Fatalf("a delete-marker ref was classified as a vanished admission data version (unknown admission): %#v", enum.UnknownAdmissions)
		}
	}
	if len(enum.UnknownAdmissions) != 1 || enum.UnknownAdmissions[0] != (VersionRef{Key: admission.Key, Version: admission.Version}) {
		t.Fatalf("the live vanished version must remain the only unknown admission ref: %#v", enum.UnknownAdmissions)
	}
	if !enum.Complete {
		t.Fatal("independently complete enumeration reports Complete=false: the tombstone and the vanished admission are separately represented classes")
	}
	// The gap-separating inventory of the same mixed listing reports the live
	// vanished version only (never the tombstone).
	_, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	found := false
	for _, g := range gaps {
		if g.AdmissionKey != admission.Key {
			continue
		}
		if g.AdmissionVersion == "dmx" {
			t.Fatalf("a delete-marker version was reported as a vanished admission gap: %#v", g)
		}
		if g.AdmissionVersion == admission.Version && g.MarkerVanished {
			found = true
		}
	}
	if !found {
		t.Fatalf("the live vanished version must be reported as a gap: %v", gaps)
	}
}

// A readable, valid candidate coexisting with another vanished listed
// version: the vanished version's loss may not be silently omitted under the
// candidate uniqueness contract. The reviewed head selected the valid
// candidate and dropped the vanished version entirely - no gap, no unknown
// admission - so its unauthorized loss never surfaced anywhere.
func TestValidCandidateWithVanishedVersionAccountsForLoss(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	// The real admission stays intact (readable, valid); a second LIVE
	// listing ref for the same key is verifiably gone.
	s.extra = append(s.extra, s3transport.Ref{Key: admission.Key, VersionID: "ghostC"})
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	live := false
	for _, id := range ids {
		if id.TurnID == "turn" {
			live = true
		}
	}
	if !live {
		t.Fatalf("the verified candidate must keep the turn live-enumerable: %v", ids)
	}
	accounted := false
	for _, g := range gaps {
		if g.AdmissionKey == admission.Key && g.AdmissionVersion == "ghostC" {
			if !g.MarkerVanished || g.TurnID != "" || g.TenantID != "tenant" {
				t.Fatalf("vanished sibling-version gap malformed: %#v", g)
			}
			accounted = true
		}
	}
	if !accounted {
		t.Fatalf("the vanished listed version coexisting with a valid candidate was silently omitted from the loss accounting: ids=%d gaps=%d", len(ids), len(gaps))
	}
}

// Namespace-fallback variant of the same shape: the enumeration resolves the
// key through its verified candidate AND reports the vanished sibling
// version as an unknown admission ref. The reviewed head double-counted the
// key (once per listing ref) as an ambiguous admission instead, reporting NO
// unknown admission - the loss was invisible to the reference-set callers.
func TestNamespaceEnumerationValidCandidateWithVanishedVersion(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	s.extra = append(s.extra, s3transport.Ref{Key: admission.Key, VersionID: "ghostC"})
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	if len(enum.UnknownAdmissions) != 1 || enum.UnknownAdmissions[0] != (VersionRef{Key: admission.Key, Version: "ghostC"}) {
		t.Fatalf("the vanished sibling version must be reported as an unknown admission ref: %#v", enum.UnknownAdmissions)
	}
	if !enum.Complete {
		t.Fatal("the enumeration resolved the admission through its verified candidate and every slot verified: Complete must report the independent truth, with the vanished sibling version separately reported")
	}
	hasAdmission := false
	for _, r := range enum.Refs {
		if r.Key == admission.Key && r.Version == admission.Version {
			hasAdmission = true
		}
	}
	if !hasAdmission {
		t.Fatalf("the verified candidate's admission marker must be enumerated: %#v", enum.Refs)
	}
}

// Control: a delete-marker tombstone alongside the VERIFIED candidate (the
// live version intact) enumerates completely with no unknown admission - the
// tombstone neither classifies the key as vanished data nor makes the
// enumeration incomplete.
func TestNamespaceEnumerationTombstoneWithValidCandidateStaysComplete(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	s.extra = append(s.extra, s3transport.Ref{Key: admission.Key, VersionID: "dmz", DeleteMarker: true})
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	if len(enum.UnknownAdmissions) != 0 {
		t.Fatalf("a tombstone next to a verified candidate must not create unknown admissions: %#v", enum.UnknownAdmissions)
	}
	if !enum.Complete || len(enum.Refs) == 0 {
		t.Fatalf("a verified candidate with a tombstone must enumerate completely: %#v", enum)
	}
}
