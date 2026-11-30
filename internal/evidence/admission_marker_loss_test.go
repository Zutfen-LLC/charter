package evidence

import (
	"context"
	"errors"
	"sort"
	"testing"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// Issue #46: an admission marker whose LISTING REF survives (a
// non-delete-marker listing entry) while its exact version is verifiably
// gone (Read reports ErrObjectAbsent) is NOT a mid-deletion key. The
// listing ref is durable evidence that the admission EXISTED, and verified
// absence of one exact version never establishes absence of the logical
// admission or its references. These tests pin the corrected
// classification through the real backend against a deterministic
// transport fixture that injects exactly the listing/ref-read divergence
// the pinned transport can observe between a listing page and the read of
// a version deleted in between.

// markerLossStore wraps the in-memory retained transport with injected
// listing entries (extra) whose exact-version reads report verified
// absence, plus per-key read errors. This is the deterministic
// listing-versus-read divergence fixture: a listing ref with no delete
// marker whose read returns s3transport.ErrObjectAbsent.
type markerLossStore struct {
	*retainedMemory
	extra   []s3transport.Ref
	readErr map[string]error
}

func (s *markerLossStore) Read(ctx context.Context, key, version string) (s3transport.Version, error) {
	if e := s.readErr[key]; e != nil {
		return s3transport.Version{}, e
	}
	for _, x := range s.extra {
		if x.Key == key && x.VersionID == version && !x.DeleteMarker {
			return s3transport.Version{}, s3transport.ErrObjectAbsent
		}
	}
	return s.retainedMemory.Read(ctx, key, version)
}

func (s *markerLossStore) Versions(ctx context.Context, prefix string) ([]s3transport.Ref, error) {
	refs, err := s.retainedMemory.Versions(ctx, prefix)
	if err != nil {
		return nil, err
	}
	for _, x := range s.extra {
		if len(x.Key) >= len(prefix) && x.Key[:len(prefix)] == prefix {
			refs = append(refs, x)
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Key != refs[j].Key {
			return refs[i].Key < refs[j].Key
		}
		return refs[i].VersionID < refs[j].VersionID
	})
	return refs, nil
}

func wrap(t *testing.T, mem *retainedMemory) *markerLossStore {
	t.Helper()
	s := &markerLossStore{retainedMemory: mem, readErr: map[string]error{}}
	return s
}

// vanishAdmission removes the admission marker's bytes from the store while
// KEEPING a live (non-delete-marker) listing ref for the exact version: the
// marker-loss state of issue #46, deterministically.
func vanishAdmission(s *markerLossStore, key, version string) {
	delete(s.retainedMemory.objects, key)
	s.extra = append(s.extra, s3transport.Ref{Key: key, VersionID: version})
}

// A vanished admission must be ACCOUNTED FOR by the gap-separating
// inventory: either as a live identity or as an explicit gap. The baseline
// silently skipped it, which is the silent-omission defect: downstream
// completeness-dependent consumers (hold coverage, export selection, the
// shared-reference fence) then treat an incomplete admission population as
// complete.
func TestInventoryVanishedAdmissionMarkerIsAccountedFor(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAdmission(s, admission.Key, admission.Version)
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	accounted := false
	for _, id := range ids {
		if id.TurnID == "turn" {
			accounted = true
		}
	}
	for _, g := range gaps {
		if g.AdmissionKey != admission.Key {
			continue
		}
		// The marker-loss contract: the gap names the surviving listing
		// ref's exact version, the tenant path, the verified-absent cause,
		// and the loss KIND (identity unknowable).
		if !g.MarkerVanished || g.TurnID != "" || g.ProjectID != "" || g.TenantID != "tenant" || g.AdmissionVersion != admission.Version || !errors.Is(g.Err, s3transport.ErrObjectAbsent) {
			t.Fatalf("vanished admission gap malformed: %#v", g)
		}
		accounted = true
	}
	if !accounted {
		t.Fatalf("vanished admission silently omitted: ids=%d gaps=%d; the surviving listing ref must surface the loss, never skip it", len(ids), len(gaps))
	}
	// The strict view must fail closed on the unaccounted loss, never
	// silently succeed with a truncated population.
	if _, err := b.InventoryTurns(ctx, "tenant"); err == nil {
		t.Fatal("strict inventory silently omitted a vanished admission marker")
	}
}

// A listing ref for an admission key whose bytes are verifiably gone still
// proves an admission was listed: even when the admission's identity is
// unknown (a foreign vanished marker), the loss must surface as a gap so the
// reconciling consumer can refuse completeness-dependent effects.
func TestInventoryVanishedForeignAdmissionIsAccountedFor(t *testing.T) {
	ctx := context.Background()
	b, mem, _, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	foreign := b.prefix + "tenant/admissions/" + SHA256([]byte("foreign-gone"))
	s.extra = append(s.extra, s3transport.Ref{Key: foreign, VersionID: "ghost9"})
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	if len(ids) != 1 || ids[0].TurnID != "turn" {
		t.Fatalf("healthy turn must still enumerate: %v", ids)
	}
	found := false
	for _, g := range gaps {
		if g.AdmissionKey == foreign {
			if !g.MarkerVanished || g.TurnID != "" || g.TenantID != "tenant" || g.AdmissionVersion != "ghost9" {
				t.Fatalf("foreign vanished admission gap malformed: %#v", g)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("foreign vanished admission silently omitted (gaps=%d); unknown identity loss must be reported, never skipped", len(gaps))
	}
}

// Only a delete marker remains listed: the key was explicitly deleted
// (mid-deletion), the durable disposal plan governs the turn, and the turn
// is legitimately not enumerable. This classification is unchanged by the
// correction.
func TestInventoryDeleteMarkerAdmissionStaysMidDeletion(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	delete(mem.objects, admission.Key)
	s.extra = append(s.extra, s3transport.Ref{Key: admission.Key, VersionID: "dmx", DeleteMarker: true})
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	if len(ids) != 0 || len(gaps) != 0 {
		t.Fatalf("mid-deletion admission must stay unenumerable and gap-free: ids=%d gaps=%d", len(ids), len(gaps))
	}
}

// An admission key fully absent from the listing (deleted version, no
// listing ref) is a deleted root: not enumerable, no gap (the plan
// governs). This classification is unchanged by the correction.
func TestInventoryUnlistedAdmissionStaysMidDeletion(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	delete(mem.objects, admission.Key)
	ids, gaps, err := b.InventoryTurnsWithGaps(ctx, "tenant")
	if err != nil {
		t.Fatalf("inventory error: %v", err)
	}
	if len(ids) != 0 || len(gaps) != 0 {
		t.Fatalf("unlisted admission must stay unenumerable and gap-free: ids=%d gaps=%d", len(ids), len(gaps))
	}
}

// Unknown storage (a read error that is not verified absence) already fails
// the whole inventory: the correction must not relax that.
func TestInventoryUnknownAdmissionReadStillFailsClosed(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	s.readErr[admission.Key] = context.DeadlineExceeded
	if _, _, err := b.InventoryTurnsWithGaps(ctx, "tenant"); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unknown admission read must fail the inventory, got %v", err)
	}
}

// The namespace fallback enumeration must report a vanished admission as an
// UNKNOWN ADMISSION: the admission commit is the only place a turn's input
// objects are referenced, so a vanished admission leaves its reference set
// unknown - never silently absent (unsafe shared-reference deletion).
// Round-2 representation correction (finding 1): Complete reports INDEPENDENT
// completeness only. The vanished-admission class is separately reported;
// the enumeration is trustworthy only when Complete AND every unknown
// admission resolves against durable disposal plans - so resolving one class
// of uncertainty can never resolve the other.
func TestNamespaceEnumerationVanishedAdmissionIsIncomplete(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAdmission(s, admission.Key, admission.Version)
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	if !enum.Complete {
		t.Fatal("the slot verification itself succeeded: Complete must report the independent truth, never conflating the vanished-admission class with verification failure")
	}
	if len(enum.UnknownAdmissions) != 1 || enum.UnknownAdmissions[0] != (VersionRef{Key: admission.Key, Version: admission.Version}) {
		t.Fatalf("the vanished admission must be reported as an unknown admission ref: %#v", enum.UnknownAdmissions)
	}
}

// Admission-only variant: no event slots survive either. The enumeration
// must not classify the turn as authoritatively absent (ErrNotFound) - the
// vanished admission's references are unknown, and unknown is never absent.
func TestNamespaceEnumerationVanishedAdmissionOnlyIsNotAbsent(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, false)
	s := wrap(t, mem)
	b.store = s
	vanishAdmission(s, admission.Key, admission.Version)
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if errors.Is(err, ErrNotFound) {
		t.Fatal("admission-only vanished turn classified as authoritatively absent: unknown references are never absent")
	}
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	if !enum.Complete {
		t.Fatal("with no slots to verify, the enumeration is independently complete; the vanished admission is the separately reported class")
	}
	if len(enum.UnknownAdmissions) != 1 || enum.UnknownAdmissions[0].Key != admission.Key {
		t.Fatalf("the vanished admission must be reported as an unknown admission ref: %#v", enum.UnknownAdmissions)
	}
}

// Control: a healthy turn's namespace enumeration stays complete.
func TestNamespaceEnumerationHealthyTurnStaysComplete(t *testing.T) {
	ctx := context.Background()
	b, mem, _, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	enum, err := b.TurnNamespaceRefs(ctx, "tenant", "turn")
	if err != nil {
		t.Fatalf("namespace enumeration errored: %v", err)
	}
	if !enum.Complete || len(enum.Refs) == 0 {
		t.Fatalf("healthy turn must enumerate completely: %#v", enum)
	}
}

// The verified disposal enumeration of the TARGET turn fails closed when its
// own admission marker is unresolvable (both before and after the
// correction): the enumeration root cannot be verified.
func TestDisposalEnumerationVanishedTargetAdmissionFailsClosed(t *testing.T) {
	ctx := context.Background()
	b, mem, admission, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	vanishAdmission(s, admission.Key, admission.Version)
	if _, err := b.TurnDisposalRefs(ctx, "tenant", "turn"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("vanished target admission must fail the disposal enumeration, got %v", err)
	}
}

// Serving-path refusal semantics are preserved in v1: a serving read of a
// HEALTHY turn is not blocked by an unrelated vanished admission (the
// strict durability requirement applies only to the entries the caller
// actually uses).
func TestServingReadUnrelatedVanishedAdmissionTolerated(t *testing.T) {
	ctx := context.Background()
	b, mem, _, _ := recoveryFixture(t, false, true)
	s := wrap(t, mem)
	b.store = s
	// An unrelated admission key (a foreign digest, never seeded) whose
	// listing ref survives while its version is verifiably gone.
	s.extra = append(s.extra, s3transport.Ref{Key: b.prefix + "tenant/admissions/" + SHA256([]byte("unrelated-gone")), VersionID: "ghost1"})
	if _, err := b.Load(ctx, "tenant", "turn"); err != nil {
		t.Fatalf("serving read of an unaffected turn must not fail: %v", err)
	}
}
