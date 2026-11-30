//go:build pp04proto

package evidence

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// Insert independently signed, durable admission material at a second valid
// admission digest, with the same tenant/turn and verified event zero. The
// existing terminal predecessor remains bound to the original exact marker.
func pp04R1Duplicate(t *testing.T, b *RetentionBackend, mem *retainedMemory, original VersionRef) VersionRef {
	t.Helper()
	v := mem.objects[original.Key][original.Version]
	c, err := decodeSignedCandidate(v.Data, b.trustedKey)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := admissionDigest(Admission{TenantID: c.Tenant, ProjectID: c.Project, CustodianID: "custodian", IdempotencyKey: "pp04-r1-alternate"})
	if err != nil {
		t.Fatal(err)
	}
	c.Slot = b.prefix + c.Tenant + "/admissions/" + digest
	if c.Slot == original.Key {
		t.Fatal("duplicate must use a distinct slot")
	}
	c.Admission.IdempotencyDigest = digest
	seed := sha256.Sum256([]byte("synthetic recovery test key"))
	signed, err := signRetainedCommit(c, ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id, err := mem.Create(ctx, c.Slot, signed, v.Until)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := b.exactSlot(ctx, c.Slot)
	if err != nil {
		t.Fatalf("alternate marker must verify: %v", err)
	}
	if err := b.eventData(ctx, &ent); err != nil {
		t.Fatalf("alternate event zero must verify: %v", err)
	}
	return VersionRef{Key: c.Slot, Version: id}
}

func TestPP04R1SignedDuplicateAdmission(t *testing.T) {
	ctx := context.Background()
	b, mem, original, _ := recoveryFixture(t, false, true)
	tenant, turn := recoveryTurn.TenantID, recoveryTurn.TurnID
	load := func() ([]retainedEntry, error) { return b.readTurn(ctx, tenant, turn) }
	scoped := func(key string) ([]retainedEntry, bool, error) { return b.protoScopedReadTurn(ctx, tenant, turn, key) }
	assertTerminal := func(entries []retainedEntry, err error) {
		t.Helper()
		if err != nil || len(entries) != 2 || !isTerminal(str(entries[1].event, "type")) ||
			entries[1].commit.Predecessor == nil || !compatibleMarker(*entries[1].commit.Predecessor, entries[0].marker) {
			t.Fatalf("expected verified complete chain: entries=%d err=%v", len(entries), err)
		}
	}
	states, err := b.discoverRecovery(ctx, time.Time{}, nil)
	if err != nil || states[recoveryTurn] != recoveryTerminal {
		t.Fatalf("fixture is not a fully verified terminal chain: %v, %v", states, err)
	}
	assertTerminal(load())
	alternate := pp04R1Duplicate(t, b, mem, original)
	if es, err := load(); len(es) != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("exhaustive read did not refuse ambiguity: entries=%d err=%v", len(es), err)
	}
	if es, fb, err := scoped(alternate.Key); len(es) != 0 || fb || !errors.Is(err, ErrConflict) {
		t.Fatalf("alternate hint did not fail on predecessor: entries=%d fallback=%v err=%v", len(es), fb, err)
	}
	es, fb, err := scoped(original.Key)
	if fb {
		t.Fatal("expected the original hint to select the scoped path")
	}
	// Reproduction, not a specification: the reviewed prototype incorrectly
	// accepts the complete chain in the very state the exhaustive read refuses.
	assertTerminal(es, err)
	t.Log("exhaustive=conflict; alternate hint=predecessor conflict; original hint=accepted complete terminal chain without fallback")
	if es, err := b.pp04R1PrefixRead(ctx, tenant, turn); len(es) != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("admission-prefix read did not refuse ambiguity: entries=%d err=%v", len(es), err)
	}
}

var pp04R1ListLimit = errors.New("synthetic listing limit exceeded")

type pp04R1CappedStore struct {
	*retainedMemory
	tenantRoot string
	// Model unrelated retained data without allocating the excess versions.
	otherTenantVersions int
	prefixes            []string
	refCounts           []int
	failPrefix          string
	readFault           VersionRef
}

func (s *pp04R1CappedStore) Versions(ctx context.Context, prefix string) ([]s3transport.Ref, error) {
	s.prefixes = append(s.prefixes, prefix)
	if prefix == s.failPrefix {
		// A transport must return an error, not authorize a partial result.
		return nil, context.DeadlineExceeded
	}
	refs, err := s.retainedMemory.Versions(ctx, prefix)
	if err != nil {
		return nil, err
	}
	count := len(refs)
	if strings.HasPrefix(s.tenantRoot+"data/objects/", prefix) {
		count += s.otherTenantVersions
	}
	s.refCounts = append(s.refCounts, count)
	if count > 100_000 {
		return nil, pp04R1ListLimit
	}
	return refs, nil
}

func (s *pp04R1CappedStore) Read(ctx context.Context, key, id string) (s3transport.Version, error) {
	if s.readFault == (VersionRef{Key: key, Version: id}) {
		return s3transport.Version{}, context.DeadlineExceeded
	}
	return s.retainedMemory.Read(ctx, key, id)
}

func TestPP04R1PrefixReadAtStageAHardLimit(t *testing.T) {
	ctx := context.Background()
	b, mem, original, _ := recoveryFixture(t, false, true)
	tenant, turn := recoveryTurn.TenantID, recoveryTurn.TurnID
	want, err := b.readTurn(ctx, tenant, turn)
	if err != nil {
		t.Fatal(err)
	}
	// The other admissions are real signed v1 marker bytes. Their event
	// bodies are not needed by locator recovery for this target and are not
	// materialized; this is not a full deployment startup or rebuild test.
	seed := sha256.Sum256([]byte("synthetic recovery test key"))
	signer := ed25519.NewKeyFromSeed(seed[:])
	root := b.prefix + tenant + "/"
	v := mem.objects[original.Key][original.Version]
	c, err := decodeSignedCandidate(v.Data, b.trustedKey)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < 4_000; i++ {
		c.Turn = fmt.Sprintf("filler-%04d", i)
		c.Admission.IdempotencyDigest = SHA256([]byte(c.Turn))
		c.Slot = root + "admissions/" + c.Admission.IdempotencyDigest
		c.Event.Key = b.eventKey(tenant, c.Turn, c.EventHash)
		raw, err := signRetainedCommit(c, signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mem.Create(ctx, c.Slot, raw, v.Until); err != nil {
			t.Fatal(err)
		}
	}
	store := &pp04R1CappedStore{retainedMemory: mem, tenantRoot: root, otherTenantVersions: 108_000 - len(mem.objects)}
	b.store = store
	if es, err := b.readTurn(ctx, tenant, turn); len(es) != 0 || !errors.Is(err, pp04R1ListLimit) || len(store.refCounts) != 1 || store.refCounts[0] != 108_000 {
		t.Fatalf("legacy path did not hit 108,000-ref ceiling probe: entries=%d err=%v refs=%v", len(es), err, store.refCounts)
	}
	store.prefixes, store.refCounts = nil, nil
	got, err := b.pp04R1PrefixRead(ctx, tenant, turn)
	if err != nil || len(got) != len(want) {
		t.Fatalf("prefix recovery failed above legacy ceiling: entries=%d err=%v", len(got), err)
	}
	for i := range got {
		if got[i].marker != want[i].marker || str(got[i].event, "event_hash") != str(want[i].event, "event_hash") {
			t.Fatalf("exact marker and event differ at sequence %d", i)
		}
	}
	if len(store.prefixes) != 2 || store.prefixes[0] != root+"admissions/" || store.prefixes[1] != root+"events/"+turn+"/" || store.refCounts[0] != 4_000 || store.refCounts[1] != 1 {
		t.Fatalf("unexpected prefix/list census: %v %v", store.prefixes, store.refCounts)
	}
	t.Log("legacy listing refused a modeled 108,000 refs; locator read 4,000 admissions and one target event-slot ref, returning the same two exact entries")
}

func TestPP04R1PrefixReadRefusals(t *testing.T) {
	for _, mode := range []string{"malformed admission key", "incomplete listing", "unknown exact read", "missing evidence", "no admission"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			b, mem, original, event := recoveryFixture(t, false, true)
			root := b.prefix + recoveryTurn.TenantID + "/"
			s := &pp04R1CappedStore{retainedMemory: mem, tenantRoot: root}
			b.store = s
			turn := recoveryTurn.TurnID
			var want error
			switch mode {
			case "malformed admission key":
				_, err := mem.Create(ctx, root+"admissions/not-a-digest", []byte("synthetic"), time.Time{})
				if err != nil {
					t.Fatal(err)
				}
				want = ErrConflict
				if es, err := b.readTurn(ctx, recoveryTurn.TenantID, turn); len(es) != 0 || !errors.Is(err, want) {
					t.Fatalf("exhaustive oracle failed to refuse unrelated malformed slot: entries=%d err=%v", len(es), err)
				}
				if es, fb, err := b.protoScopedReadTurn(ctx, recoveryTurn.TenantID, turn, original.Key); len(es) != 2 || fb || err != nil {
					t.Fatalf("expected historical scoped path to miss malformed slot: entries=%d fallback=%v err=%v", len(es), fb, err)
				}
				t.Log("unrelated malformed admission key: exhaustive refused; historical scoped path accepted")
			case "incomplete listing":
				s.failPrefix, want = root+"admissions/", context.DeadlineExceeded
			case "unknown exact read":
				s.readFault, want = original, context.DeadlineExceeded
			case "missing evidence":
				delete(mem.objects[event.Key], event.Version)
				want = ErrNotFound // fake exact-version absence, not hint absence
			case "no admission":
				turn, want = "not-admitted", ErrNotFound
			}
			es, err := b.pp04R1PrefixRead(ctx, recoveryTurn.TenantID, turn)
			if len(es) != 0 || !errors.Is(err, want) {
				t.Fatalf("entries=%d err=%v, want %v", len(es), err, want)
			}
			if mode == "missing evidence" && len(s.prefixes) != 2 || mode == "no admission" && len(s.prefixes) != 1 {
				t.Fatalf("lookup did not distinguish census absence from missing signed-chain material: %v", s.prefixes)
			}
		})
	}
}

// pp04R1PrefixRead is only a locator proof: list all admission versions and
// then the target's slots. The production design also needs a stable view,
// transport-level pagination checks, and operation-specific lifecycle gates.
func (b *RetentionBackend) pp04R1PrefixRead(ctx context.Context, tenant, turn string) ([]retainedEntry, error) {
	if !idRe.MatchString(tenant) || !idRe.MatchString(turn) {
		return nil, ErrNotFound
	}
	root := b.prefix + tenant + "/"
	admRoot := root + "admissions/"
	refs, err := b.store.Versions(ctx, admRoot)
	if err != nil {
		return nil, err
	}
	if len(refs) > 8_000 {
		return nil, pp04R1ListLimit
	}
	// Group by exact key so independent slot verification does not rescan all
	// references for every marker. Use the existing relaxed admission rules.
	groups := make(map[string][]s3transport.Ref)
	for _, ref := range refs {
		if !strings.HasPrefix(ref.Key, admRoot) || !validRetainedDigest(strings.TrimPrefix(ref.Key, admRoot)) {
			return nil, ErrConflict
		}
		groups[ref.Key] = append(groups[ref.Key], ref)
	}
	var found *retainedEntry
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entries, err := b.admissionsRelaxed(ctx, group)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.commit.Turn != turn {
				continue
			}
			if found != nil || entry.commit.Tenant != tenant {
				return nil, ErrConflict
			}
			found = &entry
		}
	}
	if found == nil {
		return nil, ErrNotFound
	}
	v, err := b.store.Read(ctx, found.marker.Key, found.marker.Version)
	if err != nil {
		return nil, err
	}
	if !b.retentionOK(v, found.marker.Version) || SHA256(v.Data) != found.marker.SHA256 || uint64(len(v.Data)) != found.marker.Length || v.Until.UTC().Format(time.RFC3339) < found.marker.RetainUntil {
		return nil, ErrNotDurable
	}
	slots, err := b.store.Versions(ctx, root+"events/"+turn+"/")
	if err != nil {
		return nil, err
	}
	return b.turnFrom(ctx, *found, slots)
}
