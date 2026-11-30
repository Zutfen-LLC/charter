//go:build pp09feas

package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// scStore is one namespace seen identically by the exhaustive oracle (Versions)
// and the corrected R1 candidate (Page). Faults are injected on a single source
// of truth so the comparison is apples to apples. It counts writes so "no
// unauthorised effect" is asserted, not assumed.
type scStore struct {
	*retainedMemory
	extra   []s3transport.Ref
	readErr map[string]error
	listErr error
	fault   func(call int, p *listPage)
	calls   int
	creates int
}

func (s *scStore) Create(ctx context.Context, k string, b []byte, u time.Time) (string, error) {
	s.creates++
	return s.retainedMemory.Create(ctx, k, b, u)
}
func (s *scStore) Read(ctx context.Context, k, id string) (s3transport.Version, error) {
	if e := s.readErr[k]; e != nil {
		return s3transport.Version{}, e
	}
	for _, x := range s.extra {
		if x.Key == k && x.VersionID == id && !x.DeleteMarker {
			return s3transport.Version{}, s3transport.ErrObjectAbsent
		}
	}
	return s.retainedMemory.Read(ctx, k, id)
}
func (s *scStore) all(prefix string) []s3transport.Ref {
	refs, _ := s.retainedMemory.Versions(context.TODO(), prefix)
	for _, x := range s.extra {
		if strings.HasPrefix(x.Key, prefix) {
			refs = append(refs, x)
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Key != refs[j].Key {
			return refs[i].Key < refs[j].Key
		}
		return refs[i].VersionID < refs[j].VersionID
	})
	return refs
}
func (s *scStore) Versions(_ context.Context, prefix string) ([]s3transport.Ref, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.all(prefix), nil
}
func (s *scStore) Page(_ context.Context, prefix, keyM, verM string, max int) (listPage, error) {
	if s.listErr != nil {
		return listPage{}, s.listErr
	}
	all := s.all(prefix)
	i := 0
	if keyM != "" {
		for i < len(all) && (all[i].Key < keyM || all[i].Key == keyM && all[i].VersionID <= verM) {
			i++
		}
	}
	end, trunc := i+max, true
	if end >= len(all) {
		end, trunc = len(all), false
	}
	p := listPage{Refs: append([]s3transport.Ref(nil), all[i:end]...), Truncated: &trunc}
	if trunc {
		k, v := all[end-1].Key, all[end-1].VersionID
		p.NextKey, p.NextVer = &k, &v
	}
	s.calls++
	if s.fault != nil {
		s.fault(s.calls, &p)
	}
	return p, nil
}

func class(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrNotDurable):
		return "not_durable"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, errCensus):
		return "census_refused"
	}
	return "other:" + err.Error()
}

func sameEntries(a, b []retainedEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].marker != b[i].marker || str(a[i].event, "event_hash") != str(b[i].event, "event_hash") {
			return false
		}
	}
	return true
}

type scenario struct {
	name  string
	turn  string
	setup func(t *testing.T, b *RetentionBackend, s *scStore, orig VersionRef)
	// want is the expected shared class; "" means must equal oracle class.
	want string
}

func (b *RetentionBackend) pp09Duplicate(t *testing.T, s *scStore, orig VersionRef, idem string) VersionRef {
	t.Helper()
	v := s.objects[orig.Key][orig.Version]
	c, err := decodeSignedCandidate(v.Data, b.trustedKey)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := admissionDigest(Admission{TenantID: c.Tenant, ProjectID: c.Project, CustodianID: "custodian", IdempotencyKey: idem})
	c.Slot = b.prefix + c.Tenant + "/admissions/" + d
	c.Admission.IdempotencyDigest = d
	raw, err := signRetainedCommit(c, pp09Signer())
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.retainedMemory.Create(context.Background(), c.Slot, raw, v.Until)
	if err != nil {
		t.Fatal(err)
	}
	return VersionRef{Key: c.Slot, Version: id}
}

func TestPP09R1EquivalenceAgainstExhaustiveOracle(t *testing.T) {
	ctx := context.Background()
	scenarios := []scenario{
		{name: "positive single root", turn: "turn", want: "ok"},
		{name: "positive other turn", turn: "t03", want: "ok"},
		{name: "no admission", turn: "absent", want: "not_found"},
		{name: "two valid signed admissions same tenant/turn (one with complete terminal chain)", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) { b.pp09Duplicate(t, s, o, "alt") }},
		{name: "duplicate admission affects only the duplicated identity: unrelated turn still serves", turn: "t03", want: "ok",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) { b.pp09Duplicate(t, s, o, "alt") }},
		{name: "two valid versions of one admission key", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				v := s.objects[o.Key][o.Version]
				s.retainedMemory.Create(ctx, o.Key, v.Data, v.Until)
			}},
		{name: "unrelated malformed admission key", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/admissions/not-a-digest", []byte("x"), time.Time{})
			}},
		{name: "EXACT malformed namespace-root key tenant/admissions (no trailing slash)", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/admissions", []byte("x"), time.Time{})
			}},
		{name: "root key as only other object, sorts before every digest", turn: "t01", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/admissions", []byte(""), time.Time{})
			}},
		{name: "sibling key tenant/admissionsX is outside the namespace (ignored by both)", turn: "turn", want: "ok",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/admissionsX", []byte("x"), time.Time{})
			}},
		{name: "nested key under admissions/<digest>/x", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, o.Key+"/x", []byte("x"), time.Time{})
			}},
		{name: "unrelated unreadable (valid digest key, garbage bytes)", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/admissions/"+SHA256([]byte("junk")), []byte("garbage"), time.Time{})
			}},
		{name: "unrelated admission read times out (unknown storage)", turn: "turn", want: "deadline",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.readErr = map[string]error{b.prefix + "tenant/admissions/" + pp09Digest("tenant", "project", "t05"): context.DeadlineExceeded}
			}},
		{name: "target admission read times out", turn: "turn", want: "deadline",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.readErr = map[string]error{o.Key: context.DeadlineExceeded}
			}},
		{name: "listing outage", turn: "turn", want: "deadline",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.listErr = context.DeadlineExceeded
			}},
		{name: "listed unrelated admission whose exact version is absent (mid-deletion)", turn: "turn", want: "",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.extra = append(s.extra, s3transport.Ref{Key: b.prefix + "tenant/admissions/" + SHA256([]byte("gone")), VersionID: "ghost1"})
			}},
		{name: "delete marker on unrelated admission key", turn: "turn", want: "",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.extra = append(s.extra, s3transport.Ref{Key: b.prefix + "tenant/admissions/" + SHA256([]byte("dm")), VersionID: "dm1", DeleteMarker: true})
			}},
		{name: "missing exact version of target terminal event body", turn: "turn", want: "",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				for k := range s.objects {
					if strings.Contains(k, "/data/events/turn/") {
						delete(s.objects, k) // removes both event bodies
					}
				}
			}},
		{name: "malformed key under target events prefix", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"tenant/events/turn/abc", []byte("x"), time.Time{})
			}},
		{name: "event slot gap (seq 1 removed, seq 2 present)", turn: "turn", want: "conflict",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				k := b.eventSlot("tenant", "turn", 1)
				s.objects[b.eventSlot("tenant", "turn", 2)] = s.objects[k]
				delete(s.objects, k)
			}},
		{name: "expired target admission is not durable", turn: "turn", want: "not_durable",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				v := s.objects[o.Key][o.Version]
				v.Until = time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC)
				s.objects[o.Key][o.Version] = v
			}},
		{name: "expired unrelated admission tolerated (relaxed)", turn: "turn", want: "ok",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				k := b.prefix + "tenant/admissions/" + pp09Digest("tenant", "project", "t02")
				for id, v := range s.objects[k] {
					v.Until = time.Date(2020, 1, 2, 0, 0, 0, 0, time.UTC)
					s.objects[k][id] = v
				}
			}},
		{name: "unrelated admission of another tenant is outside scope", turn: "turn", want: "ok",
			setup: func(t *testing.T, b *RetentionBackend, s *scStore, o VersionRef) {
				s.retainedMemory.Create(ctx, b.prefix+"other/admissions/not-a-digest", []byte("x"), time.Time{})
			}},
	}
	for _, sc := range scenarios {
		for _, ps := range []int{1, 2, 3, 1000} {
			for _, w := range []int{1, 4} {
				t.Run(fmt.Sprintf("%s/page%d/w%d", sc.name, ps, w), func(t *testing.T) {
					b, mem, orig, _ := recoveryFixture(t, false, true)
					s := &scStore{retainedMemory: mem}
					b.store = s
					for i := 1; i <= 6; i++ {
						if _, err := b.seedTurn(ctx, mem, "tenant", "project", fmt.Sprintf("t%02d", i), true, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
							t.Fatal(err)
						}
					}
					if sc.setup != nil {
						sc.setup(t, b, s, orig)
					}
					s.creates = 0
					want, oerr := b.readTurn(ctx, "tenant", sc.turn)
					got, st, rerr := b.r1Read(ctx, s, "tenant", sc.turn, r1Opts{Workers: w, Limits: censusLimits{PageSize: ps, MaxPages: 10000, MaxRefs: 100000}})
					_ = st
					if class(oerr) != class(rerr) {
						t.Fatalf("outcome differs: oracle=%v r1=%v", oerr, rerr)
					}
					if sc.want != "" && class(rerr) != sc.want {
						t.Fatalf("expected %s, got oracle=%v r1=%v", sc.want, oerr, rerr)
					}
					if rerr != nil && len(got) != 0 {
						t.Fatalf("refusal returned %d entries", len(got))
					}
					if rerr == nil && !sameEntries(want, got) {
						t.Fatal("positive outcome differs in exact markers/events")
					}
					if s.creates != 0 {
						t.Fatalf("read path performed %d writes", s.creates)
					}
				})
			}
		}
	}
}

// Duplicate admissions whose two keys land on different pages (page sizes
// 1..4) must still be grouped and refused; proven above for page sizes 1,2,3.
// This case additionally forces an exact-key group (two versions of one key)
// to straddle a page boundary.
func TestPP09R1VersionGroupSpansPages(t *testing.T) {
	ctx := context.Background()
	b, mem, orig, _ := recoveryFixture(t, false, true)
	s := &scStore{retainedMemory: mem}
	b.store = s
	v := mem.objects[orig.Key][orig.Version]
	mem.Create(ctx, orig.Key, v.Data, v.Until)
	for ps := 1; ps <= 3; ps++ {
		es, _, err := b.r1Read(ctx, s, "tenant", "turn", r1Opts{Workers: 2, Limits: censusLimits{PageSize: ps, MaxPages: 100, MaxRefs: 1000}})
		if len(es) != 0 || !errors.Is(err, ErrConflict) {
			t.Fatalf("page %d: %v %v", ps, len(es), err)
		}
	}
}

func TestPP09R1PaginationRefusals(t *testing.T) {
	ctx := context.Background()
	tr := func(v bool) *bool { return &v }
	str := func(s string) *string { return &s }
	faults := map[string]func(call int, p *listPage){
		"missing IsTruncated": func(c int, p *listPage) { p.Truncated = nil },
		"truncated, no key marker": func(c int, p *listPage) {
			if c == 1 {
				p.Truncated, p.NextKey = tr(true), nil
			}
		},
		"truncated, no version marker": func(c int, p *listPage) {
			if c == 1 {
				p.Truncated, p.NextVer = tr(true), nil
			}
		},
		"truncated, empty page": func(c int, p *listPage) {
			if c == 1 {
				p.Refs, p.Truncated = nil, tr(true)
			}
		},
		"marker is not a listed ref": func(c int, p *listPage) {
			if c == 1 && p.NextKey != nil {
				p.NextVer = str("bogus")
			}
		},
		"repeated cursor (never terminates)": func(c int, p *listPage) {
			p.Truncated = tr(true)
			if len(p.Refs) > 0 {
				r := p.Refs[len(p.Refs)-1]
				p.NextKey, p.NextVer = &r.Key, &r.VersionID
			}
		},
		"duplicate key/version across pages": func(c int, p *listPage) {
			if c == 2 && len(p.Refs) > 0 {
				p.Refs = append(p.Refs, p.Refs[0])
			}
		},
		"ref outside prefix": func(c int, p *listPage) {
			if c == 1 && len(p.Refs) > 0 {
				p.Refs[0].Key = "elsewhere/x"
			}
		},
		"null version id": func(c int, p *listPage) {
			if c == 1 && len(p.Refs) > 0 {
				p.Refs[0].VersionID = "null"
			}
		},
		"non-monotonic keys across pages": func(c int, p *listPage) {
			if c == 2 && len(p.Refs) > 0 {
				p.Refs[0].Key = "charter/v1/dep/tenant/admissions"
			}
		},
	}
	for name, f := range faults {
		t.Run(name, func(t *testing.T) {
			b, mem, _, _ := recoveryFixture(t, false, true)
			for i := 1; i <= 6; i++ {
				if _, err := b.seedTurn(ctx, mem, "tenant", "project", fmt.Sprintf("t%02d", i), true, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
					t.Fatal(err)
				}
			}
			s := &scStore{retainedMemory: mem, fault: f}
			b.store = s
			s.creates = 0
			es, _, err := b.r1Read(ctx, s, "tenant", "turn", r1Opts{Workers: 4, Limits: censusLimits{PageSize: 2, MaxPages: 50, MaxRefs: 1000}})
			if len(es) != 0 || !errors.Is(err, errCensus) || s.creates != 0 {
				t.Fatalf("not refused: entries=%d err=%v creates=%d", len(es), err, s.creates)
			}
		})
	}
	t.Run("page limit", func(t *testing.T) {
		b, mem, _, _ := recoveryFixture(t, false, true)
		s := &scStore{retainedMemory: mem}
		b.store = s
		_, _, err := b.r1Read(ctx, s, "tenant", "turn", r1Opts{Workers: 1, Limits: censusLimits{PageSize: 1, MaxPages: 0, MaxRefs: 1000}})
		if !errors.Is(err, errCensus) {
			t.Fatal(err)
		}
	})
	t.Run("ref limit", func(t *testing.T) {
		b, mem, _, _ := recoveryFixture(t, false, true)
		for i := 1; i <= 6; i++ {
			b.seedTurn(ctx, mem, "tenant", "project", fmt.Sprintf("t%02d", i), true, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
		}
		s := &scStore{retainedMemory: mem}
		_, _, err := b.r1Read(ctx, s, "tenant", "turn", r1Opts{Workers: 1, Limits: censusLimits{PageSize: 3, MaxPages: 100, MaxRefs: 4}})
		if !errors.Is(err, errCensus) {
			t.Fatal(err)
		}
	})
}
