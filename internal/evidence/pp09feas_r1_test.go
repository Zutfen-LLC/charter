//go:build pp09feas

// PP09 (#32) native-feasibility investigation tooling. NOT production code and
// NOT part of routine CI (needs the pp09feas build tag).
//
// This file holds the *corrected R1 candidate*: a synchronous, complete,
// bounded-pagination census of the tenant admission namespace followed by
// exact signed-version verification of every admission group, duplicate
// (tenant,turn) refusal across slots, and a scoped target-chain read. It reuses
// the production slot/chain verifiers (slotRelaxed, turnFrom) unchanged and
// leaves the exhaustive readTurn untouched as the behavioural oracle. There is
// no hint and no cross-operation cache: every call performs its own census.
package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// ---- paged listing -------------------------------------------------------

type listPage struct {
	Refs      []s3transport.Ref
	Truncated *bool
	NextKey   *string
	NextVer   *string
}

// pager is the raw ListObjectVersions-shaped page source. The census validates
// everything the source returns; it trusts nothing about completeness.
type pager interface {
	Page(ctx context.Context, prefix, keyMarker, verMarker string, max int) (listPage, error)
}

type censusLimits struct {
	PageSize int // requested keys per page
	MaxPages int
	MaxRefs  int
}

type censusStats struct {
	Pages, Refs int
	MaxPageRefs int
	Dur         time.Duration
}

var errCensus = errors.New("pp09: listing census refused")

func cerr(why string) error { return fmt.Errorf("%w: %s", errCensus, why) }

func validVer(v string) bool {
	return strings.TrimSpace(v) == v && v != "" && v != "null" && !strings.ContainsAny(v, "\x00\r\n")
}

// census lists prefix to a proven terminal page. Any malformed, repeated,
// non-advancing, duplicate or over-limit stream is a refusal, never a short
// success.
func census(ctx context.Context, pg pager, prefix string, lim censusLimits) ([]s3transport.Ref, censusStats, error) {
	start := time.Now()
	var st censusStats
	var refs []s3transport.Ref
	seen := map[[2]string]struct{}{}
	keyM, verM := "", ""
	seenCursor := map[[2]string]struct{}{}
	lastKey := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, st, err
		}
		if st.Pages >= lim.MaxPages {
			return nil, st, cerr("page limit")
		}
		pgr, err := pg.Page(ctx, prefix, keyM, verM, lim.PageSize)
		if err != nil {
			return nil, st, err
		}
		st.Pages++
		if len(pgr.Refs) > st.MaxPageRefs {
			st.MaxPageRefs = len(pgr.Refs)
		}
		if pgr.Truncated == nil {
			return nil, st, cerr("missing IsTruncated")
		}
		minKey, maxKey := "", ""
		for i, r := range pgr.Refs {
			if r.Key == "" || !validVer(r.VersionID) || !strings.HasPrefix(r.Key, prefix) {
				return nil, st, cerr("invalid ref")
			}
			id := [2]string{r.Key, r.VersionID}
			if _, dup := seen[id]; dup {
				return nil, st, cerr("duplicate key/version")
			}
			seen[id] = struct{}{}
			if i == 0 || r.Key < minKey {
				minKey = r.Key
			}
			if r.Key > maxKey {
				maxKey = r.Key
			}
		}
		if len(pgr.Refs) > 0 && minKey < lastKey {
			return nil, st, cerr("non-monotonic keys")
		}
		refs = append(refs, pgr.Refs...)
		st.Refs = len(refs)
		if len(refs) > lim.MaxRefs {
			return nil, st, cerr("ref limit")
		}
		if len(pgr.Refs) > 0 {
			lastKey = maxKey
		}
		if !*pgr.Truncated {
			st.Dur = time.Since(start)
			return refs, st, nil
		}
		if len(pgr.Refs) == 0 || pgr.NextKey == nil || *pgr.NextKey == "" || pgr.NextVer == nil || !validVer(*pgr.NextVer) {
			return nil, st, cerr("truncated without usable continuation")
		}
		found := false
		for _, r := range pgr.Refs {
			if r.Key == *pgr.NextKey && r.VersionID == *pgr.NextVer {
				found = true
			}
		}
		if !found || *pgr.NextKey != maxKey {
			return nil, st, cerr("continuation not the page tail")
		}
		cur := [2]string{*pgr.NextKey, *pgr.NextVer}
		if _, rep := seenCursor[cur]; rep {
			return nil, st, cerr("repeated cursor")
		}
		seenCursor[cur] = struct{}{}
		keyM, verM = cur[0], cur[1]
	}
}

// ---- corrected R1 read ---------------------------------------------------

type r1Opts struct {
	Workers int
	Limits  censusLimits
}

type r1Stats struct {
	Census     censusStats
	Groups     int
	CensusDur  time.Duration
	VerifyDur  time.Duration
	TargetDur  time.Duration
	TotalDur   time.Duration
	EventsPage censusStats
}

// r1Admissions: census + exact verification of every admission group.
func (b *RetentionBackend) r1Admissions(ctx context.Context, pg pager, tenant string, o r1Opts, st *r1Stats) ([]retainedEntry, error) {
	root := b.prefix + tenant + "/"
	t0 := time.Now()
	// No trailing slash: the exact namespace-root key "<tenant>/admissions"
	// is a malformed object the exhaustive reader refuses, and must be seen.
	refs, cs, err := census(ctx, pg, root+"admissions", o.Limits)
	st.Census = cs
	st.CensusDur = time.Since(t0)
	if err != nil {
		return nil, err
	}
	groups := map[string][]s3transport.Ref{}
	for _, r := range refs {
		rest := strings.TrimPrefix(r.Key, root)
		if rest == "admissions" {
			return nil, ErrConflict
		}
		if !strings.HasPrefix(rest, "admissions/") {
			continue // sibling such as "admissionsX": outside the namespace, as in the oracle
		}
		p := strings.Split(rest, "/")
		if len(p) != 2 || !validRetainedDigest(p[1]) {
			return nil, ErrConflict
		}
		groups[r.Key] = append(groups[r.Key], r)
	}
	st.Groups = len(groups)
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	t1 := time.Now()
	w := o.Workers
	if w < 1 {
		w = 1
	}
	vctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var out []retainedEntry
	var firstErr error
	var next atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < w; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				n := int(next.Add(1)) - 1
				if n >= len(keys) || vctx.Err() != nil {
					return
				}
				key := keys[n]
				e, _, err := b.slotRelaxed(vctx, key, groups[key])
				if errors.Is(err, ErrNotFound) || errors.Is(err, ErrAdmissionVanished) {
					// Mid-deletion admission or a vanished marker: the
					// serving read only needs the target turn's own
					// admission (must be durable), matching the oracle
					// readTurn's admissionsRelaxed contract (#46).
					continue
				}
				if err == nil {
					c := e.commit
					if c.Seq != 0 || c.Admission == nil || key != b.prefix+c.Tenant+"/admissions/"+c.Admission.IdempotencyDigest {
						err = ErrConflict
					}
				}
				mu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
						cancel()
					}
				} else {
					out = append(out, e)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	st.VerifyDur = time.Since(t1)
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// r1Read is the corrected R1 candidate read of one turn.
func (b *RetentionBackend) r1Read(ctx context.Context, pg pager, tenant, turn string, o r1Opts) (ents []retainedEntry, st r1Stats, err error) {
	t0 := time.Now()
	defer func() { st.TotalDur = time.Since(t0) }()
	if !idRe.MatchString(tenant) || !idRe.MatchString(turn) {
		return nil, st, ErrNotFound
	}
	adm, err := b.r1Admissions(ctx, pg, tenant, o, &st)
	if err != nil {
		return nil, st, err
	}
	var found *retainedEntry
	for i := range adm {
		a := adm[i]
		if a.commit.Turn != turn {
			continue
		}
		if a.commit.Tenant != tenant || found != nil {
			return nil, st, ErrConflict
		}
		found = &a
	}
	if found == nil {
		return nil, st, ErrNotFound
	}
	t1 := time.Now()
	defer func() { st.TargetDur = time.Since(t1) }()
	v, err := b.store.Read(ctx, found.commit.Slot, found.marker.Version)
	if err != nil {
		return nil, st, err
	}
	if !b.retentionOK(v, found.marker.Version) {
		return nil, st, ErrNotDurable
	}
	slots, es, err := census(ctx, pg, b.prefix+tenant+"/events/"+turn+"/", o.Limits)
	st.EventsPage = es
	if err != nil {
		return nil, st, err
	}
	ents, err = b.turnFrom(ctx, *found, slots)
	return ents, st, err
}
