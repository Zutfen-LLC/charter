// SPDX-License-Identifier: Apache-2.0

package records

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/jackc/pgx/v5"
)

// These doubles model only this function's Query/Rows boundary, not PostgreSQL,
// driver buffering, fencing, snapshot isolation, or real database faults.
type imageEdgeTx struct {
	pgx.Tx
	calls int
	query func(context.Context, int) (pgx.Rows, error)
}

func (tx *imageEdgeTx) Query(ctx context.Context, _ string, _ ...any) (pgx.Rows, error) {
	n := tx.calls
	tx.calls++
	return tx.query(ctx, n)
}

type imageEdgeRows struct {
	pgx.Rows
	value            string
	count, seen      int
	scanErr, iterErr error
	cancel           context.CancelFunc
	closed           bool
	extraOneByte     bool
}

func (r *imageEdgeRows) Next() bool {
	if r.seen < r.count {
		r.seen++
		return true
	}
	if r.cancel != nil {
		r.cancel()
		r.iterErr = context.Canceled
		r.cancel = nil
	}
	return false
}
func (r *imageEdgeRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	*dest[0].(*string) = r.value
	if r.extraOneByte && r.seen == r.count {
		*dest[0].(*string) = "z"
	}
	return nil
}
func (r *imageEdgeRows) Err() error { return r.iterErr }
func (r *imageEdgeRows) Close()     { r.closed = true }

func imageEdgeContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func imageEdgeDigest(tenant, value string, n int) authority.Digest {
	h := sha256.New()
	h.Write([]byte("pp10-governing-v1\x00" + tenant + "\x00"))
	for i := 0; i < n; i++ {
		h.Write([]byte(value))
		h.Write([]byte("\n"))
	}
	var d authority.Digest
	copy(d[:], h.Sum(nil))
	return d
}
func TestVerifiedGoverningImageInputRefusal(t *testing.T) {
	d := imageEdgeDigest("tenant", "", 0)
	zero := authority.Digest{}
	for _, tc := range []struct {
		name, tenant string
		digest       *authority.Digest
	}{
		{"empty-tenant", "", &d}, {"nil-digest", "tenant", nil}, {"zero-digest", "tenant", &zero},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &imageEdgeTx{query: func(context.Context, int) (pgx.Rows, error) { t.Fatal("unexpected query"); return nil, nil }}
			got, err := VerifiedGoverningImage(imageEdgeContext(t), tx, tc.tenant, tc.digest)
			if got != nil || err == nil || err.Error() != "governing image: missing expected digest or tenant" || tx.calls != 0 {
				t.Fatalf("got %v error %v calls %d", got, err, tx.calls)
			}
		})
	}
}
func TestVerifiedGoverningImageAdapterFailures(t *testing.T) {
	adapterErr := errors.New("scripted adapter error")
	for _, mode := range []string{"query", "scan", "iteration", "cancel-query", "cancel-iteration"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(imageEdgeContext(t))
			defer cancel()
			first := &imageEdgeRows{value: "early", count: 1}
			second := &imageEdgeRows{value: "later", count: 1}
			tx := &imageEdgeTx{query: func(ctx context.Context, n int) (pgx.Rows, error) {
				if n == 0 {
					return first, nil
				}
				if n != 1 {
					t.Fatalf("unexpected query %d", n)
				}
				switch mode {
				case "query":
					return nil, adapterErr
				case "cancel-query":
					cancel()
					return nil, ctx.Err()
				case "scan":
					second.scanErr = adapterErr
				case "iteration":
					second.iterErr = adapterErr
				case "cancel-iteration":
					second.cancel = cancel
				}
				return second, nil
			}}
			d := imageEdgeDigest("tenant", "early", 1)
			got, err := VerifiedGoverningImage(ctx, tx, "tenant", &d)
			want := adapterErr
			if strings.HasPrefix(mode, "cancel-") {
				want = context.Canceled
			}
			if got != nil || !errors.Is(err, want) || tx.calls != 2 || !first.closed || first.seen != 1 {
				t.Fatalf("partial=%v error=%v calls=%d firstClosed=%v firstSeen=%d", got != nil, err, tx.calls, first.closed, first.seen)
			}
			if mode != "query" && mode != "cancel-query" && !second.closed {
				t.Fatal("active rows not closed")
			}
		})
	}
}
func TestVerifiedGoverningImageContentBounds(t *testing.T) {
	// Reuse a single backing string for byte-bound cases. These are content
	// admission checks, not a hard RSS or driver/server resource bound.
	const rowLimit = 100000
	const byteLimit = 64 << 20
	chunk := strings.Repeat("x", 1<<20)
	oversized := strings.Repeat("y", byteLimit+1)
	for _, tc := range []struct {
		name, value     string
		count, accepted int
		refuse          bool
	}{
		{"rows-exact", "r", rowLimit, rowLimit, false},
		{"rows-over", "r", rowLimit + 1, rowLimit, true},
		{"bytes-exact", chunk, 64, 64, false},
		{"bytes-over", chunk, 65, 64, true},
		{"single-oversized", oversized, 1, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := &imageEdgeRows{value: tc.value, count: tc.count, extraOneByte: tc.name == "bytes-over"}
			var all []*imageEdgeRows
			tx := &imageEdgeTx{query: func(_ context.Context, n int) (pgx.Rows, error) {
				r := rows
				if n != 0 {
					r = &imageEdgeRows{}
				}
				all = append(all, r)
				return r, nil
			}}
			d := imageEdgeDigest("tenant", tc.value, tc.accepted)
			got, err := VerifiedGoverningImage(imageEdgeContext(t), tx, "tenant", &d)
			for _, r := range all {
				if !r.closed {
					t.Fatal("rows not closed")
				}
			}
			if tc.refuse {
				if got != nil || err == nil || err.Error() != "governing image: resource limit exceeded" || rows.seen != tc.accepted+1 || tx.calls != 1 {
					t.Fatalf("partial=%v error=%v seen=%d calls=%d", got != nil, err, rows.seen, tx.calls)
				}
			} else {
				if err != nil || len(got) != tc.count || tx.calls != len(governingQueries) || rows.seen != tc.count {
					t.Fatalf("count=%d error=%v calls=%d seen=%d", len(got), err, tx.calls, rows.seen)
				}
				for _, line := range got {
					if line != tc.value {
						t.Fatal("returned content differs")
					}
				}
			}
		})
	}
}
