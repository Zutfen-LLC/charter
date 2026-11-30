//go:build pp09feas && pp04proto

package evidence

import (
	"context"
	"errors"
	"testing"
)

// Regression: the superseded PP04 prefix reader lists ".../admissions/" and so
// cannot observe the malformed namespace-root key ".../admissions" (no slash),
// which the exhaustive reader refuses. Reproduces the maintainer-identified gap
// and shows the corrected candidate closes it.
func TestPP09NamespaceRootKeyGapInSupersededPrototype(t *testing.T) {
	ctx := context.Background()
	b, mem, _, _ := recoveryFixture(t, false, true)
	mem.Create(ctx, b.prefix+"tenant/admissions", []byte("x"), mem.objects[b.prefix+"tenant/admissions/"+SHA256([]byte("synthetic admission"))]["\x01"].Until)
	if es, err := b.readTurn(ctx, "tenant", "turn"); len(es) != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("oracle must refuse: %v", err)
	}
	es, err := b.pp04R1PrefixRead(ctx, "tenant", "turn")
	if err != nil || len(es) != 2 {
		t.Fatalf("expected the superseded prototype to (wrongly) accept: %d %v", len(es), err)
	}
	s := &scStore{retainedMemory: mem}
	if es, _, err := b.r1Read(ctx, s, "tenant", "turn", r1Opts{Workers: 1, Limits: censusLimits{PageSize: 10, MaxPages: 10, MaxRefs: 100}}); len(es) != 0 || !errors.Is(err, ErrConflict) {
		t.Fatalf("corrected candidate must refuse: %d %v", len(es), err)
	}
	t.Log("superseded prototype accepted tenant/admissions root key; oracle and corrected R1 refuse")
}
